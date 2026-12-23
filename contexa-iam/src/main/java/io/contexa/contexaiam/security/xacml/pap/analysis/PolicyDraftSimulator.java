/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexaiam.security.xacml.pap.analysis;

import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Decision;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Policies;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Subject;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Decides for each active role what a policy that is not saved yet would change on its target, beside the policies in
 * force. A role stands for a person who holds it alone, with the same authorities the access matrix gives them.
 */
@RequiredArgsConstructor
public class PolicyDraftSimulator {

    private static final String READ = "READ";
    private static final Set<String> CRUD = Set.of(READ, "WRITE", "UPDATE", "DELETE");
    private static final Set<String> EVERY_METHOD = Set.of("ANY", "ALL");
    private static final List<String> HTTP_METHODS = List.of("GET", "POST", "PUT", "PATCH", "DELETE");

    private final PolicyRepository policyRepository;
    private final RoleRepository roleRepository;
    private final RoleHierarchy roleHierarchy;
    private final PolicyDecisionEvaluator decisionEvaluator;

    /**
     * @param now    the decision of the policies in force
     * @param alone  the decision of the policy when it is the only one and its conditions hold
     * @param met    the decision with the policy when its conditions hold
     * @param notMet the decision with the policy when they do not; null for a policy without such conditions
     */
    public record RoleOutcome(Role role, Decision now, Decision alone, Decision met, Decision notMet) {
    }

    /**
     * @param roles           none when no address the pattern of the target names could be made up
     * @param path            the address the decisions were made for, null for a method
     * @param sampled         whether the target is a pattern and the address one of those it names
     * @param httpMethod      the HTTP method the decisions were made for, null for a method
     * @param differsByMethod whether a target of every HTTP method decides differently for another one
     */
    public record Outcomes(List<RoleOutcome> roles, String path, boolean sampled, String httpMethod, boolean differsByMethod) {
    }

    /**
     * @param met    the policy with its conditions held
     * @param notMet the policy with its conditions not held; null for a policy without such conditions
     */
    public Outcomes simulate(Policy met, Policy notMet) {
        PolicyTarget target = met.getTargets().iterator().next();
        List<Policy> stored = policyRepository.findAllWithDetails();
        List<Policies> states = new ArrayList<>(List.of(decisionEvaluator.open(stored),
                decisionEvaluator.open(List.of(), met), decisionEvaluator.open(stored, met)));
        if (notMet != null) {
            states.add(decisionEvaluator.open(stored, notMet));
        }
        List<Role> roles = roleRepository.findAllWithPermissions().stream()
                .filter(role -> role.isEnabled() && !role.isExpression()).sorted(Comparator.comparing(Role::getId)).toList();
        List<Subject> subjects = roles.stream().map(this::subject).toList();

        if ("METHOD".equals(target.getTargetType())) {
            return new Outcomes(outcomes(roles, subjects, states, null, target), null, false, null, false);
        }
        String path = UrlPatternOverlap.samplePath(target.getTargetIdentifier());
        List<String> methods = target.getHttpMethod() == null || EVERY_METHOD.contains(target.getHttpMethod())
                ? HTTP_METHODS : List.of(target.getHttpMethod());
        if (states.get(1).matchingUrl(path, methods.get(0)).isEmpty()) {
            return new Outcomes(List.of(), path, true, methods.get(0), false);
        }
        List<List<RoleOutcome>> byMethod = methods.stream()
                .map(method -> outcomes(roles, subjects, states, method, target)).toList();
        List<List<Boolean>> granted = byMethod.stream().map(PolicyDraftSimulator::granted).toList();
        return new Outcomes(byMethod.get(0), path, UrlPatternOverlap.hasWildcard(target.getTargetIdentifier()), methods.get(0),
                granted.stream().distinct().count() > 1);
    }

    private static List<RoleOutcome> outcomes(List<Role> roles, List<Subject> subjects, List<Policies> states, String httpMethod,
                                              PolicyTarget target) {
        List<List<Decision>> decisions = states.stream().map(policies -> {
            List<Policy> matching = httpMethod == null ? policies.matchingMethod(target.getTargetIdentifier())
                    : policies.matchingUrl(UrlPatternOverlap.samplePath(target.getTargetIdentifier()), httpMethod);
            return subjects.stream().map(subject -> httpMethod == null ? policies.decideMethod(matching, subject)
                    : policies.decideUrl(matching, subject, httpMethod)).toList();
        }).toList();
        List<RoleOutcome> outcomes = new ArrayList<>();
        for (int index = 0; index < roles.size(); index++) {
            outcomes.add(new RoleOutcome(roles.get(index), decisions.get(0).get(index), decisions.get(1).get(index),
                    decisions.get(2).get(index), decisions.size() > 3 ? decisions.get(3).get(index) : null));
        }
        return outcomes;
    }

    private static List<Boolean> granted(List<RoleOutcome> outcomes) {
        List<Boolean> granted = new ArrayList<>();
        for (RoleOutcome outcome : outcomes) {
            granted.add(outcome.now().granted());
            granted.add(outcome.met().granted());
            granted.add(outcome.notMet() != null && outcome.notMet().granted());
        }
        return granted;
    }

    /** A person who holds the role, as the access matrix takes one. */
    private Subject subject(Role role) {
        Set<GrantedAuthority> authorities = new HashSet<>();
        authorities.add(new RoleAuthority(role));
        List<Permission> permissions = Optional.ofNullable(role.getRolePermissions()).orElse(Set.of()).stream()
                .map(RolePermission::getPermission)
                .filter(Objects::nonNull)
                .toList();
        permissions.forEach(permission -> authorities.add(new PermissionAuthority(permission)));
        authorities.add(new SimpleGrantedAuthority(READ));
        if (permissions.stream().map(Permission::getName).noneMatch(CRUD::contains)) {
            CRUD.forEach(name -> authorities.add(new SimpleGrantedAuthority(name)));
        }
        return decisionEvaluator.subject(role.getRoleName(), roleHierarchy.getReachableGrantedAuthorities(authorities));
    }
}
