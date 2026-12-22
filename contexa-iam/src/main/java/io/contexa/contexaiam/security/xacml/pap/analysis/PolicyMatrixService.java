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
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyMatrixReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyMatrixReport.ConflictCell;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyMatrixReport.MatrixCell;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyMatrixReport.ResourceEntry;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher.CompiledTarget;
import lombok.RequiredArgsConstructor;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Builds a resource x role access matrix: what the policies decide for a person who holds the role, as
 * {@link PolicyDecisionEvaluator} decides it. A cell is ALLOW when a policy grants the role access and DENY when a policy
 * that denies applies to it; it is empty when no policy decides on the role, or when one asks for more than it has.
 *
 * <p>A row is a target of a policy that is in force, with its HTTP method; a row of any method shows the policies that are
 * not limited to one. A pattern is asked about with a path it matches, so a policy of a wider pattern shows on the rows it
 * covers. The role is taken with every permission a person may be given with it: those the role has, READ, which a role is
 * always given with, and the four CRUD permissions for a role that has none of them chosen.</p>
 */
@RequiredArgsConstructor
public class PolicyMatrixService {

    private static final String METHOD_TARGET = "METHOD";
    private static final String ANY_METHOD = "ANY";
    private static final String READ = "READ";
    private static final Set<String> CRUD = Set.of(READ, "WRITE", "UPDATE", "DELETE");

    private final PolicyRepository policyRepository;
    private final RoleRepository roleRepository;
    private final RoleHierarchy roleHierarchy;
    private final PolicyDecisionEvaluator decisionEvaluator;

    public PolicyMatrixReport generateMatrix(String resourceFilter, String roleFilter) {
        List<Policy> stored = policyRepository.findAllWithDetails();
        Policies policies = decisionEvaluator.open(stored);
        List<ResourceEntry> resources = resources(stored, resourceFilter);

        List<Role> roles = roleRepository.findAll().stream()
                .filter(Role::isEnabled)
                .filter(role -> roleFilter == null || roleFilter.isBlank() || role.getRoleName().contains(roleFilter))
                .toList();
        List<RoleSubjects> subjects = roles.stream().map(this::subjects).toList();
        Map<Policy, List<UrlTarget>> urlTargets = urlTargets(policies);

        List<List<MatrixCell>> cells = new ArrayList<>();
        List<ConflictCell> conflictCells = new ArrayList<>();
        for (int row = 0; row < resources.size(); row++) {
            ResourceEntry resource = resources.get(row);
            boolean methodTarget = METHOD_TARGET.equals(resource.httpMethod());
            List<Policy> matching = methodTarget
                    ? policies.matchingMethod(resource.identifier())
                    : matchingUrl(resource, policies, urlTargets);
            List<MatrixCell> rowCells = new ArrayList<>();
            for (int col = 0; col < subjects.size(); col++) {
                Decision decision = decide(policies, matching, subjects.get(col).reachable(), resource.httpMethod());
                String access = access(decision);
                if (access == null) {
                    rowCells.add(null);
                } else {
                    Decision direct = decide(policies, matching, subjects.get(col).direct(), resource.httpMethod());
                    rowCells.add(new MatrixCell(access, decision.decidingPolicy().getId(),
                            decision.decidingPolicy().getName(), !access.equals(access(direct))));
                }
                if (decision.allowApplies() && decision.denyApplies()) {
                    conflictCells.add(new ConflictCell(row, col, "HIGH"));
                }
            }
            cells.add(rowCells);
        }

        return new PolicyMatrixReport(resources, roles.stream().map(Role::getRoleName).toList(), cells, conflictCells,
                roles.size(), 1, 0);
    }

    /** The targets of the policies in force, each once with its HTTP method. */
    private static List<ResourceEntry> resources(List<Policy> policies, String resourceFilter) {
        Set<ResourceEntry> resources = new LinkedHashSet<>();
        for (Policy policy : policies) {
            if (!PolicyEvaluationOrder.isExecutable(policy)) {
                continue;
            }
            for (PolicyTarget target : policy.getTargets()) {
                if (resourceFilter != null && !resourceFilter.isBlank()
                        && !target.getTargetIdentifier().contains(resourceFilter)) {
                    continue;
                }
                resources.add(new ResourceEntry(target.getTargetIdentifier(),
                        METHOD_TARGET.equals(target.getTargetType()) ? METHOD_TARGET : methodOf(target),
                        target.getTargetIdentifier()));
            }
        }
        return new ArrayList<>(resources);
    }

    private static List<Policy> matchingUrl(ResourceEntry resource, Policies policies,
                                            Map<Policy, List<UrlTarget>> urlTargets) {
        String path = UrlPatternOverlap.samplePath(resource.identifier());
        return policies.urlPolicies().stream()
                .filter(policy -> urlTargets.get(policy).stream()
                        .filter(target -> UrlPolicyTargetMatcher.coversMethod(target.httpMethod(), resource.httpMethod()))
                        .anyMatch(target -> target.identifier().equals(resource.identifier())
                                || target.compiled() != null && target.compiled().matchesPath(path)))
                .toList();
    }

    private static Map<Policy, List<UrlTarget>> urlTargets(Policies policies) {
        Map<Policy, List<UrlTarget>> targets = new IdentityHashMap<>();
        for (Policy policy : policies.urlPolicies()) {
            targets.put(policy, policy.getTargets().stream()
                    .filter(target -> !METHOD_TARGET.equals(target.getTargetType()))
                    .map(target -> new UrlTarget(target.getTargetIdentifier(), methodOf(target),
                            UrlPolicyTargetMatcher.compile(target).orElse(null)))
                    .toList());
        }
        return targets;
    }

    private static String methodOf(PolicyTarget target) {
        String method = target.getHttpMethod();
        return method == null || "ALL".equals(method) ? ANY_METHOD : method;
    }

    private static Decision decide(Policies policies, List<Policy> matching, Subject subject, String httpMethod) {
        return METHOD_TARGET.equals(httpMethod) ? policies.decideMethod(matching, subject)
                : policies.decideUrl(matching, subject, httpMethod);
    }

    /** What the cell shows: an ALLOW policy whose condition the role does not meet decides, but denies nobody by itself. */
    private static String access(Decision decision) {
        if (decision.decidingPolicy() == null) {
            return null;
        }
        if (decision.granted()) {
            return Policy.Effect.ALLOW.name();
        }
        return decision.decidingPolicy().getEffect() == Policy.Effect.DENY ? Policy.Effect.DENY.name() : null;
    }

    private RoleSubjects subjects(Role role) {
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
        return new RoleSubjects(
                decisionEvaluator.subject(role.getRoleName(), roleHierarchy.getReachableGrantedAuthorities(authorities)),
                decisionEvaluator.subjectWithoutHierarchy(role.getRoleName(), authorities));
    }

    /** A person who holds the role, with what it reaches through the role hierarchy and with its own authorities only. */
    private record RoleSubjects(Subject reachable, Subject direct) {
    }

    private record UrlTarget(String identifier, String httpMethod, CompiledTarget compiled) {
    }
}
