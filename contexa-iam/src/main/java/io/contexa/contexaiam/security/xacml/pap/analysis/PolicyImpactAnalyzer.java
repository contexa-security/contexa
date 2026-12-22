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

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.authority.AuthorityResolver;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Policies;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Subject;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport.AccessChangeSummary;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport.AffectedResource;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport.AffectedUser;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Analyzes the impact of a candidate policy on users and resources: what each user may do now and with the candidate
 * applied, both decided as {@link PolicyDecisionEvaluator} decides them. A candidate with the id of a stored policy
 * replaces it, so an edit is compared with the policy as it is.
 *
 * <p>The requests compared are those the candidate, or the policy it replaces, names: a path of each of its patterns and
 * one in common with each pattern of the other policies that overlaps it, with every HTTP method a policy is limited to
 * and one no policy is.</p>
 */
@RequiredArgsConstructor
public class PolicyImpactAnalyzer {

    private static final String URL_TARGET = "URL";
    private static final List<String> HTTP_METHODS =
            List.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE");

    private final UserRepository userRepository;
    private final PolicyRepository policyRepository;
    private final AuthorityResolver authorityResolver;
    private final PolicyDecisionEvaluator decisionEvaluator;

    /**
     * Analyze which users and resources are affected by the candidate policy.
     */
    public PolicyImpactReport analyze(Policy candidatePolicy) {
        List<Policy> stored = policyRepository.findAllWithDetails();
        Policy replaced = stored.stream()
                .filter(policy -> isSamePolicy(candidatePolicy, policy))
                .filter(PolicyEvaluationOrder::isExecutable)
                .findFirst().orElse(null);
        List<Policy> others = stored.stream()
                .filter(policy -> !isSamePolicy(candidatePolicy, policy))
                .filter(PolicyEvaluationOrder::isExecutable)
                .toList();

        Set<String> changedPatterns = new LinkedHashSet<>(urlPatterns(candidatePolicy));
        if (replaced != null) {
            changedPatterns.addAll(urlPatterns(replaced));
        }
        if (changedPatterns.isEmpty()) {
            return new PolicyImpactReport(0, List.of(), List.of(), new AccessChangeSummary(0, 0, 0, 0));
        }

        Policies current = decisionEvaluator.open(stored);
        Policies next = decisionEvaluator.open(stored, candidatePolicy);
        Set<Comparison> comparisons = comparisons(changedPatterns, others, candidatePolicy, replaced, current, next);

        List<AffectedUser> affectedUsers = new ArrayList<>();
        int gained = 0;
        int lost = 0;
        int unchanged = 0;
        for (Users user : userRepository.findAll()) {
            Set<GrantedAuthority> authorities = authorityResolver.resolveAuthorities(user);
            Subject subject = decisionEvaluator.subject(user.getUsername(), authorities);
            boolean gains = false;
            boolean loses = false;
            for (Comparison comparison : comparisons) {
                boolean before = current.decideUrl(comparison.before(), subject, comparison.httpMethod()).granted();
                boolean after = next.decideUrl(comparison.after(), subject, comparison.httpMethod()).granted();
                gains |= !before && after;
                loses |= before && !after;
            }
            // A user is counted once; losing access on one request outweighs gaining it on another.
            if (loses) {
                lost++;
                affectedUsers.add(affectedUser(user, authorities, "ALLOW", "DENY", "ACCESS_LOST"));
            } else if (gains) {
                gained++;
                affectedUsers.add(affectedUser(user, authorities, "DENY", "ALLOW", "ACCESS_GAINED"));
            } else {
                unchanged++;
            }
        }

        return new PolicyImpactReport(affectedUsers.size(), affectedUsers, affectedResources(candidatePolicy, others),
                new AccessChangeSummary(gained, lost, 0, unchanged));
    }

    /** The policies that decide on the requests the change concerns, before and after it, each pair once. */
    private static Set<Comparison> comparisons(Set<String> changedPatterns, List<Policy> others, Policy candidate,
                                               Policy replaced, Policies current, Policies next) {
        Set<String> paths = new LinkedHashSet<>();
        Set<String> limitedTo = new LinkedHashSet<>();
        changedPatterns.forEach(pattern -> paths.add(UrlPatternOverlap.samplePath(pattern)));
        addMethods(candidate, limitedTo);
        if (replaced != null) {
            addMethods(replaced, limitedTo);
        }
        for (Policy other : others) {
            for (String pattern : urlPatterns(other)) {
                for (String changed : changedPatterns) {
                    UrlPatternOverlap.commonPath(changed, pattern).ifPresent(path -> {
                        paths.add(path);
                        addMethods(other, limitedTo);
                    });
                }
            }
        }
        Set<String> methods = new LinkedHashSet<>(limitedTo);
        methods.addAll(methodsNamedByConditions(candidate));
        if (replaced != null) {
            methods.addAll(methodsNamedByConditions(replaced));
        }
        HTTP_METHODS.stream()
                .filter(method -> methods.stream().noneMatch(named -> UrlPolicyTargetMatcher.coversMethod(named, method)))
                .findFirst().ifPresent(methods::add);

        Set<Comparison> comparisons = new LinkedHashSet<>();
        for (String path : paths) {
            for (String method : methods) {
                List<Policy> before = current.matchingUrl(path, method);
                List<Policy> after = next.matchingUrl(path, method);
                if (contains(after, candidate) || replaced != null && contains(before, replaced)) {
                    boolean asked = before.stream().anyMatch(PolicyDecisionEvaluator::asksForHttpMethod)
                            || after.stream().anyMatch(PolicyDecisionEvaluator::asksForHttpMethod);
                    comparisons.add(new Comparison(before, after, asked ? method : null));
                }
            }
        }
        return comparisons;
    }

    /** The HTTP methods the conditions compare with, so that what they let through is among what is compared. */
    private static List<String> methodsNamedByConditions(Policy policy) {
        if (!PolicyDecisionEvaluator.asksForHttpMethod(policy)) {
            return List.of();
        }
        return HTTP_METHODS.stream()
                .filter(method -> policy.getRules().stream()
                        .flatMap(rule -> rule.getConditions().stream())
                        .anyMatch(condition -> condition.getExpression() != null
                                && condition.getExpression().contains(SpelLiteral.quote(method))))
                .toList();
    }

    private static void addMethods(Policy policy, Collection<String> methods) {
        policy.getTargets().stream()
                .filter(target -> URL_TARGET.equals(target.getTargetType()))
                .map(PolicyTarget::getHttpMethod)
                .filter(method -> method != null && HTTP_METHODS.contains(method))
                .forEach(methods::add);
    }

    private static boolean contains(List<Policy> policies, Policy policy) {
        return policies.stream().anyMatch(each -> each == policy);
    }

    private static Set<String> urlPatterns(Policy policy) {
        Set<String> patterns = new LinkedHashSet<>();
        policy.getTargets().stream()
                .filter(target -> URL_TARGET.equals(target.getTargetType()))
                .map(PolicyTarget::getTargetIdentifier)
                .filter(Objects::nonNull)
                .forEach(patterns::add);
        return patterns;
    }

    private static AffectedUser affectedUser(Users user, Set<GrantedAuthority> authorities, String currentAccess,
                                             String newAccess, String changeType) {
        List<String> roleNames = authorities.stream()
                .filter(authority -> authority instanceof RoleAuthority)
                .map(GrantedAuthority::getAuthority)
                .toList();
        List<String> groupNames = Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet()).stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .map(Group::getName)
                .toList();
        return new AffectedUser(user.getId(), user.getUsername(), roleNames, groupNames, currentAccess, newAccess,
                changeType);
    }

    private static List<AffectedResource> affectedResources(Policy candidate, List<Policy> others) {
        List<AffectedResource> resources = new ArrayList<>();
        for (PolicyTarget target : candidate.getTargets()) {
            if (!URL_TARGET.equals(target.getTargetType())) {
                continue;
            }
            List<String> matchedPolicyNames = others.stream()
                    .filter(policy -> urlPatterns(policy).stream().anyMatch(pattern ->
                            UrlPatternOverlap.commonPath(target.getTargetIdentifier(), pattern).isPresent()))
                    .map(Policy::getName)
                    .toList();
            resources.add(new AffectedResource(
                    target.getTargetIdentifier(),
                    target.getHttpMethod() != null ? target.getHttpMethod() : "ANY",
                    matchedPolicyNames.size(),
                    matchedPolicyNames));
        }
        return resources;
    }

    private static boolean isSamePolicy(Policy candidate, Policy stored) {
        return candidate.getId() != null && candidate.getId().equals(stored.getId());
    }

    /**
     * The policies that match one request, in the order they are asked, before and after the change.
     *
     * @param httpMethod the HTTP method of the request where a condition of them asks for it, else null
     */
    private record Comparison(List<Policy> before, List<Policy> after, String httpMethod) {

        @Override
        public boolean equals(Object other) {
            return other instanceof Comparison that && same(before, that.before) && same(after, that.after)
                    && Objects.equals(httpMethod, that.httpMethod);
        }

        @Override
        public int hashCode() {
            int hash = Objects.hashCode(httpMethod);
            for (Policy policy : before) {
                hash = 31 * hash + System.identityHashCode(policy);
            }
            for (Policy policy : after) {
                hash = 31 * hash + System.identityHashCode(policy);
            }
            return hash;
        }

        private static boolean same(List<Policy> first, List<Policy> second) {
            if (first.size() != second.size()) {
                return false;
            }
            for (int index = 0; index < first.size(); index++) {
                if (first.get(index) != second.get(index)) {
                    return false;
                }
            }
            return true;
        }
    }
}
