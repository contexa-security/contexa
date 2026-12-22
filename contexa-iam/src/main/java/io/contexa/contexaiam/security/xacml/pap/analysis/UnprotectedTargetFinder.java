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

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import lombok.RequiredArgsConstructor;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * Finds the addresses and methods that a change of policies leaves without any policy. An address no policy names is
 * open to every signed-in user, and a method no policy names to every caller, so an administrator is told of them before
 * the change is made. The policies looked at are the ones the enforcement points ask ({@link PolicyEvaluationOrder#isExecutable}),
 * and a policy names a target as it does there ({@link UrlPolicyTargetMatcher}). Nothing is changed here.
 */
@RequiredArgsConstructor
public class UnprotectedTargetFinder {

    private static final String URL_TARGET = "URL";
    private static final String METHOD_TARGET = "METHOD";
    /** The methods asked about for an address that is not limited to one; GET answers for HEAD. */
    private static final List<String> REQUEST_METHODS = List.of("GET", "POST", "PUT", "PATCH", "DELETE");

    private final PolicyRepository policyRepository;
    private final PolicyCombiningProperties combiningProperties;

    /**
     * The targets that a policy in force names now and none names once the given policies are gone (deleted, switched
     * off), as an administrator reads them: {@code GET /orders}, {@code /orders} for one of every HTTP method, or the
     * identifier of a method. Empty when nothing is left open: also when no policy names the target now, or when
     * the settings deny what no policy names.
     */
    public List<String> leftWithoutPolicy(Collection<PolicyTarget> targets, Set<Long> policyIdsGoingAway) {
        return leftWithoutPolicy(targets, policyIdsGoingAway, List.of());
    }

    /**
     * As {@link #leftWithoutPolicy(Collection, Set)}, for policies that stay with fewer targets.
     *
     * @param changingPolicyIds the policies that lose targets
     * @param targetsKept       the targets those policies have after the change, all of them together
     */
    public List<String> leftWithoutPolicy(Collection<PolicyTarget> targets, Set<Long> changingPolicyIds,
                                          Collection<PolicyTarget> targetsKept) {
        if (targets == null || targets.isEmpty() || changingPolicyIds == null || changingPolicyIds.isEmpty()) {
            return List.of();
        }
        List<Policy> executable = policyRepository.findAllWithDetails().stream()
                .filter(PolicyEvaluationOrder::isExecutable)
                .toList();
        List<PolicyTarget> namedNow = targetsOf(executable, changingPolicyIds, true);
        List<PolicyTarget> namedAfter = targetsOf(executable, changingPolicyIds, false);

        Set<String> left = new TreeSet<>();
        for (PolicyTarget target : targets) {
            if (target.getTargetIdentifier() == null) {
                continue;
            }
            if (URL_TARGET.equals(target.getTargetType())
                    && combiningProperties.getNoMatchingUrlPolicyDecision() != NoPolicyDecision.DENY) {
                addAddress(left, target, namedNow, namedAfter, targetsKept);
            } else if (METHOD_TARGET.equals(target.getTargetType())
                    && combiningProperties.getMissingMethodPolicyDecision() != NoPolicyDecision.DENY
                    && namesMethod(namedNow, target) && !namesMethod(namedAfter, target)
                    && !namesMethod(targetsKept, target)) {
                left.add(target.getTargetIdentifier());
            }
        }
        return List.copyOf(left);
    }

    private static List<PolicyTarget> targetsOf(List<Policy> policies, Set<Long> ids, boolean among) {
        return policies.stream()
                .filter(policy -> ids.contains(policy.getId()) == among)
                .flatMap(policy -> policy.getTargets().stream())
                .toList();
    }

    /** Adds the address, with the HTTP method where only some of them are left without a policy. */
    private static void addAddress(Set<String> left, PolicyTarget target, List<PolicyTarget> namedNow,
                                   List<PolicyTarget> namedAfter, Collection<PolicyTarget> targetsKept) {
        String address = target.getTargetIdentifier();
        boolean everyMethod = UrlPolicyTargetMatcher.coversMethod(target.getHttpMethod(), "ANY");
        List<String> methods = everyMethod ? REQUEST_METHODS : List.of(target.getHttpMethod());
        List<String> open = methods.stream()
                .filter(method -> namesAddress(namedNow, address, method))
                .filter(method -> !namesAddress(namedAfter, address, method))
                .filter(method -> !namesAddress(targetsKept, address, method))
                .toList();
        if (everyMethod && open.size() == methods.size()) {
            left.add(address);
        } else {
            open.forEach(method -> left.add(method + " " + address));
        }
    }

    /** Whether one of the targets names every request to the address with the HTTP method. */
    private static boolean namesAddress(Collection<PolicyTarget> named, String address, String method) {
        boolean pattern = UrlPatternOverlap.hasWildcard(address);
        return named.stream()
                .filter(target -> UrlPolicyTargetMatcher.coversMethod(target.getHttpMethod(), method))
                .anyMatch(target -> UrlPolicyTargetMatcher.compile(target)
                        .filter(compiled -> pattern
                                ? UrlPatternOverlap.covers(target.getTargetIdentifier(), address)
                                : compiled.matchesPath(address))
                        .isPresent());
    }

    private static boolean namesMethod(Collection<PolicyTarget> named, PolicyTarget method) {
        return named.stream().anyMatch(target -> METHOD_TARGET.equals(target.getTargetType())
                && method.getTargetIdentifier().equals(target.getTargetIdentifier()));
    }
}
