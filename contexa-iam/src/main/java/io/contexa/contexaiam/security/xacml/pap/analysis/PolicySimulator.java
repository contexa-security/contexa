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

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.authority.AuthorityResolver;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Decision;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Policies;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator.Subject;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport.DecisionDetail;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport.SimulationResult;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport.SimulationSummary;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationTestCase;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.GrantedAuthority;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Simulates policy decisions for test cases with the rules of the enforcement points, as
 * {@link PolicyDecisionEvaluator} decides them, for the authorities the user signs in with
 * ({@link AuthorityResolver}: the permissions chosen for the user's own role or group, not all the role has).
 *
 * <p>Facts that exist only for a live request or invocation cannot be simulated: {@code #ai} predicates are treated as
 * satisfied, and a condition that needs request data or method arguments (for example {@code hasIpAddress} or an object
 * level {@code hasPermission}) is treated as not satisfied. The result says when it rests on one of these.</p>
 */
@RequiredArgsConstructor
public class PolicySimulator {

    private static final String METHOD_TARGET = "METHOD";

    private final UserRepository userRepository;
    private final PolicyRepository policyRepository;
    private final AuthorityResolver authorityResolver;
    private final PolicyDecisionEvaluator decisionEvaluator;

    /**
     * Simulates every test case against the stored policies and, when a candidate is given, against
     * the stored policies with the candidate applied. A candidate with the id of a stored policy
     * replaces that policy. The candidate is simulated as deployed, regardless of its approval state.
     */
    public SimulationReport simulate(Policy candidatePolicy, List<SimulationTestCase> testCases) {
        List<Policy> storedPolicies = policyRepository.findAllWithDetails();
        Policies current = decisionEvaluator.open(storedPolicies);
        Policies withCandidate = candidatePolicy != null
                ? decisionEvaluator.open(storedPolicies, candidatePolicy) : current;

        List<SimulationResult> results = new ArrayList<>();
        int unchanged = 0;
        int allowToDeny = 0;
        int denyToAllow = 0;

        for (SimulationTestCase testCase : testCases) {
            Users user = userRepository.findByIdWithGroupsRolesAndPermissions(testCase.userId()).orElse(null);
            if (user == null) {
                continue;
            }

            Set<GrantedAuthority> authorities = authorityResolver.resolveAuthorities(user);
            List<String> authorityNames = authorities.stream().map(GrantedAuthority::getAuthority).toList();
            Subject subject = decisionEvaluator.subject(user.getUsername(), authorities);

            DecisionDetail currentResult = evaluate(testCase, subject, authorityNames, current);
            DecisionDetail newResult = candidatePolicy != null
                    ? evaluate(testCase, subject, authorityNames, withCandidate)
                    : currentResult;

            boolean changed = !currentResult.decision().equals(newResult.decision());
            String changeType = "UNCHANGED";
            if (!changed) {
                unchanged++;
            } else if ("ALLOW".equals(currentResult.decision())) {
                changeType = "ALLOW_TO_DENY";
                allowToDeny++;
            } else {
                changeType = "DENY_TO_ALLOW";
                denyToAllow++;
            }

            results.add(new SimulationResult(
                    testCase, user.getUsername(), currentResult, newResult, changed, changeType));
        }

        return new SimulationReport(results, new SimulationSummary(unchanged, allowToDeny, denyToAllow, 0));
    }

    private static DecisionDetail evaluate(SimulationTestCase testCase, Subject subject, List<String> authorityNames,
                                           Policies policies) {
        Decision decision = METHOD_TARGET.equals(testCase.resolvedTargetType())
                ? policies.decideMethod(policies.matchingMethod(testCase.path()), subject)
                : policies.decideUrl(policies.matchingUrl(testCase.path(), normalizeHttpMethod(testCase.httpMethod())),
                        subject, normalizeHttpMethod(testCase.httpMethod()));
        Policy decidingPolicy = decision.decidingPolicy();
        return new DecisionDetail(
                decision.granted() ? "ALLOW" : "DENY",
                decidingPolicy != null ? decidingPolicy.getId() : null,
                decidingPolicy != null ? decidingPolicy.getName() : null,
                decision.decidingExpression(),
                authorityNames,
                decision.combined().algorithm().name(),
                decision.combined().noPolicyDecision().name(),
                decision.combined().noPolicyDecisionApplied(),
                decision.assumptions().stream().map(Enum::name).toList());
    }

    private static String normalizeHttpMethod(String httpMethod) {
        return httpMethod != null ? httpMethod.trim().toUpperCase(Locale.ROOT) : null;
    }
}
