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
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto.DuplicateType;
import io.contexa.contexaiam.security.xacml.pap.service.PolicySynchronizationService;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.authorization.AuthorizationDecision;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * What the policy check calls a duplicate can be deleted: on many small sets of policies made at random, every request of
 * every kind of user is decided the same without the policies reported, one of them gone or all of them, and in whichever
 * order the policies of one priority come. The decisions are combined by the evaluator the enforcement points use, with
 * the automatic policies of roles as policies like the others and as alternatives of one another: there the denial of
 * one does not count once another lets the user in.
 */
class PolicyRedundancyKeepsDecisionsTest {

    private static final List<String> ADDRESSES = List.of("/orders", "/orders/**", "/orders/{id}", "/orders/export", "/**");
    private static final List<String> METHODS = List.of("ANY", "GET", "POST");
    private static final String SERVICE = "io.shop.Orders.export()";
    private static final List<Request> REQUESTS = List.of(new Request("/orders", "GET"), new Request("/orders", "POST"),
            new Request("/orders/7", "GET"), new Request("/orders/7", "HEAD"), new Request("/orders/export", "POST"),
            new Request("/orders/7/lines", "DELETE"), new Request(SERVICE, null));
    /** Each condition with whom it lets through; ADMIN is above MANAGER, MANAGER above USER. */
    private static final Map<String, Predicate<Set<String>>> CONDITIONS = Map.of(
            "hasRole('ADMIN')", user -> user.contains("ROLE_ADMIN"),
            "hasAuthority('ROLE_ADMIN')", user -> user.contains("ROLE_ADMIN"),
            "hasRole('USER')", user -> user.contains("ROLE_USER"),
            "(hasAuthority('ROLE_USER')) and (hasAuthority('READ'))",
            user -> user.contains("ROLE_USER") && user.contains("READ"),
            "hasAuthority('READ') and hasRole('MANAGER')", user -> user.contains("ROLE_MANAGER") && user.contains("READ"),
            "(hasRole('MANAGER') or hasRole('ADMIN')) and (hasAuthority('WRITE'))",
            user -> user.contains("ROLE_MANAGER") && user.contains("WRITE"),
            "hasAuthority('READ')", user -> user.contains("READ"),
            "!hasRole('USER')", user -> !user.contains("ROLE_USER"));
    private static final List<Set<String>> USERS = users();

    private final PolicyCombiningProperties settings = new PolicyCombiningProperties();
    private final PolicyCombiningEvaluator evaluator = new PolicyCombiningEvaluator();
    private final PolicyDuplicateDetector detector = new PolicyDuplicateDetector(mock(PolicyRepository.class),
            RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER"),
            I18nTestSupport.englishMessageSource());

    @ParameterizedTest
    @EnumSource(CombiningAlgorithm.class)
    @DisplayName("no decision changes when the policies reported are deleted, one by one or together")
    void noDecisionChangesWithoutThePoliciesReported(CombiningAlgorithm algorithm) {
        settings.setCombiningAlgorithm(algorithm);
        detector.setCombiningProperties(settings);
        Random random = new Random(37L + algorithm.ordinal());
        Set<DuplicateType> found = EnumSet.noneOf(DuplicateType.class);

        for (int round = 0; round < 3000; round++) {
            List<Policy> policies = policies(random);
            List<DuplicatePolicyDto> reported = detector.detectAll(policies);
            Set<Long> gone = reported.stream().map(DuplicatePolicyDto::redundantPolicyId).collect(Collectors.toSet());
            assertThat(gone).hasSameSizeAs(reported);
            for (DuplicatePolicyDto duplicate : reported) {
                found.add(duplicate.type());
                assertSameDecisions(policies, Set.of(duplicate.redundantPolicyId()), random);
            }
            if (reported.size() > 1) {
                assertSameDecisions(policies, gone, random);
            }
        }

        assertThat(found).containsExactlyInAnyOrder(DuplicateType.values());
    }

    @ParameterizedTest
    @EnumSource(CombiningAlgorithm.class)
    @DisplayName("a new policy reported as a duplicate would change no decision")
    void aNewPolicyReportedChangesNoDecision(CombiningAlgorithm algorithm) {
        settings.setCombiningAlgorithm(algorithm);
        detector.setCombiningProperties(settings);
        Random random = new Random(73L + algorithm.ordinal());
        int found = 0;

        for (int round = 0; round < 6000; round++) {
            List<Policy> policies = policies(random);
            Policy candidate = policies.remove(random.nextInt(policies.size()));
            candidate.setId(null);
            if (!detector.detect(candidate, policies).isEmpty()) {
                found++;
                candidate.setId(1000L);
                policies.add(candidate);
                assertSameDecisions(policies, Set.of(1000L), random);
            }
        }

        assertThat(found).isGreaterThan(50);
    }

    private void assertSameDecisions(List<Policy> policies, Set<Long> gone, Random random) {
        List<Policy> anyOrder = new ArrayList<>(policies);
        for (int order = 0; order < 4; order++) {
            Collections.shuffle(anyOrder, random);
            List<Policy> without = anyOrder.stream().filter(policy -> !gone.contains(policy.getId())).toList();
            for (Request request : REQUESTS) {
                for (Set<String> user : USERS) {
                    assertThat(decided(without, request, user))
                            .as(() -> "%s of %s without %s in %s".formatted(request, user, gone, described(anyOrder)))
                            .isEqualTo(decided(anyOrder, request, user));
                }
            }
        }
    }

    /**
     * The decision of the policies in force, for each decision taken when none of them decides, with the automatic
     * policies as policies like the others and as alternatives.
     */
    private List<Boolean> decided(List<Policy> policies, Request request, Set<String> user) {
        List<Policy> named = policies.stream()
                .filter(PolicyEvaluationOrder::isExecutable)
                .filter(policy -> policy.getTargets().stream().anyMatch(request::isNamedBy))
                .sorted(request.method() == null
                        ? PolicyEvaluationOrder.methodOrder(SERVICE) : PolicyEvaluationOrder.urlOrder())
                .toList();
        boolean aRoleLetsIn = named.stream().anyMatch(policy -> isOfARole(policy) && isMet(policy, request, user));
        List<Boolean> answers = new ArrayList<>();
        for (boolean alternatives : List.of(false, true)) {
            List<AuthorizationDecision> decisions = new ArrayList<>();
            for (Policy policy : named) {
                boolean met = isMet(policy, request, user);
                decisions.add(alternatives && aRoleLetsIn && isOfARole(policy) && !met
                        ? null : PolicyCombiningEvaluator.applyEffect(policy.getEffect(), met));
            }
            for (NoPolicyDecision none : List.of(NoPolicyDecision.PERMIT, NoPolicyDecision.DENY)) {
                answers.add(evaluator.evaluate(decisions, settings.getCombiningAlgorithm(), none).isGranted());
            }
        }
        return answers;
    }

    private static boolean isOfARole(Policy policy) {
        return policy.getEffect() == Policy.Effect.ALLOW && PolicySynchronizationService.isAutomatic(policy.getName());
    }

    /** Conditions are joined with or for a URL and with and for a method; a policy without one is met by everybody. */
    private static boolean isMet(Policy policy, Request request, Set<String> user) {
        List<Predicate<Set<String>>> conditions = policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .map(condition -> CONDITIONS.get(condition.getExpression()))
                .toList();
        return conditions.isEmpty() || (request.method() == null
                ? conditions.stream().allMatch(condition -> condition.test(user))
                : conditions.stream().anyMatch(condition -> condition.test(user)));
    }

    private static List<Policy> policies(Random random) {
        List<Policy> policies = new ArrayList<>();
        int count = 2 + random.nextInt(4);
        for (long id = 1; id <= count; id++) {
            Policy policy = Policy.builder().id(id).name((random.nextInt(3) == 0 ? "AUTO_POLICY_FOR_ROLE_" : "p") + id)
                    .effect(random.nextInt(3) == 0 ? Policy.Effect.DENY : Policy.Effect.ALLOW)
                    .priority(100 * random.nextInt(3)).isActive(random.nextInt(12) != 0)
                    .approvalStatus(random.nextInt(8) == 0
                            ? Policy.ApprovalStatus.PENDING : Policy.ApprovalStatus.NOT_REQUIRED)
                    .build();
            int targets = 1 + random.nextInt(2);
            for (int target = 0; target < targets; target++) {
                policy.addTarget(random.nextInt(5) == 0
                        ? PolicyTarget.builder().targetType("METHOD").targetIdentifier(SERVICE).httpMethod(null)
                                .targetOrder(random.nextInt(2)).build()
                        : PolicyTarget.builder().targetType("URL").targetIdentifier(any(ADDRESSES, random))
                                .httpMethod(any(METHODS, random)).build());
            }
            PolicyRule rule = PolicyRule.builder().build();
            int conditions = random.nextInt(8) == 0 ? 0 : 1 + random.nextInt(4) / 3;
            for (int condition = 0; condition < conditions; condition++) {
                rule.addCondition(PolicyCondition.builder()
                        .expression(any(CONDITIONS.keySet().stream().sorted().toList(), random)).build());
            }
            policy.addRule(rule);
            policies.add(policy);
        }
        return policies;
    }

    private static <E> E any(List<E> values, Random random) {
        return values.get(random.nextInt(values.size()));
    }

    /** Every combination of a role, with the roles below it, and the two permissions. */
    private static List<Set<String>> users() {
        List<Set<String>> users = new ArrayList<>();
        for (Set<String> roles : List.of(Set.<String>of(), Set.of("ROLE_USER"), Set.of("ROLE_MANAGER", "ROLE_USER"),
                Set.of("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER"))) {
            for (Set<String> permissions : List.of(Set.<String>of(), Set.of("READ"), Set.of("WRITE"),
                    Set.of("READ", "WRITE"))) {
                users.add(Stream.of(roles, permissions).flatMap(Collection::stream)
                        .collect(Collectors.toSet()));
            }
        }
        return users;
    }

    private static String described(List<Policy> policies) {
        return policies.stream().sorted(Comparator.comparingInt(Policy::getPriority))
                .map(policy -> "%n%s %s %d %s %s %s %s".formatted(policy.getName(), policy.getEffect(), policy.getPriority(),
                        policy.getApprovalStatus(), policy.getIsActive(), policy.getTargets().stream()
                                .map(target -> target.getHttpMethod() + " " + target.getTargetIdentifier() + "@"
                                        + target.getTargetOrder()).toList(),
                        policy.getRules().stream().flatMap(rule -> rule.getConditions().stream())
                                .map(PolicyCondition::getExpression).toList()))
                .collect(Collectors.joining());
    }

    /** A request to an address with an HTTP method, or the call of a method when it has none. */
    private record Request(String target, String method) {

        boolean isNamedBy(PolicyTarget named) {
            return method == null
                    ? "METHOD".equals(named.getTargetType()) && target.equals(named.getTargetIdentifier())
                    : UrlPolicyTargetMatcher.matches(named, target, method);
        }
    }
}
