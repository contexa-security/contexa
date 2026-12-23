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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto.DuplicateType;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyDuplicateDetectorTest {

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private RoleHierarchy roleHierarchy;

    @Mock
    private MessageSource messageSource;

    private PolicyDuplicateDetector detector;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class)))
                .thenAnswer(inv -> {
                    String code = inv.getArgument(0);
                    return switch (code) {
                        case "msg.policy.duplicate.exact" -> "Exact duplicate: identical targets, conditions, and effect";
                        case "msg.policy.duplicate.semantic" -> "Semantic duplicate: equivalent after SpEL normalization";
                        case "msg.policy.duplicate.subset" -> "Subset: existing policy already covers this policy";
                        default -> code;
                    };
                });
        detector = new PolicyDuplicateDetector(policyRepository, roleHierarchy, messageSource);
    }

    private Policy buildPolicyWithCondition(Long id, String name, Policy.Effect effect,
                                             String targetPath, String httpMethod, String expression) {
        // In force: only such a policy decides in place of another
        Policy policy = Policy.builder().id(id).name(name).effect(effect).priority(100).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.NOT_REQUIRED).build();
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("URL").targetIdentifier(targetPath).httpMethod(httpMethod).build();
        policy.getTargets().add(target);

        PolicyRule rule = PolicyRule.builder().policy(policy).description("rule").build();
        PolicyCondition cond = PolicyCondition.builder().rule(rule).expression(expression).build();
        rule.setConditions(Set.of(cond));
        policy.getRules().add(rule);
        return policy;
    }

    private void stubExisting(Policy... policies) {
        when(policyRepository.findAllWithDetails()).thenReturn(List.of(policies));
    }

    @Nested
    @DisplayName("EXACT duplicate detection")
    class ExactDuplicate {

        @Test
        @DisplayName("Same target + same condition + same effect -> EXACT duplicate")
        void identicalPolicy() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).hasSize(1);
            assertThat(dups.get(0).reason()).contains("Exact duplicate");
        }

        @Test
        @DisplayName("A different effect is not an EXACT duplicate")
        void differentEffect() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.DENY,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isEmpty();
        }

        @Test
        @DisplayName("A different condition is not an EXACT duplicate")
        void differentCondition() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_USER')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isEmpty();
        }
    }

    @Nested
    @DisplayName("SEMANTIC duplicate detection")
    class SemanticDuplicate {

        @Test
        @DisplayName("hasRole('ADMIN') vs hasAuthority('ROLE_ADMIN') -> SEMANTIC duplicate")
        void hasRoleVsHasAuthority() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasRole('ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).hasSize(1);
            assertThat(dups.get(0).reason()).contains("Semantic duplicate");
        }

        @Test
        @DisplayName("a role with a quote, a dollar or a backslash is the same role in hasRole and hasAuthority")
        void aRoleWithAQuoteDollarOrBackslashIsTheSameRole() {
            for (String role : List.of("O'Neil", "A$1\\B", "$0")) {
                Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                        "/api/users", "GET", SpelLiteral.hasAuthority("ROLE_" + role));
                stubExisting(existing);
                Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                        "/api/users", "GET", "hasRole(" + SpelLiteral.quote(role) + ")");

                List<DuplicatePolicyDto> dups = detector.detect(candidate);

                assertThat(dups).as(role).hasSize(1);
                assertThat(dups.get(0).reason()).as(role).contains("Semantic duplicate");
            }
        }

        @Test
        @DisplayName("a policy written for a role without the ROLE_ prefix is the same policy when it is written again, or with hasRole")
        void aPolicyForARoleWithoutThePrefixIsFoundAgain() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/users", "GET", SpelLiteral.hasRoleAuthority("O'Neil"));
            stubExisting(existing);

            Policy again = buildPolicyWithCondition(null, "again", Policy.Effect.ALLOW,
                    "/api/users", "GET", SpelLiteral.hasRoleAuthority("O'Neil"));
            Policy withHasRole = buildPolicyWithCondition(null, "with-has-role", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasRole(" + SpelLiteral.quote("O'NEIL") + ")");

            assertThat(detector.detect(again)).hasSize(1);
            assertThat(detector.detect(again).get(0).reason()).contains("Exact duplicate");
            assertThat(detector.detect(withHasRole)).hasSize(1);
            assertThat(detector.detect(withHasRole).get(0).reason()).contains("Semantic duplicate");
        }

        @Test
        @DisplayName("hasRole('ROLE_ADMIN') vs hasAuthority('ROLE_ADMIN') -> SEMANTIC duplicate")
        void hasRoleWithPrefix() {
            Policy existing = buildPolicyWithCondition(1L, "existing", Policy.Effect.ALLOW,
                    "/api/data", "POST", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/data", "POST", "hasRole('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).hasSize(1);
        }
    }

    @Nested
    @DisplayName("SUBSET duplicate detection")
    class SubsetDuplicate {

        @Test
        @DisplayName("An existing policy evaluated before covers both the candidate's targets and conditions -> SUBSET")
        void existingCoversCandidate() {
            Policy existing = Policy.builder().id(1L).name("existing").effect(Policy.Effect.ALLOW).priority(100).isActive(true)
                    .approvalStatus(Policy.ApprovalStatus.NOT_REQUIRED).build();
            PolicyTarget t1 = PolicyTarget.builder().policy(existing).targetType("URL").targetIdentifier("/api/users").httpMethod("GET").build();
            PolicyTarget t2 = PolicyTarget.builder().policy(existing).targetType("URL").targetIdentifier("/api/orders").httpMethod("POST").build();
            existing.getTargets().addAll(Set.of(t1, t2));
            PolicyRule rule = PolicyRule.builder().policy(existing).build();
            PolicyCondition c1 = PolicyCondition.builder().rule(rule).expression("hasAuthority('ROLE_ADMIN')").build();
            PolicyCondition c2 = PolicyCondition.builder().rule(rule).expression("hasAuthority('ROLE_USER')").build();
            rule.setConditions(Set.of(c1, c2));
            existing.getRules().add(rule);
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            candidate.setPriority(200);

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isNotEmpty();
            assertThat(dups.stream().anyMatch(d -> d.reason().contains("Subset"))).isTrue();

            // Evaluated before the existing one, or in no known order, the candidate turns ROLE_USER away.
            for (int priority : List.of(100, 50)) {
                candidate.setPriority(priority);
                assertThat(detector.detect(candidate)).isEmpty();
            }
        }
    }

    @Nested
    @ExtendWith(I18nTestSupport.EnglishLocale.class)
    @DisplayName("Which of two policies can go")
    class WhichOneGoes {

        private static final String USER_READ = "(hasAuthority('ROLE_USER')) and (hasAuthority('READ'))";
        private static final String ADMIN_READ = "(hasAuthority('ROLE_ADMIN')) and (hasAuthority('READ'))";

        private Policy at(int priority, Policy policy) {
            policy.setPriority(priority);
            return policy;
        }

        private Policy allow(long id, String name, String method, String address, String condition) {
            return buildPolicyWithCondition(id, name, Policy.Effect.ALLOW, address, method, condition);
        }

        private Policy deny(long id, String name, String method, String address, String condition) {
            return buildPolicyWithCondition(id, name, Policy.Effect.DENY, address, method, condition);
        }

        private Policy alsoOn(Policy policy, String method, String address) {
            policy.addTarget(PolicyTarget.builder().targetType("URL").targetIdentifier(address).httpMethod(method).build());
            return policy;
        }

        private List<DuplicatePolicyDto> reported(Policy... policies) {
            RoleHierarchy hierarchy = RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER");
            return new PolicyDuplicateDetector(policyRepository, hierarchy, I18nTestSupport.englishMessageSource())
                    .detectAll(List.of(policies));
        }

        @Test
        @DisplayName("the narrow policy goes and the wide one stays, and the sentence names both")
        void theNarrowOneGoes() {
            Policy wide = alsoOn(allow(1L, "S4_WIDE", "ANY", "/s4/a", USER_READ), "ANY", "/s4/b");
            Policy narrow = allow(2L, "S4_NARROW", "GET", "/s4/a", USER_READ);

            assertThat(reported(narrow, wide)).singleElement().satisfies(duplicate -> {
                assertThat(duplicate.redundantPolicyId()).isEqualTo(2L);
                assertThat(duplicate.redundantPolicyName()).isEqualTo("S4_NARROW");
                assertThat(duplicate.keptPolicyId()).isEqualTo(1L);
                assertThat(duplicate.keptPolicyName()).isEqualTo("S4_WIDE");
                assertThat(duplicate.policyIds()).containsExactly(2L, 1L);
                assertThat(duplicate.reason()).startsWith("'S4_NARROW' is not needed: 'S4_WIDE' already decides");
            });
        }

        @Test
        @DisplayName("policies of another HTTP method or another permission are none, whatever their roles")
        void anotherMethodOrPermissionIsNone() {
            assertThat(reported(
                    allow(1L, "read", "GET", "/x", USER_READ),
                    allow(2L, "write", "POST", "/x", "(hasAuthority('ROLE_USER')) and (hasAuthority('WRITE'))"),
                    at(200, allow(3L, "admin-write", "GET", "/x",
                            "(hasAuthority('ROLE_ADMIN')) and (hasAuthority('WRITE'))")))).isEmpty();
        }

        @Test
        @DisplayName("a role above the other with the same permission goes when it is evaluated later, and the roles are named")
        void aRoleAboveGoesWhenItIsLater() {
            assertThat(reported(at(100, allow(1L, "users", "ANY", "/x", USER_READ)),
                    at(200, allow(2L, "admins", "ANY", "/x", ADMIN_READ)))).singleElement().satisfies(duplicate -> {
                assertThat(duplicate.type()).isEqualTo(DuplicateType.HIERARCHY_SUBSUME);
                assertThat(duplicate.redundantPolicyName()).isEqualTo("admins");
                assertThat(duplicate.reason()).endsWith("in the role hierarchy ROLE_ADMIN has what ROLE_USER has.");
            });
            assertThat(reported(at(200, allow(1L, "users", "ANY", "/x", USER_READ)),
                    at(100, allow(2L, "admins", "ANY", "/x", ADMIN_READ)))).isEmpty();
        }

        @Test
        @DisplayName("of two that replace each other the later one goes, and only that one")
        void onlyOneOfTwoGoes() {
            assertThat(reported(at(500, allow(1L, "old", "GET", "/x", USER_READ)),
                    at(100, allow(2L, "new", "GET", "/x", USER_READ))))
                    .extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("old");
            assertThat(reported(allow(1L, "a", "GET", "/x", USER_READ), allow(2L, "b", "GET", "/x", USER_READ),
                    allow(3L, "c", "GET", "/x", USER_READ)))
                    .extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("b", "c");
        }

        @Test
        @DisplayName("a policy evaluated first stays when another one between the two decides otherwise")
        void whatStandsBetweenKeepsTheFirst() {
            Policy narrow = at(100, allow(1L, "narrow", "GET", "/x/a", USER_READ));
            Policy wide = at(300, allow(2L, "wide", "GET", "/x/**", USER_READ));

            assertThat(reported(narrow, wide)).extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("narrow");
            assertThat(reported(narrow, wide, at(200, deny(3L, "deny", "ANY", "/x/a", "hasAuthority('ROLE_TEMP')")))).isEmpty();
            // One that names another request, or another method, is not between them.
            assertThat(reported(narrow, wide, at(200, deny(3L, "deny", "ANY", "/x/b", "hasAuthority('ROLE_TEMP')")),
                    at(200, deny(4L, "deny-post", "POST", "/x/a", "hasAuthority('ROLE_TEMP')"))))
                    .extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("narrow");
        }

        @Test
        @DisplayName("a policy that waits for approval replaces none, and one that adds nothing is told while it waits")
        void aWaitingPolicyReplacesNone() {
            Policy waiting = allow(1L, "waiting", "GET", "/x", USER_READ);
            waiting.setApprovalStatus(Policy.ApprovalStatus.PENDING);

            assertThat(reported(waiting, allow(2L, "in-force", "GET", "/x", USER_READ)))
                    .extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("waiting");
        }

        @Test
        @DisplayName("the same condition on a variable of the address is another one on another address")
        void aConditionOnTheAddressIsComparedOnTheSameAddressOnly() {
            String owner = "#id == authentication.name";

            assertThat(reported(allow(1L, "wide", "GET", "/x/**", owner), allow(2L, "narrow", "GET", "/x/{id}", owner)))
                    .isEmpty();
            assertThat(reported(allow(1L, "a", "GET", "/x/{id}", owner), allow(2L, "b", "GET", "/x/{id}", owner))).hasSize(1);
        }

        @Test
        @DisplayName("the automatic policy of a role and a written one do not replace each other, two automatic ones do")
        void theAutomaticPolicyOfARoleReplacesNoWrittenOne() {
            Policy automatic = at(500, allow(1L, "AUTO_POLICY_FOR_ROLE_USER", "GET", "/x", USER_READ));

            assertThat(reported(automatic, at(600, allow(2L, "written", "GET", "/x", USER_READ)))).isEmpty();
            assertThat(reported(automatic, at(100, allow(2L, "written", "GET", "/x", USER_READ)))).isEmpty();
            assertThat(reported(automatic, at(600, allow(2L, "AUTO_POLICY_FOR_USER", "GET", "/x", USER_READ))))
                    .extracting(DuplicatePolicyDto::redundantPolicyName).containsExactly("AUTO_POLICY_FOR_USER");
        }

        @Test
        @DisplayName("with DENY_OVERRIDES a stricter ALLOW policy denies wherever it stands, so it stays")
        void aStricterPolicyStaysWhereADenialWins() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            PolicyDuplicateDetector strict = new PolicyDuplicateDetector(policyRepository,
                    RoleHierarchyImpl.fromHierarchy("ROLE_ADMIN > ROLE_USER"), I18nTestSupport.englishMessageSource());
            PolicyCombiningProperties settings = new PolicyCombiningProperties();
            settings.setCombiningAlgorithm(CombiningAlgorithm.DENY_OVERRIDES);
            strict.setCombiningProperties(settings);

            assertThat(strict.detectAll(List.of(at(100, allow(1L, "users", "ANY", "/x", USER_READ)),
                    at(200, allow(2L, "admins", "ANY", "/x", ADMIN_READ))))).isEmpty();
        }
    }

    @Nested
    @DisplayName("Filtering and edge cases")
    class EdgeCases {

        @Test
        @DisplayName("A policy is not compared with itself")
        void skipSelf() {
            Policy existing = buildPolicyWithCondition(5L, "policy", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(5L, "policy", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isEmpty();
        }

        @Test
        @DisplayName("Inactive policies are left out of the comparison")
        void skipInactive() {
            Policy existing = buildPolicyWithCondition(1L, "inactive", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");
            existing.setIsActive(false);
            stubExisting(existing);

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isEmpty();
        }

        @Test
        @DisplayName("No duplicate without existing policies")
        void noExisting() {
            stubExisting();

            Policy candidate = buildPolicyWithCondition(null, "candidate", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_ADMIN')");

            List<DuplicatePolicyDto> dups = detector.detect(candidate);

            assertThat(dups).isEmpty();
        }
    }
}
