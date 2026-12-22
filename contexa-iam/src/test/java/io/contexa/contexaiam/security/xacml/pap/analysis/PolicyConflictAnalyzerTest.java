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
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto.Severity;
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

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyConflictAnalyzerTest {

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private MessageSource messageSource;

    private PolicyConflictAnalyzer analyzer;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class))).thenAnswer(inv -> inv.getArgument(0));
        analyzer = new PolicyConflictAnalyzer(policyRepository, messageSource);
    }

    // ── helpers ──────────────────────────────────────────────────

    private Policy buildPolicy(Long id, String name, Policy.Effect effect, boolean active) {
        return Policy.builder()
                .id(id).name(name).effect(effect).priority(100).isActive(active).build();
    }

    private PolicyTarget buildUrlTarget(Policy policy, String path, String httpMethod) {
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("URL")
                .targetIdentifier(path).httpMethod(httpMethod).build();
        policy.getTargets().add(target);
        return target;
    }

    private PolicyTarget buildMethodTarget(Policy policy, String methodId) {
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("METHOD")
                .targetIdentifier(methodId).build();
        policy.getTargets().add(target);
        return target;
    }

    private void stubExisting(Policy... policies) {
        when(policyRepository.findAllWithDetails()).thenReturn(List.of(policies));
    }

    // ── 1. Exact target conflicts ───────────────────────────────

    @Nested
    @DisplayName("Exact target conflict detection")
    class ExactTargetConflict {

        @Test
        @DisplayName("Same URL + same HTTP method + opposite effect -> CRITICAL")
        void sameUrlSameMethodOppositeEffect() {
            Policy existing = buildPolicy(1L, "existing", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "candidate", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.CRITICAL);
            assertThat(conflicts.get(0).existingPolicyName()).isEqualTo("existing");
        }

        @Test
        @DisplayName("Same URL + same HTTP method + same effect -> no conflict")
        void sameUrlSameMethodSameEffect() {
            Policy existing = buildPolicy(1L, "existing", Policy.Effect.ALLOW, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "candidate", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("Same URL + null (ANY) method on both + opposite effect -> CRITICAL")
        void sameUrlBothAnyMethodOppositeEffect() {
            Policy existing = buildPolicy(1L, "existing", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/orders", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "candidate", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/orders", null);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.CRITICAL);
        }

        @Test
        @DisplayName("Same METHOD target + opposite effect -> CRITICAL")
        void sameMethodTargetOppositeEffect() {
            Policy existing = buildPolicy(1L, "existing", Policy.Effect.DENY, true);
            buildMethodTarget(existing, "com.example.Service.doAction()");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "candidate", Policy.Effect.ALLOW, true);
            buildMethodTarget(candidate, "com.example.Service.doAction()");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.CRITICAL);
        }
    }

    // ── 2. Overlapping wildcard patterns ────────────────────────

    @Nested
    @DisplayName("Overlapping wildcard pattern detection")
    class WildcardOverlap {

        @Test
        @DisplayName("Parent wildcard DENY vs child path ALLOW -> HIGH")
        void wildcardParentDenyChildAllow() {
            Policy existing = buildPolicy(1L, "deny-all-users", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users/**", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-me", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users/me", null);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.HIGH);
        }

        @Test
        @DisplayName("Deep wildcard overlap: /api/** DENY vs /api/admin/settings ALLOW -> HIGH")
        void deepWildcardOverlap() {
            Policy existing = buildPolicy(1L, "deny-api", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/**", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-admin", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/admin/settings", null);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.HIGH);
        }

        @Test
        @DisplayName("Wildcards of different paths do not overlap: /api/users/* vs /api/orders/*")
        void noOverlapDifferentPaths() {
            Policy existing = buildPolicy(1L, "deny-users", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users/*", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-orders", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/orders/*", null);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("The candidate's wildcard covers an existing concrete path -> HIGH")
        void candidateWildcardMatchesExistingSpecific() {
            Policy existing = buildPolicy(1L, "allow-specific", Policy.Effect.ALLOW, true);
            buildUrlTarget(existing, "/api/reports/daily", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "deny-reports", Policy.Effect.DENY, true);
            buildUrlTarget(candidate, "/api/reports/**", null);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.HIGH);
        }
    }

    // ── 3. Overlapping HTTP methods ─────────────────────────────

    @Nested
    @DisplayName("Overlapping HTTP method detection")
    class HttpMethodOverlap {

        @Test
        @DisplayName("Same path, ANY vs GET, opposite effect -> MEDIUM")
        void anyVsSpecificMethodOppositeEffect() {
            Policy existing = buildPolicy(1L, "deny-all-methods", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "ANY");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-get", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.MEDIUM);
        }

        @Test
        @DisplayName("Same path, GET vs HEAD, opposite effect -> MEDIUM, whichever is saved first")
        void getVsHeadOppositeEffect() {
            for (List<String> methods : List.of(List.of("GET", "HEAD"), List.of("HEAD", "GET"))) {
                Policy existing = buildPolicy(1L, "existing", Policy.Effect.ALLOW, true);
                buildUrlTarget(existing, "/api/users", methods.get(0));
                stubExisting(existing);
                Policy candidate = buildPolicy(2L, "candidate", Policy.Effect.DENY, true);
                buildUrlTarget(candidate, "/api/users", methods.get(1));

                assertThat(analyzer.analyze(candidate)).as(methods.toString())
                        .extracting(PolicyConflictDto::severity).containsExactly(Severity.MEDIUM);
            }
        }

        @Test
        @DisplayName("Same path, null (ANY) vs POST, opposite effect -> MEDIUM")
        void nullVsSpecificMethodOppositeEffect() {
            Policy existing = buildPolicy(1L, "deny-any", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/data", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-post", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/data", "POST");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.MEDIUM);
        }

        @Test
        @DisplayName("Same path, GET vs POST, opposite effect -> no conflict (methods differ)")
        void differentSpecificMethods() {
            Policy existing = buildPolicy(1L, "deny-get", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-post", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "POST");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("ALL is treated the same as ANY")
        void allTreatedAsAny() {
            Policy existing = buildPolicy(1L, "deny-all", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/items", "ALL");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-delete", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/items", "DELETE");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.MEDIUM);
        }
    }

    // ── 4. Leaving out the policy itself and inactive policies ───

    @Nested
    @DisplayName("Leaving out the policy itself and inactive policies")
    class FilteringTests {

        @Test
        @DisplayName("On update, a conflict with the policy itself is ignored")
        void skipSelfOnUpdate() {
            Policy existing = buildPolicy(5L, "my-policy", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(5L, "my-policy", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("Inactive existing policies are left out of the conflict check")
        void skipInactivePolicies() {
            Policy existing = buildPolicy(1L, "inactive-deny", Policy.Effect.DENY, false);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-users", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }
    }

    // ── 5. Edge cases ───────────────────────────────────────────

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("A candidate policy without targets -> no conflict")
        void candidateNoTargets() {
            Policy existing = buildPolicy(1L, "existing", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "no-target", Policy.Effect.ALLOW, true);

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("No conflict without existing policies")
        void noExistingPolicies() {
            stubExisting();

            Policy candidate = buildPolicy(null, "candidate", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }

        @Test
        @DisplayName("Conflicts with several existing policies are detected at once")
        void multipleConflicts() {
            Policy deny1 = buildPolicy(1L, "deny-users", Policy.Effect.DENY, true);
            buildUrlTarget(deny1, "/api/users", "GET");

            Policy deny2 = buildPolicy(2L, "deny-orders", Policy.Effect.DENY, true);
            buildUrlTarget(deny2, "/api/orders", "POST");

            stubExisting(deny1, deny2);

            Policy candidate = buildPolicy(null, "allow-both", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");
            buildUrlTarget(candidate, "/api/orders", "POST");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(2);
            assertThat(conflicts).allMatch(c -> c.severity() == Severity.CRITICAL);
        }

        @Test
        @DisplayName("When an existing policy has several targets, only the matching target conflicts")
        void multipleTargetsOnExisting() {
            Policy existing = buildPolicy(1L, "deny-both", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            buildUrlTarget(existing, "/api/admin", "POST");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-admin", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/admin", "POST");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.CRITICAL);
        }
    }

    // ── 6. Combined wildcard and method overlap ─────────────────

    @Nested
    @DisplayName("Combined wildcard and HTTP method overlap")
    class CombinedOverlap {

        @Test
        @DisplayName("Wildcard path + ANY method vs concrete path + specific method -> HIGH (the wildcard takes precedence)")
        void wildcardPathAnyMethodVsSpecific() {
            Policy existing = buildPolicy(1L, "deny-wildcard", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/**", null);
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-specific", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users/123", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            assertThat(conflicts.get(0).severity()).isEqualTo(Severity.HIGH);
        }

        @Test
        @DisplayName("Wildcard path + specific method vs concrete path + another method -> no conflict")
        void wildcardPathSpecificMethodVsDifferentMethod() {
            Policy existing = buildPolicy(1L, "deny-wildcard-get", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users/*", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-post", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users/1", "POST");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).isEmpty();
        }
    }

    // ── 7. Accuracy of the conflict description ─────────────────

    @Nested
    @DisplayName("Accuracy of the conflict description")
    class DescriptionTests {

        @Test
        @DisplayName("The conflict description holds both effect names and the target path")
        void descriptionContainsEffectsAndPaths() {
            Policy existing = buildPolicy(1L, "deny-users", Policy.Effect.DENY, true);
            buildUrlTarget(existing, "/api/users", "GET");
            stubExisting(existing);

            Policy candidate = buildPolicy(null, "allow-users", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, "/api/users", "GET");

            List<PolicyConflictDto> conflicts = analyzer.analyze(candidate);

            assertThat(conflicts).hasSize(1);
            PolicyConflictDto conflict = conflicts.get(0);
            assertThat(conflict.conflictDescription()).contains("msg.policy.conflict.description");
        }
    }

    @Nested
    @DisplayName("Patterns that only look alike")
    class Overlap {

        private List<PolicyConflictDto> between(String denied, String allowed) {
            Policy existing = buildPolicy(1L, "deny", Policy.Effect.DENY, true);
            buildUrlTarget(existing, denied, "GET");
            stubExisting(existing);
            Policy candidate = buildPolicy(null, "allow", Policy.Effect.ALLOW, true);
            buildUrlTarget(candidate, allowed, "GET");
            return analyzer.analyze(candidate);
        }

        @Test
        @DisplayName("two addresses under one parent are no conflict")
        void siblingsAreNoConflict() {
            assertThat(between("/api/v1/orders/**", "/api/v1/users/**")).isEmpty();
        }

        @Test
        @DisplayName("two patterns with one request in common are a conflict")
        void patternsThatCrossAreAConflict() {
            assertThat(between("/cf/a/*", "/cf/*/b")).hasSize(1);
        }
    }
}
