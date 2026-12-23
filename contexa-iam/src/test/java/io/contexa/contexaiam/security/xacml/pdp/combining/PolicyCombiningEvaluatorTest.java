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
package io.contexa.contexaiam.security.xacml.pdp.combining;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator.CombinedDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyCombiningEvaluatorTest {

    private PolicyCombiningEvaluator evaluator;

    private static final AuthorizationDecision ALLOW = new AuthorizationDecision(true);
    private static final AuthorizationDecision DENY = new AuthorizationDecision(false);
    private static final AuthorizationDecision ROLE_ALLOW = new RoleGrantDecision(true);
    private static final AuthorizationDecision ROLE_DENY = new RoleGrantDecision(false);

    @BeforeEach
    void setUp() {
        evaluator = new PolicyCombiningEvaluator();
    }

    @Nested
    @DisplayName("Automatic policies of roles")
    class RoleGrants {

        @ParameterizedTest
        @EnumSource(CombiningAlgorithm.class)
        @DisplayName("one role that lets the user in is enough, whichever policy is asked first")
        void oneGrantingRoleIsEnough(CombiningAlgorithm algorithm) {
            assertThat(evaluator.evaluate(List.of(ROLE_DENY, ROLE_ALLOW), algorithm).isGranted()).isTrue();
            assertThat(evaluator.evaluate(List.of(ROLE_ALLOW, ROLE_DENY), algorithm).isGranted()).isTrue();
        }

        @ParameterizedTest
        @EnumSource(CombiningAlgorithm.class)
        @DisplayName("without a role that lets the user in they deny, also where nothing matching permits")
        void noGrantingRoleDenies(CombiningAlgorithm algorithm) {
            CombinedDecision combined = evaluator.combine(
                    List.of(ROLE_DENY, ROLE_DENY), algorithm, NoPolicyDecision.PERMIT);

            assertThat(combined.decision().isGranted()).isFalse();
            assertThat(combined.noPolicyDecisionApplied()).isFalse();
        }

        @Test
        @DisplayName("a written policy keeps its place: a DENY before the roles denies, and a later ALLOW opens nothing")
        void aWrittenPolicyKeepsItsPlace() {
            assertThat(evaluator.evaluate(List.of(DENY, ROLE_ALLOW), CombiningAlgorithm.FIRST_APPLICABLE).isGranted())
                    .isFalse();
            assertThat(evaluator.evaluate(List.of(ROLE_DENY, ALLOW), CombiningAlgorithm.FIRST_APPLICABLE).isGranted())
                    .isFalse();
            assertThat(evaluator.evaluate(List.of(ROLE_DENY, ROLE_ALLOW, DENY), CombiningAlgorithm.DENY_OVERRIDES)
                    .isGranted()).isFalse();
        }

        @Test
        @DisplayName("only an ALLOW policy named as the automatic policy of a role is one")
        void onlyTheAutomaticPolicyOfARoleGrantsByRole() {
            Policy automatic = Policy.builder().name(Policy.AUTOMATIC_NAME_PREFIX + "ROLE_USER")
                    .effect(Policy.Effect.ALLOW).build();
            Policy deny = Policy.builder().name(Policy.AUTOMATIC_NAME_PREFIX + "ROLE_USER")
                    .effect(Policy.Effect.DENY).build();
            Policy written = Policy.builder().name("orders").effect(Policy.Effect.ALLOW).build();

            assertThat(PolicyCombiningEvaluator.applyEffect(automatic, false)).isInstanceOf(RoleGrantDecision.class);
            assertThat(PolicyCombiningEvaluator.applyEffect(deny, true)).isNotInstanceOf(RoleGrantDecision.class);
            assertThat(PolicyCombiningEvaluator.applyEffect(written, false)).isNotInstanceOf(RoleGrantDecision.class);
        }
    }

    @Nested
    @DisplayName("DENY_OVERRIDES algorithm")
    class DenyOverrides {

        @Test
        @DisplayName("ALLOW when every policy is ALLOW")
        void allAllowResultsInAllow() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(ALLOW, ALLOW, ALLOW), CombiningAlgorithm.DENY_OVERRIDES);
            assertThat(result.isGranted()).isTrue();
        }

        @Test
        @DisplayName("DENY when any decision is DENY")
        void anyDenyResultsInDeny() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(ALLOW, DENY, ALLOW), CombiningAlgorithm.DENY_OVERRIDES);
            assertThat(result.isGranted()).isFalse();
        }

        @Test
        @DisplayName("DENY even when DENY comes first")
        void denyFirstStillDenies() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, ALLOW), CombiningAlgorithm.DENY_OVERRIDES);
            assertThat(result.isGranted()).isFalse();
        }
    }

    @Nested
    @DisplayName("PERMIT_OVERRIDES algorithm")
    class PermitOverrides {

        @Test
        @DisplayName("ALLOW when any decision is ALLOW")
        void anyAllowResultsInAllow() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, ALLOW, DENY), CombiningAlgorithm.PERMIT_OVERRIDES);
            assertThat(result.isGranted()).isTrue();
        }

        @Test
        @DisplayName("DENY when every policy is DENY")
        void allDenyResultsInDeny() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, DENY), CombiningAlgorithm.PERMIT_OVERRIDES);
            assertThat(result.isGranted()).isFalse();
        }
    }

    @Nested
    @DisplayName("FIRST_APPLICABLE algorithm")
    class FirstApplicable {

        @Test
        @DisplayName("The first decision is returned")
        void firstDecisionReturned() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, ALLOW), CombiningAlgorithm.FIRST_APPLICABLE);
            assertThat(result.isGranted()).isFalse();
        }

        @Test
        @DisplayName("When the first is ALLOW the rest are ignored")
        void firstAllowIgnoresRest() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(ALLOW, DENY), CombiningAlgorithm.FIRST_APPLICABLE);
            assertThat(result.isGranted()).isTrue();
        }
    }

    @Nested
    @DisplayName("DENY_UNLESS_PERMIT algorithm")
    class DenyUnlessPermit {

        @Test
        @DisplayName("DENY without an explicit ALLOW")
        void noAllowResultsInDeny() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, DENY), CombiningAlgorithm.DENY_UNLESS_PERMIT);
            assertThat(result.isGranted()).isFalse();
        }

        @Test
        @DisplayName("ALLOW when there is an ALLOW")
        void allowPresent() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(DENY, ALLOW), CombiningAlgorithm.DENY_UNLESS_PERMIT);
            assertThat(result.isGranted()).isTrue();
        }
    }

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("ALLOW for an empty decision list (no policy = allow)")
        void emptyDecisions() {
            AuthorizationDecision result = evaluator.evaluate(
                    List.of(), CombiningAlgorithm.DENY_OVERRIDES);
            assertThat(result.isGranted()).isTrue();
        }

        @Test
        @DisplayName("A single decision gives the same result under every algorithm")
        void singleDecision() {
            for (CombiningAlgorithm alg : CombiningAlgorithm.values()) {
                AuthorizationDecision allow = evaluator.evaluate(List.of(ALLOW), alg);
                assertThat(allow.isGranted()).isTrue();
                AuthorizationDecision deny = evaluator.evaluate(List.of(DENY), alg);
                assertThat(deny.isGranted()).isFalse();
            }
        }
    }

    @Nested
    @DisplayName("NotApplicable (null) decisions")
    class NotApplicableDecisions {

        private List<AuthorizationDecision> decisions(AuthorizationDecision... values) {
            return Arrays.asList(values);
        }

        @Test
        @DisplayName("NotApplicable is left out of the combination and the remaining decisions decide")
        void notApplicableIsExcluded() {
            for (CombiningAlgorithm alg : CombiningAlgorithm.values()) {
                assertThat(evaluator.evaluate(decisions(null, ALLOW), alg, NoPolicyDecision.DENY).isGranted())
                        .isTrue();
                assertThat(evaluator.evaluate(decisions(null, DENY), alg, NoPolicyDecision.PERMIT).isGranted())
                        .isFalse();
            }
        }

        @Test
        @DisplayName("FIRST_APPLICABLE uses the first applicable decision")
        void firstApplicableSkipsNotApplicable() {
            assertThat(evaluator.evaluate(decisions(null, DENY, ALLOW),
                    CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.PERMIT).isGranted()).isFalse();
            assertThat(evaluator.evaluate(decisions(null, ALLOW, DENY),
                    CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.DENY).isGranted()).isTrue();
        }

        @Test
        @DisplayName("When all are NotApplicable, only DENY_UNLESS_PERMIT denies and the others apply the no-match default")
        void allNotApplicable() {
            assertThat(evaluator.evaluate(decisions(null, null),
                    CombiningAlgorithm.DENY_UNLESS_PERMIT, NoPolicyDecision.PERMIT).isGranted()).isFalse();
            assertThat(evaluator.evaluate(decisions(null, null),
                    CombiningAlgorithm.PERMIT_OVERRIDES, NoPolicyDecision.PERMIT).isGranted()).isTrue();
            assertThat(evaluator.evaluate(decisions(null, null),
                    CombiningAlgorithm.DENY_OVERRIDES, NoPolicyDecision.PERMIT).isGranted()).isTrue();
            assertThat(evaluator.evaluate(decisions(null, null),
                    CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.PERMIT).isGranted()).isTrue();
            assertThat(evaluator.evaluate(decisions(null, null),
                    CombiningAlgorithm.PERMIT_OVERRIDES, NoPolicyDecision.DENY).isGranted()).isFalse();
        }

        @Test
        @DisplayName("Without a matching policy every algorithm uses the no-match default")
        void noMatchingPolicyUsesDefault() {
            for (CombiningAlgorithm alg : CombiningAlgorithm.values()) {
                assertThat(evaluator.evaluate(List.of(), alg, NoPolicyDecision.PERMIT).isGranted()).isTrue();
                assertThat(evaluator.evaluate(List.of(), alg, NoPolicyDecision.DENY).isGranted()).isFalse();
            }
        }
    }

    @Nested
    @DisplayName("Combined decision details")
    class CombinedDecisionDetails {

        @Test
        @DisplayName("The no-matching-policy decision is reported as applied only when no policy applied")
        void reportsWhenTheNoPolicyDecisionApplied() {
            CombinedDecision noPolicy = evaluator.combine(List.of(), null, NoPolicyDecision.DENY);
            CombinedDecision notApplicable = evaluator.combine(
                    Arrays.<AuthorizationDecision>asList(null, null), CombiningAlgorithm.PERMIT_OVERRIDES, NoPolicyDecision.PERMIT);
            CombinedDecision denyUnlessPermit = evaluator.combine(
                    Arrays.<AuthorizationDecision>asList(null, null), CombiningAlgorithm.DENY_UNLESS_PERMIT, NoPolicyDecision.PERMIT);
            CombinedDecision applied = evaluator.combine(
                    Arrays.asList(null, DENY), CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.PERMIT);

            assertThat(noPolicy.decision().isGranted()).isFalse();
            assertThat(noPolicy.noPolicyDecisionApplied()).isTrue();
            assertThat(noPolicy.algorithm()).isEqualTo(CombiningAlgorithm.FIRST_APPLICABLE);
            assertThat(noPolicy.noPolicyDecision()).isEqualTo(NoPolicyDecision.DENY);
            assertThat(notApplicable.decision().isGranted()).isTrue();
            assertThat(notApplicable.noPolicyDecisionApplied()).isTrue();
            assertThat(denyUnlessPermit.decision().isGranted()).isFalse();
            assertThat(denyUnlessPermit.noPolicyDecisionApplied()).isFalse();
            assertThat(applied.decision().isGranted()).isFalse();
            assertThat(applied.noPolicyDecisionApplied()).isFalse();
        }

        @Test
        @DisplayName("ALLOW yields Permit or Deny and DENY yields Deny or NotApplicable")
        void appliesPolicyEffects() {
            assertThat(PolicyCombiningEvaluator.applyEffect(Policy.Effect.ALLOW, true).isGranted()).isTrue();
            assertThat(PolicyCombiningEvaluator.applyEffect(Policy.Effect.ALLOW, false).isGranted()).isFalse();
            assertThat(PolicyCombiningEvaluator.applyEffect(Policy.Effect.DENY, true).isGranted()).isFalse();
            assertThat(PolicyCombiningEvaluator.applyEffect(Policy.Effect.DENY, false)).isNull();
        }
    }

    @Nested
    @DisplayName("AUTHENTICATED: no policy applies, a signed-in principal passes")
    class SignedInWhenNoPolicyApplies {

        private final Authentication user = UsernamePasswordAuthenticationToken.authenticated(
                "user", null, AuthorityUtils.createAuthorityList("ROLE_USER"));
        private final Authentication anonymous = new AnonymousAuthenticationToken(
                "key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        private final Authentication notAuthenticated = new TestingAuthenticationToken("user", null);

        @Test
        @DisplayName("Without a matching policy a signed-in user passes and anyone else does not")
        void noMatchingPolicy() {
            assertThat(evaluator.combine(List.of(), CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.AUTHENTICATED, user)
                    .decision().isGranted()).isTrue();
            assertThat(evaluator.combine(List.of(), CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.AUTHENTICATED, anonymous)
                    .decision().isGranted()).isFalse();
            assertThat(evaluator.combine(List.of(), CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.AUTHENTICATED,
                    notAuthenticated).decision().isGranted()).isFalse();
            assertThat(evaluator.combine(List.of(), CombiningAlgorithm.FIRST_APPLICABLE, NoPolicyDecision.AUTHENTICATED, null)
                    .decision().isGranted()).isFalse();
        }

        @Test
        @DisplayName("Without a principal AUTHENTICATED grants nothing, PERMIT and DENY answer as before")
        void withoutAPrincipal() {
            assertThat(evaluator.combine(List.of(), null, NoPolicyDecision.AUTHENTICATED).decision().isGranted()).isFalse();
            assertThat(evaluator.evaluate(List.of(), null, NoPolicyDecision.AUTHENTICATED).isGranted()).isFalse();
            assertThat(evaluator.combine(List.of(), null, NoPolicyDecision.PERMIT, anonymous).decision().isGranted()).isTrue();
            assertThat(evaluator.combine(List.of(), null, NoPolicyDecision.DENY, user).decision().isGranted()).isFalse();
        }

        @Test
        @DisplayName("Only NotApplicable decisions fall back to the decision; DENY_UNLESS_PERMIT still denies")
        void notApplicableOnly() {
            List<AuthorizationDecision> notApplicable = Arrays.asList(null, null);
            CombinedDecision signedIn = evaluator.combine(notApplicable, CombiningAlgorithm.DENY_OVERRIDES,
                    NoPolicyDecision.AUTHENTICATED, user);
            assertThat(signedIn.decision().isGranted()).isTrue();
            assertThat(signedIn.noPolicyDecisionApplied()).isTrue();
            assertThat(signedIn.noPolicyDecision()).isEqualTo(NoPolicyDecision.AUTHENTICATED);
            assertThat(evaluator.combine(notApplicable, CombiningAlgorithm.DENY_OVERRIDES,
                    NoPolicyDecision.AUTHENTICATED, anonymous).decision().isGranted()).isFalse();
            assertThat(evaluator.combine(notApplicable, CombiningAlgorithm.DENY_UNLESS_PERMIT,
                    NoPolicyDecision.AUTHENTICATED, user).decision().isGranted()).isFalse();
        }

        @Test
        @DisplayName("An applicable policy decides whoever asks")
        void applicablePolicyDecides() {
            assertThat(evaluator.combine(List.of(DENY), CombiningAlgorithm.FIRST_APPLICABLE,
                    NoPolicyDecision.AUTHENTICATED, user).decision().isGranted()).isFalse();
            assertThat(evaluator.combine(List.of(ALLOW), CombiningAlgorithm.FIRST_APPLICABLE,
                    NoPolicyDecision.AUTHENTICATED, anonymous).decision().isGranted()).isTrue();
        }
    }
}
