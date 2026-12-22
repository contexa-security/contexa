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
package io.contexa.contexaiam.security.xacml.pdp.translator;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A policy condition keeps its structure when bare authority names are wrapped, so grouping and operator
 * precedence mean what the author wrote.
 */
class PolicyExpressionConverterNormalizeTest {

    @Test
    @DisplayName("Grouping and precedence are kept")
    void groupingAndPrecedenceAreKept() {
        String condition = "hasRole('ADMIN') and (isAllowed() or isPendingAnalysis())";

        String normalized = PolicyExpressionConverter.normalize(condition);

        assertThat(normalized).isEqualTo(condition);
        // Not an administrator, analysis pending: the condition must not hold.
        assertThat(evaluate(normalized, Set.of(), false, true)).isFalse();
        assertThat(evaluate(normalized, Set.of("ADMIN"), false, true)).isTrue();
    }

    @Test
    @DisplayName("Nested calls with and inside parentheses stay intact")
    void nestedCallsWithAndInsideParenthesesStayIntact() {
        String condition = "!isDelegatedAgent() or (delegationAllowsOperation('export') and delegationAllowsResource('/a'))";

        assertThat(PolicyExpressionConverter.normalize(condition)).isEqualTo(condition);
    }

    @Test
    @DisplayName("Bare authority names are wrapped and everything else is left alone")
    void bareAuthorityNamesAreWrappedAndEverythingElseIsLeftAlone() {
        assertThat(PolicyExpressionConverter.normalize("ROLE_ADMIN")).isEqualTo("hasAuthority('ROLE_ADMIN')");
        assertThat(PolicyExpressionConverter.normalize("ROLE_ADMIN or hasRole('MANAGER')"))
                .isEqualTo("hasAuthority('ROLE_ADMIN') or hasRole('MANAGER')");
        assertThat(PolicyExpressionConverter.normalize("ROLE_A OR (ROLE_B AND hasActionIn('ALLOW', 'CHALLENGE'))"))
                .isEqualTo("hasAuthority('ROLE_A') OR (hasAuthority('ROLE_B') AND hasActionIn('ALLOW', 'CHALLENGE'))");
        assertThat(PolicyExpressionConverter.normalize("T(java.time.DayOfWeek).MONDAY == T(java.time.LocalDate).now().getDayOfWeek()"))
                .isEqualTo("T(java.time.DayOfWeek).MONDAY == T(java.time.LocalDate).now().getDayOfWeek()");
        assertThat(PolicyExpressionConverter.normalize("hasAuthority('it''s ROLE_X') and ROLE_Y"))
                .isEqualTo("hasAuthority('it''s ROLE_X') and hasAuthority('ROLE_Y')");
        assertThat(PolicyExpressionConverter.normalize("permitAll")).isEqualTo("permitAll");
        assertThat(PolicyExpressionConverter.normalize(" ")).isEqualTo("permitAll");
    }

    @Test
    @DisplayName("A bare authority name may hold digits, and a word that begins with one is none")
    void aBareAuthorityNameMayHoldDigits() {
        assertThat(PolicyExpressionConverter.normalize("ROLE_LEVEL2 or ROLE_2FA"))
                .isEqualTo("hasAuthority('ROLE_LEVEL2') or hasAuthority('ROLE_2FA')");
        assertThat(PolicyExpressionConverter.isAuthorityName("2FA")).isFalse();
        assertThat(PolicyExpressionConverter.isAuthorityName("AND")).isFalse();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "isAuthenticated() or hasPermission(#id, 'X', 'READ')               | isAuthenticated()  | permitAll",
            "hasPermission(#id, 'X', 'READ') or isAuthenticated()               | isAuthenticated()  | permitAll",
            "hasRole('A') and hasPermission(#id, 'X', 'READ')                   | hasRole('A')       | hasRole('A')",
            "hasRole('A') and (hasPermission(#id, 'READ') or hasRole('B'))      | (hasRole('A') and hasRole('B')) | hasRole('A')",
            "hasPermission(#id, 'X', 'READ')                                    | denyAll            | permitAll",
            "!hasPermission(#id, 'X', 'READ')                                   | denyAll            | permitAll",
            "hasPermission(#id, concat('a)', 'b')) and hasRole('A')             | hasRole('A')       | hasRole('A')",
            "hasRole('hasPermission(x)') and hasRole('A')                       | hasRole('hasPermission(x)') and hasRole('A') | hasRole('hasPermission(x)') and hasRole('A')"
    })
    @DisplayName("What stands beside a permission check decides for a URL; under DENY an \"or\" with one applies to all")
    void whatStandsBesideAPermissionCheckDecides(String condition, String allow, String deny) {
        assertThat(toExpression(Policy.Effect.ALLOW, condition)).isEqualTo(allow);
        assertThat(toExpression(Policy.Effect.DENY, condition)).isEqualTo(deny);
    }

    private static String toExpression(Policy.Effect effect, String condition) {
        Policy policy = Policy.builder().name("p").effect(effect).build();
        PolicyRule rule = PolicyRule.builder().policy(policy).build();
        rule.setConditions(Set.of(PolicyCondition.builder().rule(rule).expression(condition).build()));
        policy.getRules().add(rule);
        return new PolicyExpressionConverter().toExpression(policy);
    }

    /** Evaluates the condition against a root with the given roles and zero trust state. */
    private static boolean evaluate(String expression, Set<String> roles, boolean allowed, boolean pending) {
        StandardEvaluationContext context = new StandardEvaluationContext(new Root(roles, allowed, pending));
        return Boolean.TRUE.equals(new SpelExpressionParser().parseExpression(expression).getValue(context, Boolean.class));
    }

    public record Root(Set<String> roles, boolean allowed, boolean pending) {

        public boolean hasRole(String role) {
            return roles.contains(role);
        }

        public boolean isAllowed() {
            return allowed;
        }

        public boolean isPendingAnalysis() {
            return pending;
        }
    }
}
