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
package io.contexa.contexaiam.security.xacml.pdp.evaluation;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyTranslator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.expression.spel.support.StandardEvaluationContext;

import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PolicyExpressionValidatorTest {

    @Nested
    @DisplayName("Rejected constructs")
    class Rejected {

        @ParameterizedTest
        @ValueSource(strings = {
                "T(java.lang.Runtime).getRuntime().exec('calc')",
                "T(java.lang.System).exit(0)",
                "T(java.lang.Class).forName('java.lang.Runtime')",
                "T(int) != null",
                "new java.lang.ProcessBuilder('calc').start()",
                "new String('x') != null",
                "''.getClass().forName('java.lang.Runtime')",
                "''.class.forName('java.lang.Runtime')",
                "#this.class.classLoader != null",
                "''['class'] != null",
                "@systemSettingsService.getSettings() != null",
                "authentication.authenticated = false",
                "principal.toString().getClass() != null",
                "Runtime.getRuntime()",
                "java.lang.System.exit(0)",
                "exec('malicious')",
                "T(java.time.LocalTime).forName('java.lang.Runtime') != null"
        })
        void forbiddenConstructsAreRejected(String expression) {
            assertThat(PolicyExpressionValidator.findViolation(expression)).isPresent();
            assertThatThrownBy(() -> PolicyExpressionValidator.validate(expression))
                    .isInstanceOf(UnsafePolicyExpressionException.class)
                    .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).isParseFailure()).isFalse())
                    .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).getMessageKey())
                            .isEqualTo("msg.policy.spel.dangerous"));
        }

        @Test
        @DisplayName("Unparseable and blank expressions are rejected as invalid")
        void unparseableExpressionIsInvalid() {
            for (String expression : new String[]{"hasRole('ADMIN') and", "( )", " "}) {
                assertThatThrownBy(() -> PolicyExpressionValidator.validate(expression))
                        .isInstanceOf(UnsafePolicyExpressionException.class)
                        .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).getMessageKey())
                                .isEqualTo("msg.policy.spel.invalid"));
            }
        }

        @Test
        @DisplayName("Policy validation reports the first rejected condition")
        void policyWithDangerousConditionIsRejected() {
            Policy policy = Policy.builder().name("p").effect(Policy.Effect.ALLOW).build();
            PolicyRule rule = PolicyRule.builder().policy(policy).build();
            rule.setConditions(Set.of(
                    PolicyCondition.builder().rule(rule).expression("T(java.lang.Runtime).getRuntime() != null").build()));
            policy.getRules().add(rule);

            assertThatThrownBy(() -> PolicyExpressionValidator.validatePolicy(policy))
                    .isInstanceOf(UnsafePolicyExpressionException.class)
                    .hasMessageContaining("java.lang.Runtime");
        }

        @Test
        @DisplayName("A template parameter that breaks out of its quotes is rejected after formatting")
        void injectedTemplateParameterIsRejected() {
            String formatted = String.format("hasIpAddress(%s)",
                    "'10.0.0.1') or T(java.lang.Runtime).getRuntime().exec('calc') != null or hasIpAddress('10.0.0.2'");

            assertThat(PolicyExpressionValidator.findViolation(formatted)).isPresent();
        }

        @Test
        @DisplayName("Dangerous condition templates are rejected")
        void dangerousTemplateIsRejected() {
            assertThat(PolicyExpressionValidator.findTemplateViolation(
                    "T(java.lang.Runtime).getRuntime().exec(%s) != null")).isPresent();
            assertThatThrownBy(() -> PolicyExpressionValidator.validateTemplate("''.getClass().forName(%s)"))
                    .isInstanceOf(UnsafePolicyExpressionException.class);
        }
    }

    @Nested
    @DisplayName("A new condition no request can satisfy")
    class NewConditions {

        @ParameterizedTest
        @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
                "hasRol('ADMIN')                                         | msg.policy.spel.unknown.function | hasRol",
                "hasRole('ADMIN') and isAdmim()                          | msg.policy.spel.unknown.function | isAdmim",
                "#ai.isAlowed()                                          | msg.policy.spel.unknown.function | isAlowed",
                "admin                                                   | msg.policy.spel.unknown.name     | admin",
                "hasRole(ADMIN) or finance                               | msg.policy.spel.unknown.name     | finance",
                "hasRole()                                               | msg.policy.spel.argument.count   | hasRole()",
                "hasIpAddress('192.168.1.0/24','10.0.0.1')               | msg.policy.spel.argument.count   | hasIpAddress('192.168.1.0/24','10.0.0.1')",
                "hasIpAddress('192.168.1.300')                           | msg.policy.spel.ip               | 192.168.1.300",
                "hasRole('A') or hasIpAddress('10.0.0.0/99')             | msg.policy.spel.ip               | 10.0.0.0/99",
                "principal.username matches '[a-z'                       | msg.policy.spel.pattern          | [a-z",
                "T(java.time.LocalTime).now().isAfter(T(java.time.LocalTime).parse('9:00')) | msg.policy.spel.value | T(java.time.LocalTime).parse('9:00')",
                "T(java.time.LocalDate).now().isAfter(T(java.time.LocalDate).parse('2026-13-01')) | msg.policy.spel.value | T(java.time.LocalDate).parse('2026-13-01')",
                "T(java.time.LocalDate).now().dayOfWeek == T(java.time.DayOfWeek).SUNDY | msg.policy.spel.value | T(java.time.DayOfWeek).SUNDY",
                "isAuthenticated() and !admin                            | msg.policy.spel.unknown.name     | admin"
        })
        @DisplayName("is refused with what is wrong, and keeps its meaning when it is stored already")
        void isRefusedWithWhatIsWrong(String expression, String messageKey, String value) {
            assertThatThrownBy(() -> PolicyExpressionValidator.validateNew(expression))
                    .isInstanceOf(UnsafePolicyExpressionException.class)
                    .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).getMessageKey()).isEqualTo(messageKey))
                    .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).getReason()).isEqualTo(value));
            assertThat(PolicyExpressionValidator.findViolation(expression)).isEmpty();
        }

        @ParameterizedTest
        @ValueSource(strings = {
                "T(java.time.LocalTime).now().isAfter(T(java.time.LocalTime).parse('09:00'))",
                "T(java.time.LocalDate).now().isBefore(T(java.time.LocalDate).parse('2026-12-31'))",
                "hasIpAddress('2001:db8::/32')",
                "hasIpAddress('10.0.0.1')",
                "principal.username matches '[a-z]+'",
                "authentication.name == 'alice'",
                "hasAnyAuthority('A')",
                "hasAllRoles('A', 'B')",
                "ROLE_LEVEL2",
                "httpMethod == 'GET'",
                "isAgentIn('a', 'b') and delegationChainDepthAtMost(1)",
                "hasPermission(returnObject, 'READ')",
                "#order.items.?[price > 10].size() > 0",
                "{'a', 'b'}.contains(authentication.name)",
                "#owner?.name == authentication.name",
                "rememberMe or fullyAuthenticated",
                "hasPermission(#id, 'ORDER', read)",
                "{alice: 'A', bob: 'B'}[authentication.name] == 'A'"
        })
        @DisplayName("is not taken for one that asks something of the request")
        void conditionsThatAskTheRequestAreKept(String expression) {
            assertThatCode(() -> PolicyExpressionValidator.validateNew(expression)).doesNotThrowAnyException();
        }

        @Test
        @DisplayName("a condition as long as the column is read, also with little stack left")
        void aConditionAsLongAsTheColumnIsRead() throws Exception {
            String expression = "hasAuthority('ROLE_LARGE') and (" + anyOfPermissions(3800) + ")";
            assertThat(expression).hasSizeBetween(90_000, PolicyExpressionParsers.CONDITION_MAX);
            Policy policy = Policy.builder().name("p").effect(Policy.Effect.ALLOW).build();
            PolicyRule rule = PolicyRule.builder().policy(policy).build();
            rule.setConditions(Set.of(PolicyCondition.builder().rule(rule).expression(expression).build()));
            policy.getRules().add(rule);
            AtomicReference<Throwable> failure = new AtomicReference<>();
            Thread small = new Thread(null, () -> {
                PolicyExpressionValidator.validateNew(expression);
                PolicyConditionNames.of(expression);
                new PolicyTranslator(null, null, null, List.of()).translatePolicyToString(policy);
                Set<String> holds = Set.of("ROLE_LARGE", "P3799");
                assertThat(PolicyExpressionParsers.create().parseExpression(expression)
                        .getValue(new StandardEvaluationContext(new Authorities(holds)))).isEqualTo(true);
            }, "small-stack", 256 * 1024);
            small.setUncaughtExceptionHandler((thread, thrown) -> failure.set(thrown));
            small.start();
            small.join();

            assertThat(failure.get()).isNull();
        }

        @Test
        @DisplayName("a row of more parts than can be evaluated is refused, and is kept when it is grouped")
        void aRowOfTooManyPartsIsRefused() {
            String row = IntStream.range(0, 500).mapToObj(i -> "hasRole('R" + i + "')").collect(Collectors.joining(" or "));

            assertThatThrownBy(() -> PolicyExpressionValidator.validateNew(row))
                    .isInstanceOf(UnsafePolicyExpressionException.class)
                    .satisfies(e -> assertThat(((UnsafePolicyExpressionException) e).getMessageKey())
                            .isEqualTo("msg.policy.spel.too.deep"));
            assertThat(PolicyExpressionValidator.findViolation(row)).isEmpty();
            assertThatCode(() -> PolicyExpressionValidator.validateNew(anyOfPermissions(500))).doesNotThrowAnyException();
        }

        private String anyOfPermissions(int count) {
            return SpelLiteral.anyOf(IntStream.range(0, count).mapToObj(i -> SpelLiteral.hasAuthority("P" + i)).toList());
        }
    }

    /** An expression root that answers from a set of authorities. */
    public record Authorities(Set<String> held) {

        public boolean hasAuthority(String authority) {
            return held.contains(authority);
        }
    }

    @Nested
    @DisplayName("Accepted expressions")
    class Accepted {

        @ParameterizedTest
        @ValueSource(strings = {
                "permitAll",
                "denyAll",
                "isAuthenticated()",
                "isFullyAuthenticated()",
                "isAnonymous()",
                "hasRole('ADMIN')",
                "hasAnyRole('ADMIN', 'MANAGER')",
                "hasAuthority('ROLE_ADMIN')",
                "hasAnyAuthority('ROLE_ADMIN','ROLE_USER')",
                "ROLE_ADMIN",
                "ROLE_ADMIN or hasRole('MANAGER')",
                "hasIpAddress('192.168.1.0/24')",
                "hasPermission(#id, 'DOCUMENT', 'READ')",
                "hasPermission(#document, 'DOCUMENT_READ')",
                "#ai.isAllowed()",
                "#ai.hasActionIn('ALLOW','CHALLENGE')",
                "#ai.hasActionOrDefault('ALLOW', 'ALLOW', 'MONITOR')",
                "(hasAuthority('ROLE_USER')) and (#ai.isAllowed())",
                "#request.remoteAddr == '127.0.0.1'",
                "#isBusinessHours()",
                "principal.username == #owner",
                "T(java.time.LocalTime).now().hour >= 9 && T(java.time.LocalTime).now().hour <= 18",
                "T(java.time.LocalDate).now().dayOfWeek != T(java.time.DayOfWeek).SUNDAY"
        })
        void safeExpressionsAreAccepted(String expression) {
            assertThat(PolicyExpressionValidator.findViolation(expression)).isEmpty();
            assertThatCode(() -> PolicyExpressionValidator.validate(expression)).doesNotThrowAnyException();
            assertThatCode(() -> PolicyExpressionValidator.validateNew(expression)).doesNotThrowAnyException();
        }

        @Test
        @DisplayName("Condition templates with format placeholders are accepted")
        void templatesWithPlaceholdersAreAccepted() {
            assertThat(PolicyExpressionValidator.findTemplateViolation("hasIpAddress(%s)")).isEmpty();
            assertThat(PolicyExpressionValidator.findTemplateViolation("#ai.hasAction(%1$s)")).isEmpty();
            assertThat(PolicyExpressionValidator.findTemplateViolation("#count > %d")).isEmpty();
        }
    }
}
