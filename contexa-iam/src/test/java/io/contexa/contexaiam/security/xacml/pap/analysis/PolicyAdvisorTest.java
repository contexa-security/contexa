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
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition.AuthorizationPhase;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyNoteDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyNoteDto.Code;
import io.contexa.contexaiam.security.xacml.pap.service.SeedPolicyGuard;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** Where a policy does something else than its form says, it is told so, and a policy that does what it says is not. */
class PolicyAdvisorTest {

    private static final String GUARDED = "com.example.OrderService.read(Long)";
    private static final String RENAMED = "com.example.OrderService.readOld(Long)";

    private final PolicyAdvisor advisor = new PolicyAdvisor(RENAMED::equals, messages());

    @AfterEach
    void resetLocale() {
        LocaleContextHolder.resetLocaleContext();
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '"', value = {
            "URL    | /orders | hasRole('USER')                                      | ",
            "URL    | /orders | hasIpAddress('10.0.0.1') and httpMethod == 'GET'      | ",
            "URL    | /orders | ROLE_USER                                             | ",
            "URL    | /orders | permitAll                                             | PUBLIC_ACCESS",
            "URL    | /orders | isAuthenticated() or hasPermission(#id, 'X', 'READ')  | PERMISSION_NOT_CHECKED",
            "METHOD | com.example.OrderService.read(Long)    | hasPermission(#id, 'X', 'READ') | ",
            "METHOD | com.example.OrderService.read(Long)    | permitAll                       | ",
            "METHOD | com.example.OrderService.readOld(Long) | hasRole('USER')                 | METHOD_NOT_GUARDED",
            "METHOD | com.example.OrderService.read(Long)    | hasIpAddress('10.0.0.1')        | URL_ONLY_CONDITION",
            "METHOD | com.example.OrderService.read(Long)    | httpMethod == 'GET'             | URL_ONLY_CONDITION",
            "METHOD | com.example.OrderService.read(Long)    | ROLE_USER                       | AUTHORITY_NOT_READ",
            "METHOD | com.example.OrderService.read(Long)    | returnObject != null            | PHASE_NOT_USED"
    })
    @DisplayName("each condition is told what the enforcement point of its target makes of it, and only that")
    void eachConditionIsToldWhatItsTargetMakesOfIt(String type, String target, String condition, Code expected) {
        List<PolicyNoteDto> notes = advisor.advise(policy(7L, type, target, AuthorizationPhase.PRE_AUTHORIZE, condition));

        assertThat(notes).extracting(PolicyNoteDto::code)
                .containsExactlyElementsOf(expected == null ? List.of() : List.of(expected));
    }

    @Test
    @DisplayName("a policy without a condition is public only when it allows a URL, and the login policy is meant to be")
    void onlyAnAllowPolicyOfAUrlIsPublic() {
        Policy open = policy(7L, "URL", "/orders", AuthorizationPhase.PRE_AUTHORIZE);
        Policy closed = policy(7L, "URL", "/orders", AuthorizationPhase.PRE_AUTHORIZE);
        closed.setEffect(Policy.Effect.DENY);
        Policy login = policy(SeedPolicyGuard.LOGIN_POLICY_ID, "URL", "/login", AuthorizationPhase.PRE_AUTHORIZE, "permitAll");

        assertThat(advisor.advise(open)).extracting(PolicyNoteDto::code).containsExactly(Code.PUBLIC_ACCESS);
        assertThat(advisor.advise(closed)).isEmpty();
        assertThat(advisor.advise(login)).isEmpty();
    }

    @Test
    @DisplayName("a condition set to run after the method is told that it runs before it")
    void aConditionForAfterTheMethodIsToldThatItRunsBefore() {
        assertThat(advisor.advise(policy(7L, "METHOD", GUARDED, AuthorizationPhase.POST_AUTHORIZE, "hasRole('USER')")))
                .extracting(PolicyNoteDto::code).containsExactly(Code.PHASE_NOT_USED);
    }

    @Test
    @DisplayName("only a policy in force is told to guard nothing, as one that waits decides nothing anyway")
    void onlyAPolicyInForceIsToldToGuardNothing() {
        Policy inForce = policy(7L, "METHOD", RENAMED, AuthorizationPhase.PRE_AUTHORIZE, "hasRole('USER')");
        Policy guarding = policy(8L, "METHOD", GUARDED, AuthorizationPhase.PRE_AUTHORIZE, "hasRole('USER')");
        Policy waiting = policy(9L, "METHOD", RENAMED, AuthorizationPhase.PRE_AUTHORIZE, "hasRole('USER')");
        waiting.setApprovalStatus(Policy.ApprovalStatus.PENDING);

        assertThat(advisor.notInForce(List.of(inForce, guarding, waiting)))
                .extracting(PolicyNoteDto::policyId).containsExactly(7L);
    }

    @Test
    @DisplayName("every note is written in the language of the screen, with what it is about")
    void everyNoteIsWrittenInTheLanguageOfTheScreen() {
        List<Policy> policies = List.of(
                policy(1L, "URL", "/orders", AuthorizationPhase.PRE_AUTHORIZE, "permitAll"),
                policy(2L, "METHOD", RENAMED, AuthorizationPhase.PRE_AUTHORIZE, "hasRole('USER')"),
                policy(3L, "URL", "/orders", AuthorizationPhase.PRE_AUTHORIZE, "hasPermission(#id, 'X', 'READ')"),
                policy(4L, "METHOD", GUARDED, AuthorizationPhase.PRE_AUTHORIZE, "hasIpAddress('10.0.0.1')"),
                policy(5L, "METHOD", GUARDED, AuthorizationPhase.PRE_AUTHORIZE, "returnObject != null"),
                policy(6L, "METHOD", GUARDED, AuthorizationPhase.PRE_AUTHORIZE, "ROLE_USER"));
        for (Locale locale : List.of(Locale.ENGLISH, Locale.KOREAN)) {
            LocaleContextHolder.setLocale(locale);
            List<PolicyNoteDto> notes = policies.stream().filter(policy -> policy.getId() != 1L)
                    .flatMap(policy -> advisor.advise(policy).stream()).toList();

            assertThat(notes).extracting(PolicyNoteDto::code).containsExactly(Code.METHOD_NOT_GUARDED,
                    Code.PERMISSION_NOT_CHECKED, Code.URL_ONLY_CONDITION, Code.PHASE_NOT_USED, Code.AUTHORITY_NOT_READ);
            assertThat(notes).allSatisfy(note -> assertThat(note.message())
                    .doesNotContain("msg.policy", "{0}", "{1}", "''")
                    .matches(message -> message.matches(".*[가-힣].*") == (locale == Locale.KOREAN)));
            assertThat(notes.get(0).message()).contains(RENAMED);
            assertThat(notes.get(4).message()).contains("hasAuthority('ROLE_USER')");
        }
    }

    private static ResourceBundleMessageSource messages() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        return messages;
    }

    private static Policy policy(Long id, String type, String target, AuthorizationPhase phase, String... conditions) {
        Policy policy = Policy.builder().id(id).name("policy-" + id).effect(Policy.Effect.ALLOW).priority(100)
                .isActive(true).approvalStatus(Policy.ApprovalStatus.APPROVED).build();
        policy.getTargets().add(PolicyTarget.builder().policy(policy).targetType(type).targetIdentifier(target)
                .httpMethod("ANY").build());
        for (String condition : conditions) {
            PolicyRule rule = PolicyRule.builder().policy(policy).build();
            rule.setConditions(Set.of(PolicyCondition.builder().rule(rule).expression(condition)
                    .authorizationPhase(phase).build()));
            policy.getRules().add(rule);
        }
        return policy;
    }
}
