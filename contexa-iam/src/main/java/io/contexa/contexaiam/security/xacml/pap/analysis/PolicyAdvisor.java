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
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyNoteDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyNoteDto.Code;
import io.contexa.contexaiam.security.xacml.pap.service.SeedPolicyGuard;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyConditionNames;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyExpressionConverter;
import lombok.RequiredArgsConstructor;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Tells where a policy will do something else than its form says. None of it keeps the policy from being saved: each is a
 * rule of the enforcement points the screens did not mention, so an administrator found out from who came in.
 */
@RequiredArgsConstructor
public class PolicyAdvisor {

    private static final String URL_TARGET = "URL";
    private static final String METHOD_TARGET = "METHOD";
    private static final String EVERYBODY = "permitAll";
    private static final Set<String> URL_ONLY = Set.of("hasIpAddress", "httpMethod", "getHttpMethod");
    private static final Set<String> RESULT = Set.of("returnObject", "#returnObject", "filterObject", "#filterObject");

    private final PolicyExpressionConverter urlConditions = new PolicyExpressionConverter();
    /** Whether a method is known to be intercepted by nothing; it says no while the application is not scanned. */
    private final Predicate<String> interceptedByNothing;
    private final MessageSource messageSource;

    /** What should be known of a policy before it is saved. */
    public List<PolicyNoteDto> advise(Policy policy) {
        List<PolicyNoteDto> notes = new ArrayList<>();
        List<String> urls = targets(policy, URL_TARGET);
        List<String> methods = targets(policy, METHOD_TARGET);
        List<PolicyCondition> conditions = policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .toList();
        Set<String> names = new LinkedHashSet<>();
        conditions.forEach(condition -> names.addAll(PolicyConditionNames.of(condition.getExpression())));

        if (!urls.isEmpty() && policy.getEffect() == Policy.Effect.ALLOW
                && !Objects.equals(policy.getId(), SeedPolicyGuard.LOGIN_POLICY_ID)
                && EVERYBODY.equals(urlConditions.toExpression(policy))) {
            notes.add(note(policy, Code.PUBLIC_ACCESS, String.join(", ", urls)));
        }
        notes.addAll(notInForce(policy));
        if (!urls.isEmpty() && names.contains(PolicyExpressionConverter.PERMISSION_CHECK)) {
            notes.add(note(policy, Code.PERMISSION_NOT_CHECKED));
        }
        if (!methods.isEmpty()) {
            List<String> urlOnly = names.stream().filter(URL_ONLY::contains).toList();
            if (!urlOnly.isEmpty()) {
                notes.add(note(policy, Code.URL_ONLY_CONDITION, String.join(", ", urlOnly)));
            }
            List<String> authorities = names.stream().filter(PolicyExpressionConverter::isAuthorityName).toList();
            if (!authorities.isEmpty()) {
                notes.add(note(policy, Code.AUTHORITY_NOT_READ, String.join(", ", authorities), authorities.get(0)));
            }
        }
        if (names.stream().anyMatch(RESULT::contains) || conditions.stream().anyMatch(condition ->
                condition.getAuthorizationPhase() == PolicyCondition.AuthorizationPhase.POST_AUTHORIZE)) {
            notes.add(note(policy, Code.PHASE_NOT_USED));
        }
        return notes;
    }

    /** The policies in force that guard a method nothing intercepts, as one renamed in the code since. */
    public List<PolicyNoteDto> notInForce(Collection<Policy> policies) {
        return policies.stream()
                .filter(PolicyEvaluationOrder::isExecutable)
                .flatMap(policy -> notInForce(policy).stream())
                .toList();
    }

    private List<PolicyNoteDto> notInForce(Policy policy) {
        List<String> unguarded = targets(policy, METHOD_TARGET).stream().filter(interceptedByNothing).toList();
        return unguarded.isEmpty() ? List.of()
                : List.of(note(policy, Code.METHOD_NOT_GUARDED, String.join(", ", unguarded)));
    }

    private static List<String> targets(Policy policy, String type) {
        return policy.getTargets().stream()
                .filter(target -> type.equals(target.getTargetType()))
                .map(PolicyTarget::getTargetIdentifier)
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
    }

    private PolicyNoteDto note(Policy policy, Code code, Object... values) {
        return new PolicyNoteDto(code, policy.getId(), policy.getName(), messageSource.getMessage(
                "msg.policy.note." + code.name().toLowerCase(Locale.ROOT).replace('_', '.'), values,
                LocaleContextHolder.getLocale()));
    }
}
