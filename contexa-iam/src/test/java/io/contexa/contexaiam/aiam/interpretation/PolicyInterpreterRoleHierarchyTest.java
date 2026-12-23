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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The roles above a role hold what the role holds, so a policy that denies the role denies them too. The request that
 * named only the one role is asked which is meant.
 */
@DisplayName("The roles that inherit a denied role")
class PolicyInterpreterRoleHierarchyTest {

    private static final RoleHierarchy HIERARCHY = RoleHierarchyImpl.fromHierarchy("""
            ROLE_ADMIN > ROLE_DEVELOPER
            ROLE_DEVELOPER > ROLE_INFRA
            ROLE_INFRA > ROLE_USER""");

    private static PolicyInterpretation read(String target, String ask, List<String> who, String action, String mode, Map<String, String> answers) {
        return InterpretationFixture.interpreter(target).interpret(ask,
                new PolicyReading(List.of(new PolicyReading.Clause(who, List.of(), action, mode))), answers);
    }

    @ParameterizedTest(name = "{0}: {3}")
    @CsvSource(delimiter = '|', value = {
            "인프라팀은 볼 수 없게 해줘|인프라팀|볼 수 없게|ROLE_DEVELOPER ROLE_ADMIN",
            "일반 사용자는 보지 못하게 해줘|일반 사용자|보지 못하게|ROLE_ADMIN ROLE_DEVELOPER ROLE_INFRA",
            "개발팀은 보지 못하게 막아줘|개발팀|보지 못하게|ROLE_ADMIN"})
    void aRoleWithHeirsIsAsked(String ask, String who, String action, String heirs) {
        PolicyInterpretation read = read("GET", ask, List.of(who), action, "block", Map.of());

        assertThat(read.complete()).isFalse();
        assertThat(read.questions()).singleElement().satisfies(open -> {
            assertThat(open.key()).isEqualTo("heirs");
            assertThat(open.text()).contains(heirs.split(" "));
            assertThat(open.options()).extracting(PolicyInterpretation.Option::value).containsExactly("ONLY", "WITH");
        });
    }

    @Test
    @DisplayName("nothing is asked for a role nobody inherits, for heirs that are named too, or for an allow policy")
    void nothingToAsk() {
        assertThat(read("GET", "재무팀은 보지 못하게 해줘", List.of("재무팀"), "보지 못하게", "block", Map.of()).questions()).isEmpty();
        assertThat(read("GET", "관리자와 개발팀은 보지 못하게 해줘", List.of("관리자", "개발팀"), "보지 못하게", "block", Map.of()).questions()).isEmpty();
        assertThat(read("GET", "인프라팀만 볼 수 있게 해줘", List.of("인프라팀"), "볼 수 있게", "allow", Map.of()).questions()).isEmpty();
    }

    @ParameterizedTest(name = "{0} {1} {2}: {3}")
    @CsvSource(delimiter = '|', value = {
            "GET|인프라팀은 보지 못하게 해줘|인프라팀|ONLY|INFRA",
            "GET|인프라팀은 보지 못하게 해줘|인프라팀|WITH|ADMIN DEVELOPER INFRA",
            "METHOD findOrder|인프라팀은 보지 못하게 해줘|인프라팀|ONLY|INFRA",
            "METHOD findOrder|인프라팀은 보지 못하게 해줘|인프라팀|WITH|ADMIN DEVELOPER INFRA",
            "GET|일반 사용자와 개발팀은 보지 못하게 해줘|일반 사용자,개발팀|ONLY|DEVELOPER USER",
            "METHOD findOrder|일반 사용자와 개발팀은 보지 못하게 해줘|일반 사용자,개발팀|ONLY|DEVELOPER USER"})
    @DisplayName("the answer decides who is denied, at a URL and at a method")
    void theAnswerIsEnforced(String target, String ask, String who, String answer, String denied) {
        PolicyInterpretation read = read(target, ask, List.of(who.split(",")), "보지 못하게", "block", Map.of("heirs", answer));

        assertThat(read.complete()).as(read.questions().toString()).isTrue();
        assertThat(denied(read, target)).isEqualTo(denied);
    }

    @ParameterizedTest(name = "{0}: {1}")
    @CsvSource(delimiter = '|', value = {
            "ONLY|INFRA",
            "WITH|ADMIN DEVELOPER INFRA"})
    @DisplayName("everyone but a role: the answer decides who is left out")
    void leftOut(String answer, String denied) {
        String ask = "인프라팀만 빼고 볼 수 있게 해줘";
        PolicyInterpretation asked = read("GET", ask, List.of("인프라팀"), "볼 수 있게", "allow", Map.of("left-out", "OTHERS"));
        PolicyInterpretation read = read("GET", ask, List.of("인프라팀"), "볼 수 있게", "allow", Map.of("left-out", "OTHERS", "heirs", answer));

        assertThat(asked.questions()).extracting(PolicyInterpretation.Open::key).containsExactly("heirs");
        assertThat(read.complete()).as(read.questions().toString()).isTrue();
        assertThat(denied(read, "GET")).isEqualTo(denied);
    }

    /** The roles the draft denies when it is enforced, as the policy it is saved as. */
    private static String denied(PolicyInterpretation read, String target) {
        PolicyInterpretation.Draft draft = read.draft();
        List<String> conditions = new ArrayList<>();
        if (!draft.roles().isEmpty()) {
            conditions.add("(" + draft.roles().stream().map(role -> SpelLiteral.hasRoleAuthority(role.name()))
                    .collect(Collectors.joining(" or ")) + ")");
        }
        draft.conditions().forEach(condition -> conditions.add("(" + condition.expression() + ")"));
        String expression = String.join(" and ", conditions);
        PolicyExpressionValidator.validate(expression);
        boolean method = target.startsWith("METHOD");
        Policy policy = Policy.builder().id(1L).name("read").effect(Policy.Effect.valueOf(draft.effect())).priority(100).isActive(true).build();
        policy.addTarget(PolicyTarget.builder().targetType(method ? "METHOD" : "URL").targetIdentifier(read.target().identifier())
                .httpMethod(method ? "ANY" : "GET").build());
        PolicyRule rule = PolicyRule.builder().build();
        rule.addCondition(PolicyCondition.builder().expression(expression).build());
        policy.addRule(rule);
        PolicyDecisionEvaluator evaluator = new PolicyDecisionEvaluator(HIERARCHY, new PolicyCombiningEvaluator(), new PolicyCombiningProperties());
        PolicyDecisionEvaluator.Policies policies = evaluator.open(List.of(), policy);
        return List.of("ROLE_ADMIN", "ROLE_DEVELOPER", "ROLE_FINANCE", "ROLE_INFRA", "ROLE_USER").stream().filter(role -> {
            PolicyDecisionEvaluator.Subject subject = evaluator.subject(role, HIERARCHY.getReachableGrantedAuthorities(
                    List.of(new SimpleGrantedAuthority(RoleAuthority.authorityOf(role)))));
            return !(method ? policies.decideMethod(policies.matchingMethod(read.target().identifier()), subject)
                    : policies.decideUrl(policies.matchingUrl("/app/items", "GET"), subject)).granted();
        }).map(role -> role.substring("ROLE_".length())).collect(Collectors.joining(" "));
    }
}
