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

import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.ConditionItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Draft;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.RoleItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretationService.Interpreted;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretationService.Previewed;
import io.contexa.contexaiam.aiam.interpretation.PolicyPreview.RoleDecision;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading.Clause;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading.Limit;
import io.contexa.contexaiam.aiam.interpretation.PolicyTargetChoice.InvalidTargetException;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** A request ends as the policy it is saved as, with whom that policy lets through beside the policies in force. */
@DisplayName("The draft of a policy request and its preview")
class PolicyInterpretationServiceTest {

    private static final PolicyTargetChoice ITEMS = choice(Installation.ITEMS);

    private final Installation installation = new Installation(MethodTargetsTest.evaluatorOf("ORDER"));

    private static PolicyTargetChoice choice(Long permissionId) {
        return new PolicyTargetChoice(permissionId, null, null, null, null, null);
    }

    private Interpreted read(PolicyTargetChoice choice, String ask, String who, String limit, String action, String mode, Map<String, String> answers) {
        Target target = installation.service.target(choice, Locale.KOREAN);
        PolicyReading reading = new PolicyReading(List.of(new Clause(who.isEmpty() ? List.of() : List.of(who),
                limit.isEmpty() ? List.of() : List.of(new Limit(limit, "")), action, mode)));
        return installation.service.interpret(ask, target, reading, answers, Locale.KOREAN);
    }

    private static String roles(PolicyPreview preview, Predicate<RoleDecision> chosen) {
        return preview.decisions().stream().filter(chosen).map(decision -> decision.role().substring("ROLE_".length())).collect(Collectors.joining(" "));
    }

    @Test
    @DisplayName("an allow policy with a condition: the condition that is saved, and both outcomes")
    void anAllowPolicy() {
        Interpreted read = read(ITEMS, "재무팀은 업무 시간에만 조회할 수 있게 해줘", "재무팀", "업무 시간에만", "조회할 수 있게", "allow", Map.of());

        assertThat(read.complete()).as(read.questions().toString()).isTrue();
        PolicyPreview preview = read.preview();
        assertThat(preview.expression()).containsSubsequence("(hasAuthority('ROLE_FINANCE')) and (hasAuthority('READ')) and ", "#isBusinessHours()");
        assertThat(preview.situational()).isTrue();
        assertThat(roles(preview, RoleDecision::now)).isEqualTo("ADMIN DEVELOPER INFRA FINANCE USER");
        assertThat(roles(preview, RoleDecision::whenMet)).isEqualTo("FINANCE");
        assertThat(roles(preview, RoleDecision::whenNotMet)).isEmpty();
        assertThat(roles(preview, RoleDecision::named)).isEqualTo("FINANCE");
        BusinessPolicyDto policy = preview.policy();
        assertThat(policy.getPolicyName()).isEqualTo("항목 조회 - ROLE_FINANCE 허용");
        assertThat(policy.getSourceRequest()).isEqualTo("재무팀은 업무 시간에만 조회할 수 있게 해줘");
        assertThat(policy.getSource()).isEqualTo(Policy.PolicySource.AI_GENERATED);
        assertThat(policy.getPermissionIds()).containsExactly(Installation.ITEMS);
        assertThat(policy.getConditions()).containsOnlyKeys(1L);
        assertThat(policy.getSourceType()).isEqualTo("RESOURCE");
    }

    @Test
    @DisplayName("everyone is everyone who is signed in, and an allow policy says so in its condition")
    void everyone() {
        Interpreted read = read(ITEMS, "회사 안에서만 조회할 수 있게 해줘", "", "회사 안에서만", "조회할 수 있게", "allow", Map.of());

        assertThat(read.draft().everyone()).isTrue();
        assertThat(read.preview().expression()).containsSubsequence("(isAuthenticated()) and ", "hasIpAddress('192.168.1.0/24')");
        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("ADMIN DEVELOPER INFRA FINANCE USER");
        assertThat(roles(read.preview(), RoleDecision::whenNotMet)).isEmpty();
        assertThat(read.preview().policy().getCrudPermissions()).isEmpty();
    }

    @Test
    @DisplayName("a denying policy for everyone has no condition and denies people who are not signed in too")
    void nobody() {
        Interpreted read = read(ITEMS, "아무도 조회하지 못하게 해줘", "아무도", "", "조회하지 못하게", "block", Map.of());

        assertThat(read.complete()).as(read.questions().toString()).isTrue();
        assertThat(read.preview().expression()).isEmpty();
        assertThat(read.preview().situational()).isFalse();
        assertThat(read.preview().decisions()).noneMatch(RoleDecision::whenMet).allMatch(decision -> decision.whenNotMet() == null);
    }

    @ParameterizedTest(name = "{0}: denies {1}")
    @CsvSource({"ONLY,INFRA", "WITH,ADMIN DEVELOPER INFRA"})
    @DisplayName("the roles above a denied role follow the answer")
    void heirs(String answer, String denied) {
        String ask = "인프라팀은 조회하지 못하게 해줘";
        assertThat(read(ITEMS, ask, "인프라팀", "", "조회하지 못하게", "block", Map.of()).questions())
                .singleElement().satisfies(open -> assertThat(open.key()).isEqualTo("heirs"));

        Interpreted read = read(ITEMS, ask, "인프라팀", "", "조회하지 못하게", "block", Map.of("heirs", answer));

        assertThat(roles(read.preview(), decision -> !decision.whenMet())).isEqualTo(denied);
        assertThat(read.preview().situational()).isFalse();
        assertThat(read.preview().notices().stream().anyMatch(notice -> notice.contains("함께 막히는"))).isEqualTo("WITH".equals(answer));
    }

    @Test
    @DisplayName("a policy that is asked first is told, with the roles it decides for")
    void anotherPolicyFirst() {
        installation.inForce("모두 허용", Policy.Effect.ALLOW, 10, "GET", "/app/**", "isAuthenticated()");

        Interpreted read = read(ITEMS, "재무팀만 조회할 수 있게 해줘", "재무팀", "", "조회할 수 있게", "allow", Map.of());

        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("ADMIN DEVELOPER INFRA FINANCE USER");
        assertThat(read.preview().notices()).singleElement().satisfies(notice -> assertThat(notice).contains("모두 허용", "ROLE_ADMIN", "ROLE_USER")
                .doesNotContain("ROLE_FINANCE"));
    }

    @Test
    @DisplayName("a role without the permission of the action does not pass, and that is told")
    void withoutThePermission() {
        installation.grant("ROLE_USER", "READ");

        Interpreted read = read(new PolicyTargetChoice(null, null, "URL", "/app/items", "POST", 1),
                "일반 사용자만 등록할 수 있게 해줘", "일반 사용자", "", "등록할 수 있게", "allow", Map.of());

        assertThat(read.preview().expression()).isEqualTo("(hasAuthority('ROLE_USER')) and (hasAuthority('WRITE'))");
        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("ADMIN DEVELOPER INFRA");
        assertThat(read.preview().notices()).anyMatch(notice -> notice.contains("WRITE") && notice.contains("ROLE_USER"));
    }

    @Test
    @DisplayName("a condition of another policy on the request is assumed, and that is told")
    void assumed() {
        installation.inForce("사내에서만", Policy.Effect.DENY, 10, "GET", "/app/items", "!hasIpAddress('10.0.0.0/8')");

        assertThat(read(ITEMS, "재무팀만 조회할 수 있게 해줘", "재무팀", "", "조회할 수 있게", "allow", Map.of()).preview().notices())
                .anyMatch(notice -> notice.contains("맞지 않고"));
    }

    @Test
    @DisplayName("a role that is turned off is no role a request can name")
    void aRoleThatIsOff() {
        installation.roles.get(3).setEnabled(false);

        Interpreted read = read(ITEMS, "재무팀만 조회할 수 있게 해줘", "재무팀", "", "조회할 수 있게", "allow", Map.of());

        assertThat(read.preview()).isNull();
        assertThat(read.questions()).singleElement().satisfies(open -> assertThat(open.options()).noneMatch(option -> option.label().contains("FINANCE")));
    }

    @Test
    @DisplayName("a resource whose permission was made by hand is guarded by its address, so the policy asks for nothing else")
    void aPermissionMadeByHand() {
        BusinessPolicyDto policy = read(choice(Installation.MADE_BY_HAND), "재무팀만 조회할 수 있게 해줘", "재무팀", "", "조회할 수 있게", "allow", Map.of())
                .preview().policy();

        assertThat(policy.getPermissionIds()).isEmpty();
        assertThat(policy.getSourceType()).isEqualTo("MANUAL");
        assertThat(policy.getManualTargetIdentifier()).isEqualTo("/app/reports");
        assertThat(policy.getManualHttpMethod()).isEqualTo("GET");
    }

    @Test
    @DisplayName("two policies never share a name")
    void aNameThatIsTaken() {
        installation.inForce("항목 조회 - ROLE_FINANCE 허용", Policy.Effect.DENY, 900, "GET", "/other", "isAuthenticated()");

        assertThat(read(ITEMS, "재무팀만 조회할 수 있게 해줘", "재무팀", "", "조회할 수 있게", "allow", Map.of()).draft().policyName())
                .isEqualTo("항목 조회 - ROLE_FINANCE 허용 (2)");
    }

    @Test
    @DisplayName("a resource of every HTTP method and of many addresses says what the table was made for")
    void everyMethodAndAddress() {
        installation.inForce("삭제 금지", Policy.Effect.DENY, 10, "DELETE", "/app/files/*", "isAuthenticated()");
        PolicyTargetChoice files = choice(Installation.EVERY_METHOD);
        assertThat(read(files, "재무팀만 쓸 수 있게 해줘", "재무팀", "", "쓸 수 있게", "allow", Map.of()).questions())
                .anyMatch(open -> open.key().equals("action"));

        List<String> notices = read(files, "재무팀만 쓸 수 있게 해줘", "재무팀", "", "쓸 수 있게", "allow", Map.of("action", "READ")).preview().notices();

        assertThat(notices).anyMatch(notice -> notice.contains("/app/files/")).anyMatch(notice -> notice.contains("GET"));
    }

    @Test
    @DisplayName("a condition on the amount and on the owner is one the method can be asked")
    void aMethod() {
        Interpreted read = read(choice(Installation.METHOD), "재무팀은 본인 주문만 조회할 수 있게 해줘", "재무팀", "본인 주문만", "조회할 수 있게", "allow", Map.of());

        assertThat(read.complete()).as(read.questions() + " " + read.impossible()).isTrue();
        assertThat(read.preview().expression()).endsWith("(#order != null and hasPermission(#order, 'ORDER_GET'))");
        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("FINANCE");
        assertThat(roles(read.preview(), RoleDecision::whenNotMet)).isEmpty();
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', nullValues = "-", value = {
            "99|-|-|-", "-|-|-|-", "-|-|app/items|GET", "-|-|/app/items|FETCH", "-|FILE|/app/items|GET", "-|99|-|-"})
    @DisplayName("a resource that is not there, and an address nothing can enforce, are refused")
    void refusedTargets(Long permissionId, String type, String identifier, String httpMethod) {
        PolicyTargetChoice choice = "99".equals(type) ? new PolicyTargetChoice(null, 99L, null, null, null, null)
                : new PolicyTargetChoice(permissionId, null, type, identifier, httpMethod, null);

        assertThatThrownBy(() -> installation.service.target(choice, Locale.KOREAN)).isInstanceOf(InvalidTargetException.class)
                .message().isNotBlank().doesNotContain("policy.interpret");
    }

    private static Draft edited(String effect, List<Long> roles, boolean everyone, List<String> crud, ConditionItem... conditions) {
        return new Draft("고친 이름", "설명", effect, roles.stream().map(id -> new RoleItem(id, "ROLE_FAKE", "fake")).toList(), everyone, crud,
                List.of(conditions));
    }

    private static ConditionItem template(Long id) {
        return new ConditionItem("거짓 라벨", "permitAll", id, false);
    }

    private static ConditionItem written(String expression) {
        return new ConditionItem("", expression, null, false);
    }

    private Previewed preview(PolicyTargetChoice choice, Draft draft) {
        return installation.service.preview("재무팀만 조회할 수 있게 해줘", choice, draft, Locale.KOREAN);
    }

    @Test
    @DisplayName("an edited draft is read again from the database: names, labels, expressions and what depends on the request")
    void anEditedDraft() {
        Previewed read = preview(ITEMS, edited("ALLOW", List.of(4L, 2L), false, List.of("READ", "UPDATE"), template(1L)));

        assertThat(read.draft().policyName()).isEqualTo("고친 이름");
        assertThat(read.draft().roles()).extracting(RoleItem::name).containsExactly("ROLE_FINANCE", "ROLE_DEVELOPER");
        assertThat(read.draft().conditions()).singleElement().satisfies(condition -> {
            assertThat(condition.expression()).isEqualTo("#isBusinessHours()");
            assertThat(condition.label()).startsWith("업무 시간일 때");
            assertThat(condition.situational()).isTrue();
        });
        assertThat(read.preview().expression()).contains("ROLE_FINANCE", "ROLE_DEVELOPER", "'READ'", "'UPDATE'", "#isBusinessHours()");
        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("ADMIN DEVELOPER FINANCE");
    }

    @Test
    @DisplayName("a template with an alternative keeps its brackets, so that it opens nothing by itself")
    void anAlternativeInATemplate() {
        Previewed read = preview(ITEMS, edited("ALLOW", List.of(4L), false, List.of("READ"), template(4L)));

        assertThat(read.preview().expression())
                .isEqualTo("(hasAuthority('ROLE_FINANCE')) and (hasAuthority('READ')) and (!#isBusinessHours() or hasIpAddress('192.168.1.0/24'))");
        assertThat(roles(read.preview(), RoleDecision::whenMet)).isEqualTo("FINANCE");
    }

    @Test
    @DisplayName("denying and everyone take no permission of an action, and a role condition does not depend on the request")
    void whatADraftDoesNotKeep() {
        assertThat(preview(ITEMS, edited("DENY", List.of(4L), false, List.of("READ"))).preview().expression()).isEqualTo("(hasAuthority('ROLE_FINANCE'))");
        Previewed everyone = preview(ITEMS, edited("ALLOW", List.of(4L), true, List.of("READ"), written("!hasAnyAuthority('ROLE_USER', 'ROLE_INFRA')")));
        assertThat(everyone.draft().roles()).isEmpty();
        assertThat(everyone.draft().crudPermissions()).isEmpty();
        assertThat(everyone.preview().situational()).isFalse();
        assertThat(roles(everyone.preview(), RoleDecision::whenMet)).isEqualTo("FINANCE");
    }

    @Test
    @DisplayName("an edited draft that makes no policy is refused with its reason, in both languages")
    void refusedDrafts() {
        PolicyTargetChoice method = choice(Installation.METHOD);
        Map<Draft, PolicyTargetChoice> refused = new LinkedHashMap<>();
        Stream.of(edited("BLOCK", List.of(4L), false, List.of()), edited(null, List.of(4L), false, List.of()),
                edited("ALLOW", List.of(), false, List.of("READ")), edited("ALLOW", List.of(77L), false, List.of("READ")),
                edited("ALLOW", List.of(4L), false, List.of("EXECUTE")), edited("ALLOW", List.of(4L), false, List.of(), template(3L)),
                edited("ALLOW", List.of(4L), false, List.of(), template(77L)), edited("ALLOW", List.of(4L), false, List.of(), written(" ")),
                edited("ALLOW", List.of(4L), false, List.of(), written("T(java.lang.Runtime).getRuntime() != null")),
                edited("ALLOW", List.of(4L), false, List.of(), written("#isBusinessHours(")),
                edited("ALLOW", List.of(4L), false, List.of(), written("hasPermission(#order, 'ORDER_READ')")),
                edited("ALLOW", List.of(4L), false, List.of(), written("#amount > 10"))).forEach(draft -> refused.put(draft, ITEMS));
        refused.put(edited("ALLOW", List.of(4L), false, List.of("READ"), template(2L)), method);
        refused.put(edited("ALLOW", List.of(4L), false, List.of("READ"), written("#amount > 10")), method);
        refused.put(new Draft(" ", "", "ALLOW", List.of(new RoleItem(4L, null, null)), false, List.of("READ"), List.of()), ITEMS);

        refused.forEach((draft, target) -> {
            for (Locale locale : List.of(Locale.KOREAN, Locale.ENGLISH)) {
                assertThatThrownBy(() -> installation.service.preview("요구문", target, draft, locale)).as(draft.toString())
                        .isInstanceOf(PolicyDraftRefusedException.class).message().isNotBlank().doesNotContain("policy.interpret");
            }
        });
    }

    @Test
    @DisplayName("what the method is called with can be asked, and nothing else")
    void parametersOfTheMethod() {
        assertThat(preview(choice(Installation.METHOD), edited("ALLOW", List.of(4L), false, List.of("READ"), written("#order.totalPrice > 10")))
                .preview().expression()).endsWith("(#order.totalPrice > 10)");
    }
}
