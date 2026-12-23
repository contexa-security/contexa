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

import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.NetworkTemplate;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Open;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Option;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Part;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading.Clause;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading.Limit;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/** What the rules make of a reading, also of one in which the model went wrong. */
@DisplayName("The policy of a request")
class PolicyInterpreterTest {

    private static PolicyReading one(String who, String limits, String action, String mode) {
        return new PolicyReading(List.of(clause(who, limits, action, mode)));
    }

    private static Clause clause(String who, String limits, String action, String mode) {
        return new Clause(words(who), words(limits).stream().map(limit -> new Limit(limit, "other")).toList(), action, mode);
    }

    private static List<String> words(String joined) {
        return joined == null || joined.isBlank() ? List.of() : Arrays.stream(joined.split(";")).map(String::strip).toList();
    }

    private static PolicyInterpretation read(String target, String ask, PolicyReading reading, Map<String, String> answers) {
        return InterpretationFixture.interpreter(target).interpret(ask, reading, answers);
    }

    private static String said(String target, String ask, PolicyReading reading, Map<String, String> answers) {
        PolicyInterpretation read = read(target, ask, reading, answers);
        return InterpretationFixture.said(read) + (read.complete() ? "" : " " + open(read));
    }

    private static List<String> open(PolicyInterpretation read) {
        return Stream.concat(read.questions().stream(), read.impossible().stream()).map(Open::key).toList();
    }

    @Test
    @DisplayName("a condition the model left out is asked about and added on a yes")
    void aLimitTheModelLeftOut() {
        String ask = "개발팀은 업무 시간에만 조회할 수 있게 해줘";
        PolicyReading reading = one("개발팀", "", "조회할 수 있게", "allow");

        assertThat(said("GET", ask, reading, Map.of())).isEqualTo("? [missed.업무시간에만]");
        assertThat(said("GET", ask, reading, Map.of("missed.업무시간에만", "ADD"))).isEqualTo("ALLOW|DEVELOPER|business");
    }

    @Test
    @DisplayName("a role the model left out is asked about")
    void aRoleTheModelLeftOut() {
        PolicyInterpretation read = read("GET", "재무팀은 업무 시간에만 조회할 수 있게 해줘", one("", "업무 시간에만", "조회할 수 있게", "allow"), Map.of());

        assertThat(open(read)).containsExactly("mention.재무팀");
    }

    @Test
    @DisplayName("people and limits the request does not have are left out and shown")
    void wordsTheModelAdded() {
        PolicyInterpretation read = read("GET", "재무팀만 조회할 수 있게 해줘",
                one("재무팀; 관리자", "업무 시간에만", "조회할 수 있게", "allow"), Map.of());

        assertThat(InterpretationFixture.said(read)).isEqualTo("ALLOW|FINANCE|");
        assertThat(read.rows()).filteredOn(row -> row.part() == Part.NOT_USED).extracting(PolicyInterpretation.Row::quote)
                .containsExactly("관리자", "업무 시간에만");
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
            "재무팀만 조회할 수 있게 해줘|재무팀|조회할 수 있게|block",
            "재무팀은 조회하지 못하게 해줘|재무팀|조회하지 못하게|allow",
            "재무팀은 조회를 막지 말고 열어줘|재무팀|조회를 막지 말고|allow",
            "재무팀에게 안 보이게 해줘|재무팀|안 보이게|allow",
            "재무팀의 접근을 제한해줘|재무팀|접근을 제한해줘|allow"})
    @DisplayName("the effect is asked when the words and the model do not say the same")
    void theEffectIsAsked(String ask, String who, String action, String mode) {
        assertThat(open(read("GET", ask, one(who, "", action, mode), Map.of()))).containsExactly("effect");
    }

    @ParameterizedTest(name = "{0} -> {5}")
    @CsvSource(delimiter = '|', value = {
            "100만 원이 넘는 환불은 관리자만 처리할 수 있게 해줘|관리자|100만 원이 넘는|환불을 처리할 수 있게|kept=ALLOW action=WRITE|ALLOW|ADMIN|amount > 1000000",
            "100만 원이 넘는 환불은 관리자만 처리할 수 있게 해줘|관리자|100만 원이 넘는|환불을 처리할 수 있게|kept=DENY action=WRITE|DENY|all|!(hasAuthority('ROLE_ADMIN')),amount > 1000000"})
    @DisplayName("a limit said of the thing: the administrator says what happens outside it")
    void outsideTheLimit(String ask, String who, String limit, String action, String answers, String effect, String people, String conditions) {
        PolicyReading reading = one(who, limit, action, "allow");

        assertThat(open(read("METHOD refund", ask, reading, Map.of("action", "WRITE")))).containsExactly("kept");
        assertThat(said("METHOD refund", ask, reading, answers(answers))).isEqualTo(effect + "|" + people + "|" + conditions);
    }

    private static Map<String, String> answers(String written) {
        return Arrays.stream(written.split(" ")).map(one -> one.split("=")).collect(Collectors.toMap(one -> one[0], one -> one[1]));
    }

    @Test
    @DisplayName("a name no role has is answered with a role, and an answer that is no option counts for nothing")
    void anUnknownName() {
        String ask = "마케팅팀만 조회할 수 있게 해줘";
        PolicyReading reading = one("마케팅팀", "", "조회할 수 있게", "allow");
        Open open = read("GET", ask, reading, Map.of()).questions().get(0);

        assertThat(open.options()).extracting(Option::label).contains("ROLE_FINANCE (재무팀 역할 - 회계 및 재무 데이터 관리)").hasSize(5);
        assertThat(said("GET", ask, reading, Map.of("who.마케팅팀", "4"))).isEqualTo("ALLOW|FINANCE|");
        assertThat(said("GET", ask, reading, Map.of("who.마케팅팀", "99"))).startsWith("?");
    }

    @Test
    @DisplayName("roles are known by the names of the installation alone")
    void rolesOfTheInstallation() {
        InterpretationCatalog catalog = new InterpretationCatalog(List.of(
                InterpretationFixture.role(7, "ROLE_MARKETING", "마케팅팀", "Marketing team"),
                InterpretationFixture.role(8, "ROLE_CONTENT_ADMIN", "콘텐츠 관리자", "Content administrator"),
                InterpretationFixture.role(9, "ROLE_ADMIN", "시스템 관리자", "System administrator")), Map.of(), null, List.of());
        PolicyInterpreter interpreter = new PolicyInterpreter(catalog, InterpretationFixture.target("GET"), InterpretationFixture.texts(Locale.KOREAN));

        assertThat(InterpretationFixture.said(interpreter.interpret("마케팅팀만 조회할 수 있게 해줘", one("마케팅팀", "", "조회할 수 있게", "allow"), Map.of())))
                .isEqualTo("ALLOW|MARKETING|");
        assertThat(interpreter.interpret("재무팀만 조회할 수 있게 해줘", one("재무팀", "", "조회할 수 있게", "allow"), Map.of()).complete()).isFalse();
        // Two administrators: which of them is meant is not guessed.
        assertThat(interpreter.interpret("관리자만 조회할 수 있게 해줘", one("관리자", "", "조회할 수 있게", "allow"), Map.of()).questions())
                .singleElement().satisfies(open -> assertThat(open.options()).extracting(Option::value).containsExactly("8", "9"));
        // No template holds the office network, so there is nothing to put in.
        assertThat(open(interpreter.interpret("마케팅팀만 사내 네트워크에서만 조회할 수 있게 해줘",
                one("마케팅팀", "사내 네트워크에서만", "조회할 수 있게", "allow"), Map.of()))).containsExactly("network.사내네트워크에서만");
        assertThat(InterpretationFixture.said(interpreter.interpret("마케팅팀은 업무 시간에만 조회할 수 있게 해줘",
                one("마케팅팀", "업무 시간에만", "조회할 수 있게", "allow"), Map.of()))).isEqualTo("ALLOW|MARKETING|business");
    }

    @Test
    @DisplayName("two network conditions of the installation are asked about")
    void severalNetworks() {
        InterpretationCatalog catalog = new InterpretationCatalog(InterpretationFixture.CATALOG.roles(), Map.of(), null, List.of(
                new NetworkTemplate(2L, "본관", List.of("본관"), "10.1.0.0/16", "hasIpAddress('10.1.0.0/16')"),
                new NetworkTemplate(3L, "별관", List.of("별관"), "10.2.0.0/16", "hasIpAddress('10.2.0.0/16')")));
        PolicyInterpreter interpreter = new PolicyInterpreter(catalog, InterpretationFixture.target("GET"), InterpretationFixture.texts(Locale.KOREAN));
        PolicyReading reading = one("재무팀", "사내 네트워크에서만", "조회할 수 있게", "allow");
        String ask = "재무팀은 사내 네트워크에서만 조회할 수 있게 해줘";

        assertThat(interpreter.interpret(ask, reading, Map.of()).questions()).singleElement()
                .satisfies(open -> assertThat(open.options()).extracting(Option::label).containsExactly("본관 (10.1.0.0/16)", "별관 (10.2.0.0/16)"));
        assertThat(interpreter.interpret(ask, reading, Map.of("network.사내네트워크에서만", "3")).draft().conditions())
                .singleElement().satisfies(condition -> assertThat(condition.templateId()).isEqualTo(3L));
    }

    @ParameterizedTest(name = "{0} {1} -> {4}")
    @CsvSource(delimiter = ';', value = {
            "GET;재무팀이면서 관리자인 사람만 조회할 수 있게 해줘;재무팀|관리자인 사람;;[both]",
            "GET;누구나 재무팀도 조회할 수 있게 해줘;재무팀;;[everyone]",
            "GET;사내 네트워크나 10.0.0.0/8 에서만 재무팀이 조회하게 해줘;재무팀;사내 네트워크나 10.0.0.0/8 에서만;[limit.사내네트워크나10.0.0.0/8에서만]",
            "GET;10.0.0.1부터 10.0.0.9까지만 재무팀이 조회하게 해줘;재무팀;10.0.0.1부터 10.0.0.9까지만;[limit.10.0.0.1부터10.0.0.9까지만]",
            "GET;10.0.0.300 에서만 재무팀이 조회하게 해줘;재무팀;10.0.0.300;[limit.10.0.0.300에서만]",
            "GET;재무팀은 심야에만 조회하게 해줘;재무팀;심야에만;[limit.심야에만]",
            "GET;재무팀은 오후 6시 이후에만 조회하게 해줘;재무팀;오후 6시 이후에만;[limit.오후6시이후에만]",
            "GET;재무팀은 평일에만 조회하게 해줘;재무팀;평일에만;[limit.평일에만]",
            "GET;재무팀은 업무 시간(8:00-17:00)에만 조회하게 해줘;재무팀;업무 시간(8:00-17:00);[hours.업무시간(8:00-17:00)에만]",
            "GET;재무팀은 1시부터 3시까지만 조회하게 해줘;재무팀;1시부터 3시까지만;[hours.1시부터3시까지만]",
            "GET;재무팀은 OTP 인증을 해야만 조회하게 해줘;재무팀;OTP 인증을 해야만;[limit.otp인증을해야만]",
            "GET;재무팀 자료 중 내 부서 것만 조회하게 해줘;재무팀;내 부서 것만;[limit.내부서것만, rest.자료중]",
            "GET;재무팀은 등록된 주문 내역을 조회하게 해줘;재무팀;;[object.등록된주문내역을]",
            "METHOD findOrder;재무팀은 사내 네트워크에서만 조회하게 해줘;재무팀;사내 네트워크에서만;[limit.사내네트워크에서만]",
            "GET;재무팀은 본인 자료만 조회하게 해줘;재무팀;본인 자료만;[limit.본인자료만]",
            "METHOD findOrder;본인 자료가 아닌 것만 조회하게 해줘;;본인 자료가 아닌 것만;[others-records.본인자료가아닌것만]",
            "GET;보안 판정이 추가 인증인 사람만 조회하게 해줘;;보안 판정이 추가 인증인 사람만;[limit.보안판정이추가인증인사람만]",
            "ANY;재무팀만 조회할 수 있게 해줘;재무팀;;[action]",
            "DELETE;재무팀만 조회할 수 있게 해줘;재무팀;;[action]",
            "GET /a;재무팀만 /b 를 조회할 수 있게 해줘;재무팀;;[target]",
            "GET;조회할 수 있게 해줘;;;[who]"})
    @DisplayName("what is not clear, and what the target cannot check, is left open")
    void leftOpen(String target, String ask, String who, String limits, String open) {
        PolicyInterpretation read = read(target, ask, one(who == null ? "" : who.replace('|', ';'), limits, "조회하게", "allow"), Map.of());

        assertThat(open(read)).hasToString(open);
        assertThat(read.complete()).isFalse();
    }

    @Test
    @DisplayName("a policy that denies for two limits asks whether both have to hold")
    void twoReasonsToDeny() {
        String ask = "업무 시간이 아니거나 회사 밖이면 조회하지 못하게 해줘";
        PolicyReading reading = one("", "업무 시간이 아니거나; 회사 밖이면", "조회하지 못하게", "block");

        PolicyInterpretation read = read("GET", ask, reading, Map.of());
        String key = read.questions().get(0).key();

        assertThat(key).startsWith("join.");
        assertThat(read("GET", ask, reading, Map.of(key, "ANY")).draft().conditions()).singleElement()
                .satisfies(condition -> assertThat(condition.expression())
                        .isEqualTo("(!(hasIpAddress('192.168.1.0/24'))) or (!(#isBusinessHours()))"));
        assertThat(said("GET", ask, reading, Map.of(key, "ALL"))).isEqualTo("DENY|all|!business,!office");
    }

    @Test
    @DisplayName("a negation belongs to the words it stands with, not to the limit beside them")
    void aNegationOfItsNeighbour() {
        String korean = "업무 시간이 아니거나 회사 밖이면 조회하지 못하게 해줘";
        PolicyInterpretation left = read("GET", korean, one("", "회사 밖이면", "조회하지 못하게", "block"), Map.of());

        assertThat(left.complete()).isFalse();
        assertThat(left.draft().conditions()).singleElement()
                .satisfies(condition -> assertThat(condition.expression()).isEqualTo("!(hasIpAddress('192.168.1.0/24'))"));
        PolicyReading english = one("", "outside the office network; outside business hours", "Block access", "block");
        String ask = "Block access from outside the office network and outside business hours";
        assertThat(said("GET", ask, english, Map.of(read("GET", ask, english, Map.of()).questions().get(0).key(), "ALL")))
                .isEqualTo("DENY|all|!business,!office");
    }

    @ParameterizedTest(name = "{0} {1} -> {5}")
    @CsvSource(delimiter = '|', value = {
            "GET|모든 직원이 업무 시간에만 쓸 수 있게 해줘|모든 직원|업무 시간에만|쓸 수 있게|allow|ALLOW,all,business",
            "GET|전 직원이 볼 수 있게 해줘|전 직원||볼 수 있게|allow|ALLOW,all,",
            "GET|직원이라면 누구나 업무 시간에 볼 수 있게 해줘|직원이라면 누구나|업무 시간에|볼 수 있게|allow|ALLOW,all,business",
            "GET|192.168.0.0/16 이 아닌 곳에서 오는 요청은 막아줘||192.168.0.0/16 이 아닌 곳에서|막아줘|block|DENY,all,!ip 192.168.0.0/16",
            "METHOD cancelOrder|내가 등록한 예약만 지울 수 있게 해줘||내가 등록한 예약만|지울 수 있게|allow|ALLOW,all,owner",
            "METHOD findOrder|작성자 본인만 볼 수 있게 해줘||작성자 본인만|볼 수 있게|allow|ALLOW,all,owner"})
    @DisplayName("other words people say the same with")
    void inOtherWords(String target, String ask, String who, String limit, String action, String mode, String said) {
        assertThat(said(target, ask, one(who, limit, action, mode), Map.of())).isEqualTo(said.replace(',', '|'));
    }

    @Test
    @DisplayName("a word that may name everyone or a role is asked about, also when the model left it out")
    void everyoneOrTheRole() {
        String ask = "Users can edit only their own records";
        for (String who : List.of("", "Users")) {
            PolicyReading reading = one(who, "their own records", "edit", "allow");

            assertThat(said("METHOD updateOrder", ask, reading, Map.of())).isEqualTo("? [who.users]");
            assertThat(said("METHOD updateOrder", ask, reading, Map.of("who.users", "EVERYONE"))).isEqualTo("ALLOW|all|owner");
            assertThat(said("METHOD updateOrder", ask, reading, Map.of("who.users", "5"))).isEqualTo("ALLOW|USER|owner");
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"본인이 지정한 사람만", "내가 허락한 사용자만", "담당자만", "자기 팀원만", "내가 공유한 사람만"})
    @DisplayName("people an owner chose, or who look after a record, are not its owner")
    void notTheOwner(String who) {
        PolicyInterpretation read = read("METHOD findOrder", who + " 주문을 볼 수 있게 해줘", one("", who, "주문을 볼 수 있게", "allow"), Map.of());

        assertThat(read.complete()).isFalse();
        assertThat(read.draft() == null ? List.of() : read.draft().conditions()).isEmpty();
    }

    @Test
    @DisplayName("what a policy cannot check goes only when the administrator says so, and stays told")
    void droppedByTheAdministrator() {
        String ask = "재무팀은 주말에만 조회하게 해줘";
        PolicyReading reading = one("재무팀", "주말에만", "조회하게", "allow");

        assertThat(read("GET", ask, reading, Map.of()).impossible()).singleElement()
                .satisfies(open -> assertThat(open.quote()).isEqualTo("주말에만"));
        PolicyInterpretation read = read("GET", ask, reading, Map.of("limit.주말에만", "DROP"));
        assertThat(InterpretationFixture.said(read)).isEqualTo("ALLOW|FINANCE|");
        assertThat(read.notices()).anyMatch(notice -> notice.contains("주말에만"));
    }

    @Test
    @DisplayName("people who are not signed in: no answer makes the policy")
    void notSignedIn() {
        PolicyInterpretation read = read("GET", "로그인하지 않은 사람도 볼 수 있게 해줘", one("", "", "볼 수 있게", "allow"), Map.of());

        assertThat(read.impossible()).singleElement().satisfies(open -> assertThat(open.options()).isEmpty());
        assertThat(read.complete()).isFalse();
    }

    @Test
    @DisplayName("two rules are two policies: one is chosen and the other is told")
    void twoRules() {
        String ask = "재무팀은 조회만 되고, 개발팀은 등급을 바꿀 수 있게 해줘";
        PolicyReading reading = new PolicyReading(List.of(clause("재무팀", "", "조회만 되고", "allow"),
                clause("개발팀", "", "등급을 바꿀 수 있게", "allow")));

        assertThat(read("GET", ask, reading, Map.of()).draft()).isNull();
        PolicyInterpretation first = read("GET", ask, reading, Map.of("clause", "0"));
        assertThat(InterpretationFixture.said(first)).isEqualTo("ALLOW|FINANCE|");
        assertThat(first.notices()).anyMatch(notice -> notice.contains("개발팀은 등급을 바꿀 수 있게 해줘"));
        assertThat(said("PUT", ask, reading, Map.of("clause", "1"))).isEqualTo("ALLOW|DEVELOPER|");
    }

    @Test
    @DisplayName("a denying policy has no CRUD permission and says that it lets nobody in by itself")
    void aDenyingPolicy() {
        PolicyInterpretation read = read("GET", "재무팀은 조회하지 못하게 해줘", one("재무팀", "", "조회하지 못하게", "block"), Map.of());

        assertThat(read.draft().crudPermissions()).isEmpty();
        assertThat(read.notices()).anyMatch(notice -> notice.contains("막기만"));
    }

    @Test
    @DisplayName("the permission is the one of the HTTP method of the target")
    void permissions() {
        assertThat(read("PUT", "재무팀만 수정할 수 있게 해줘", one("재무팀", "", "수정할 수 있게", "allow"), Map.of()).draft().crudPermissions())
                .containsExactly("UPDATE");
        assertThat(read("POST", "재무팀만 등록할 수 있게 해줘", one("재무팀", "", "등록할 수 있게", "allow"), Map.of()).draft().crudPermissions())
                .containsExactly("WRITE");
    }

    @Test
    @DisplayName("an empty reading asks and makes nothing")
    void nothingRead() {
        PolicyInterpretation read = read("GET", "안녕하세요", new PolicyReading(List.of()), Map.of());

        assertThat(read.draft()).isNull();
        assertThat(open(read)).contains("effect", "who");
    }

    @Test
    @DisplayName("both languages have every sentence")
    void sentences() {
        List<String> codes = List.of("cannot.extra-authentication", "cannot.approval", "cannot.count", "cannot.day", "cannot.period",
                "cannot.place", "cannot.device", "cannot.network-of-method", "cannot.amount-of-url", "cannot.amount-of-method",
                "cannot.owner-of-url", "cannot.owner-of-method", "unread.words", "unread.hours", "unread.address", "unread.address-range",
                "unread.amount", "unread.verdict", "unread.owner-group");
        List<String> conditions = List.of("business-hours", "hours", "hours-overnight", "network", "address", "owner", "verdict-passed", "verdict-blocked");
        for (Locale locale : List.of(Locale.KOREAN, Locale.ENGLISH)) {
            PolicyTexts texts = InterpretationFixture.texts(locale);
            codes.forEach(code -> assertThat(texts.of(code) + texts.of(code + ".instead")).isNotBlank());
            conditions.forEach(code -> assertThat(texts.of("condition." + code, "a", "b") + texts.of("condition." + code + ".not", "a", "b"))
                    .doesNotContainPattern(Pattern.compile("\\{\\d}")));
            for (MoneyAmounts.Side side : MoneyAmounts.Side.values()) {
                assertThat(texts.of("condition.amount." + side.name().toLowerCase(Locale.ROOT).replace('_', '-'), "#amount", 1)).isNotBlank();
            }
        }
    }
}
