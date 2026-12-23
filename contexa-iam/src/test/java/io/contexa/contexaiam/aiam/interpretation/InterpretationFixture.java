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
import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.RoleEntry;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** The roles and the conditions a new installation has, and targets a policy can be made for. */
final class InterpretationFixture {

    static final String OFFICE = "192.168.1.0/24";

    static final InterpretationCatalog CATALOG = new InterpretationCatalog(List.of(
            role(1, "ROLE_ADMIN", "시스템 전체 관리자 역할", "Administrator of the whole system"),
            role(2, "ROLE_DEVELOPER", "개발팀 역할 - 소프트웨어 개발 및 고객 데이터 관리", "Development team - software development and customer data"),
            role(3, "ROLE_INFRA", "인프라팀 역할 - 시스템 운영 및 보안 관리", "Infrastructure team - system operations and security"),
            role(4, "ROLE_FINANCE", "재무팀 역할 - 회계 및 재무 데이터 관리", "Finance team - accounting and financial data"),
            role(5, "ROLE_USER", "일반 사용자 역할", "Regular user")),
            // ADMIN > DEVELOPER > INFRA > USER, with FINANCE beside them
            Map.of(5L, List.of(1L, 2L, 3L), 3L, List.of(1L, 2L), 2L, List.of(1L)), 1L,
            List.of(new NetworkTemplate(2L, "사내 IP 대역 접근", List.of("사내 IP 대역 접근", "Office IP range"), OFFICE,
                    "hasIpAddress('" + OFFICE + "')")));

    private InterpretationFixture() {
    }

    static RoleEntry role(long id, String name, String korean, String english) {
        return new RoleEntry(id, name, korean, List.of(korean, english));
    }

    /** The sentences of the product: a code without a sentence fails. */
    static PolicyTexts texts(Locale locale) {
        ResourceBundleMessageSource source = new ResourceBundleMessageSource();
        source.setBasename("contexa/i18n/messages");
        source.setDefaultEncoding("UTF-8");
        source.setFallbackToSystemLocale(false);
        return (code, arguments) -> source.getMessage("policy.interpret." + code, arguments, locale);
    }

    /** {@code GET}, {@code GET /path} or {@code METHOD name}. */
    static TargetFacts target(String written) {
        String[] parts = written.split(" ", 2);
        if (!"METHOD".equals(parts[0])) {
            return new TargetFacts(new PolicyInterpretation.Target("URL", parts.length > 1 ? parts[1] : "/app/items", parts[0],
                    "항목", 10L, 500), Set.of(), List.of(), List.of());
        }
        return new TargetFacts(new PolicyInterpretation.Target("METHOD", "com.example.OrderService." + parts[1] + "(Order,long)", null,
                "주문", 20L, 500), Set.of("order", "amount"), List.of(new TargetFacts.Amount("#amount", true)),
                List.of(new TargetFacts.Owner("ORDER", "hasPermission(#order, 'ORDER_READ')")));
    }

    static PolicyInterpreter interpreter(String target) {
        return new PolicyInterpreter(CATALOG, target(target), texts(Locale.KOREAN));
    }

    /** What the draft says, as the right answers write it: effect, roles or all, conditions with ! for the opposite. */
    static String said(PolicyInterpretation interpretation) {
        if (!interpretation.complete()) {
            return "?";
        }
        PolicyInterpretation.Draft draft = interpretation.draft();
        String roles = draft.everyone() ? "all" : draft.roles().stream().map(role -> role.name().substring("ROLE_".length())).sorted()
                .collect(Collectors.joining(","));
        List<String> conditions = new ArrayList<>();
        draft.conditions().forEach(condition -> conditions.add(NAMES.getOrDefault(condition.expression(), condition.expression())));
        return draft.effect() + "|" + roles + "|" + conditions.stream().sorted().collect(Collectors.joining(","));
    }

    private static final Map<String, String> NAMES = new HashMap<>();

    static {
        name("#isBusinessHours()", "business");
        name("hasIpAddress('" + OFFICE + "')", "office");
        for (String address : List.of("10.10.0.0/16", "172.16.0.0/12", "203.0.113.0/24", "192.168.10.0/24", "192.168.0.0/16", "10.0.0.5",
                "10.1.2.3", "10.20.0.0/16")) {
            name("hasIpAddress('" + address + "')", "ip " + address);
        }
        name("hasPermission(#order, 'ORDER_READ')", "owner");
        name("#ai.isAllowed()", "verdict");
        name("#ai.isBlocked()", "verdict");
        name(hours(9, 0, 18, 0, "and"), "9-18");
        name(hours(22, 0, 6, 0, "or"), "22-6");
        name(hours(23, 0, 5, 0, "or"), "23-5");
        name(hours(2, 0, 4, 0, "and"), "2-4");
        name(hours(13, 30, 15, 0, "and"), "13:30-15");
        for (String amount : List.of("> 1000000", "> 2000000", ">= 50000000")) {
            name("#amount " + amount, "amount " + amount);
        }
        for (String amount : List.of("<= 500000", "<= 3000000", "<= 10000000", "< 1000000")) {
            name("#amount != null and #amount " + amount, "amount " + amount);
        }
    }

    private static void name(String expression, String name) {
        NAMES.put(expression, name);
        NAMES.put("!(" + expression + ")", "!" + name);
    }

    static String hours(int from, int fromMinute, int to, int toMinute, String joined) {
        String now = "T(java.time.LocalTime).now().isBefore(T(java.time.LocalTime).of(";
        return "!" + now + from + ", " + fromMinute + ")) " + joined + " " + now + to + ", " + toMinute + "))";
    }
}
