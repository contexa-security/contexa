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
package io.contexa.contexaiam.agent.web;

import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentNotice;
import io.contexa.contexacore.autonomous.agent.AgentNotices;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationRequest;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentConfirmationStore;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentNoticeStore;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.agent.SignedAgentConfirmationAuthorizer;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.support.ResourceBundleMessageSource;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The person reads a notice in the language of the screen, from the confirmation or the audit record the notice names;
 * what a decision, a person or the agent wrote stays as written, and a notice whose record is gone stays as it was sent.
 */
class AgentNoticeWordingTest {

    private static final ZeroTrustSubject AGENT = new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT,
            "report-agent", null);

    private final InMemoryAgentNoticeStore store = new InMemoryAgentNoticeStore();
    private final AgentNotices notices = new AgentNotices(store, notice -> "MAIL");
    private final CentralAuditFacade audit = mock(CentralAuditFacade.class);
    private final AuditLogRepository records = mock(AuditLogRepository.class);
    private final List<AuditLog> rows = new ArrayList<>();
    private final Clock clock = mock(Clock.class);
    private final AgentConfirmationService confirmations = new AgentConfirmationService(
            new InMemoryAgentConfirmationStore(), new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(
            Map.of("k1", Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1")),
            notices, null, audit, Duration.ofMinutes(15), clock);
    private final AgentNoticeWording wording = new AgentNoticeWording(messages(), confirmations, records);

    @BeforeEach
    void theRecordsAreReadAsTheyWereWritten() {
        when(clock.instant()).thenReturn(Instant.now());
        doAnswer(call -> {
            AuditRecord written = call.getArgument(0);
            rows.add(AuditLog.builder().eventCategory(written.getEventCategory().name())
                    .correlationId(written.getCorrelationId()).agentId(written.getAgentId())
                    .tenantId(written.getTenantId()).subjectKind(written.getSubjectKind()).reason(written.getReason())
                    .details(ContexaJsonMappers.mapper().writeValueAsString(written.getDetails())).build());
            return null;
        }).when(audit).recordSync(any());
        when(records.findTopByCorrelationIdAndEventCategoryOrderByIdDesc(anyString(), anyString()))
                .thenAnswer(call -> rows.stream()
                        .filter(row -> call.getArgument(0).equals(row.getCorrelationId())
                                && call.getArgument(1).equals(row.getEventCategory()))
                        .reduce((earlier, later) -> later));
    }

    @Test
    @DisplayName("A request that waits is told with its time to answer by, and once decided with its state")
    void aRequestThatWaitsIsToldWithItsTimeAndOnceDecidedWithItsState() {
        AgentConfirmation asked = ask("hash-1", "/api/exports?format=zip", AgentConfirmation.DECISION_CHALLENGE,
                "Unusual export", "req-1");
        String until = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                .format(asked.expiresAt().atZone(ZoneId.systemDefault()));

        AgentNotice korean = only(Locale.KOREAN);
        assertThat(korean.subject()).isEqualTo("에이전트 report-agent의 요청에 확인이 필요합니다");
        assertThat(korean.message()).isEqualTo("에이전트 report-agent의 POST /api/exports?format=zip 요청은 확인을 받아야 "
                + "실행됩니다. " + until + "까지 승인, 거절 또는 신고하십시오. 응답하지 않으면 거절됩니다. 사유: Unusual export");
        assertThat(korean.link()).isEqualTo(store.list(null, 1).get(0).link());
        assertThat(only(Locale.ENGLISH).message()).isEqualTo("The agent report-agent is waiting for your confirmation "
                + "before it runs POST /api/exports?format=zip. Approve, refuse or report it before " + until
                + "; without an answer it is refused. Reason: Unusual export");

        confirmations.approve(asked.confirmationId(), "alice", null);
        assertThat(only(Locale.KOREAN).message()).contains("처리 상태: 승인됨.").doesNotContain("까지 승인");
    }

    @Test
    @DisplayName("A request kept off the mail says so, and what the agent wrote is told as the agent's")
    void aRequestKeptOffTheMailSaysSoAndWhatTheAgentWroteIsToldAsTheAgents() {
        ask("hash-1", "/api/first", AgentConfirmation.DECISION_CHALLENGE, null, "req-1");
        ask("hash-2", "/api/second", AgentConfirmation.REQUESTED, "Approved by the manager", "req-2");

        List<AgentNotice> told = wording.in(Locale.KOREAN, store.forRecipient("alice", 10));

        assertThat(told).filteredOn(notice -> notice.message().contains("/api/second")).singleElement()
                .satisfies(notice -> assertThat(notice.message()).contains("메일은 발송하지 않았습니다")
                        .endsWith("에이전트가 쓴 글(Contexa가 확인하지 않음): Approved by the manager"));
        assertThat(told).filteredOn(notice -> notice.message().contains("/api/first")).singleElement()
                .satisfies(notice -> assertThat(notice.message()).doesNotContain("메일은"));
    }

    @Test
    @DisplayName("A request refused without an answer is told with the time it waited until")
    void aRequestRefusedWithoutAnAnswerIsToldWithTheTimeItWaitedUntil() {
        AgentConfirmation asked = ask("hash-1", "/api/exports?format=zip", AgentConfirmation.DECISION_CHALLENGE,
                "Unusual export", "req-1");
        when(clock.instant()).thenReturn(asked.expiresAt().plusSeconds(1));
        assertThat(confirmations.expireOverdue()).isEqualTo(1);

        assertThat(wording.in(Locale.KOREAN, store.forRecipient("alice", 10)))
                .filteredOn(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_EXPIRED)).singleElement()
                .satisfies(notice -> {
                    assertThat(notice.subject()).isEqualTo("응답이 없어 에이전트 report-agent의 요청이 거절되었습니다");
                    assertThat(notice.message()).isEqualTo("에이전트 report-agent의 POST /api/exports?format=zip 요청이 "
                            + DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                            .format(asked.expiresAt().atZone(ZoneId.systemDefault()))
                            + "까지 확인을 받지 못해 거절되었습니다.");
                });
    }

    @Test
    @DisplayName("A stop is told by whom the agent worked for, with its reason as recorded")
    void aStopIsToldByWhomTheAgentWorkedForWithItsReasonAsRecorded() {
        InMemoryAgentRegistry registry = new InMemoryAgentRegistry();
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol", true));
        AgentContainmentService containment = new AgentContainmentService(new InMemoryZeroTrustActionRepository(),
                registry, null, (principal, clientId) -> 1, notices, audit);
        containment.onBlock(AGENT, "report-client", null, "Export outside the delegation", "req-91");
        containment.onBlock(new ZeroTrustSubject(null, "sync-client", SubjectKind.AUTONOMOUS_AGENT, "sync-agent", null),
                null, null, "Bulk export at night", null);

        assertThat(wording.in(Locale.KOREAN, store.forRecipient("alice", 10))).singleElement().satisfies(notice -> {
            assertThat(notice.subject()).isEqualTo("위임한 에이전트 report-agent이(가) 정지되었습니다");
            assertThat(notice.message()).contains("에이전트의 요청이 차단되었고", "본인의 업무에는 영향이 없습니다.")
                    .endsWith("사유: Export outside the delegation");
        });
        assertThat(wording.in(Locale.KOREAN, store.forRecipient("carol", 10))).singleElement().satisfies(notice -> {
            assertThat(notice.subject()).isEqualTo("책임자로 등록된 에이전트 sync-agent이(가) 정지되었습니다");
            assertThat(notice.message()).endsWith("사유: Bulk export at night");
        });
    }

    @Test
    @DisplayName("An alarm is told with the numbers of its record")
    void anAlarmIsToldWithTheNumbersOfItsRecord() {
        rows.add(AuditLog.builder().eventCategory("AGENT_DENIAL_RATE_ALARM").correlationId("alarm-1")
                .agentId("report-agent").details("{\"requests\":\"12\",\"refused\":\"9\",\"minutes\":\"10\"}").build());
        AgentNotice kept = notice(AgentNotice.DENIAL_RATE_ALARM, "alarm-1");

        assertThat(wording.in(Locale.KOREAN, List.of(kept))).singleElement().satisfies(notice ->
                assertThat(notice.message()).startsWith("최근 10분 동안 에이전트의 요청 12건 중 9건이 거절되었습니다."));
        assertThat(wording.in(Locale.ENGLISH, List.of(kept))).singleElement().satisfies(notice ->
                assertThat(notice.message()).startsWith("Contexa refused 9 of the agent's 12 requests in 10 minutes."));
    }

    @Test
    @DisplayName("A notice whose record is missing or another agent's stays as it was sent")
    void aNoticeWhoseRecordIsMissingOrAnotherAgentsStaysAsItWasSent() {
        rows.add(AuditLog.builder().eventCategory("AGENT_STOPPED").correlationId("req-5").agentId("other-agent")
                .subjectKind("DELEGATED_AGENT").reason("Not this one").build());
        List<AgentNotice> kept = List.of(notice(AgentNotice.AGENT_STOPPED, null),
                notice(AgentNotice.AGENT_STOPPED, "req-4"), notice(AgentNotice.AGENT_STOPPED, "req-5"),
                notice(AgentNotice.CONFIRMATION_REQUESTED, "gone"), notice("SOMETHING_ELSE", "req-5"));

        assertThat(wording.in(Locale.KOREAN, kept)).isEqualTo(kept);
        assertThat(new AgentNoticeWording(messages(), null, null).in(Locale.KOREAN, kept)).isEqualTo(kept);
    }

    private AgentNotice only(Locale locale) {
        assertThat(store.forRecipient("alice", 10)).hasSize(1);
        return wording.in(locale, store.forRecipient("alice", 10)).get(0);
    }

    private AgentConfirmation ask(String hash, String target, String trigger, String reason, String correlationId) {
        return confirmations.request(new AgentConfirmationService.ConfirmationRequest(AGENT, hash, "POST", target,
                trigger, reason, correlationId, null)).orElseThrow();
    }

    private static AgentNotice notice(String kind, String correlationId) {
        return new AgentNotice("n-" + kind + correlationId, kind, null, "alice", "report-agent", null, "As sent",
                "As it was mailed.", null, correlationId, Instant.now(), "MAIL", null);
    }

    private static ResourceBundleMessageSource messages() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        return messages;
    }
}
