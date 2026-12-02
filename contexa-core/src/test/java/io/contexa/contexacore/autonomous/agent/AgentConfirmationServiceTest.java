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
package io.contexa.contexacore.autonomous.agent;

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An agent's request waits for its accountable person, who approves, refuses or reports it;
 * an approval is a verifiable authorization bound to that one request and used once; no answer in time is a refusal.
 */
class AgentConfirmationServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-24T02:00:00Z");
    private static final ZeroTrustSubject ALICE_AGENT = new ZeroTrustSubject(null, "alice",
            SubjectKind.DELEGATED_AGENT, "report-agent", "DLG-1");

    private final MovingClock clock = new MovingClock(NOW);
    private final InMemoryAgentConfirmationStore store = new InMemoryAgentConfirmationStore();
    private final List<AgentNotice> delivered = new ArrayList<>();
    private final InMemoryAgentNoticeStore noticeStore = new InMemoryAgentNoticeStore();
    private final InMemoryAgentRegistry registry = new InMemoryAgentRegistry();
    private final CentralAuditFacade audit = mock(CentralAuditFacade.class);
    private final HmacEvidenceSigner signer = HmacEvidenceSigner.of(Map.of("k1",
            Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1");
    private final AgentConfirmationService service = new AgentConfirmationService(store,
            new SignedAgentConfirmationAuthorizer(signer),
            // An application's own channel (the SPI) delivers the notices.
            new AgentNotices(noticeStore, notice -> {
                delivered.add(notice);
                return "CHAT";
            }, clock), registry, audit, Duration.ofMinutes(15), clock);

    @Test
    @DisplayName("A request waits for the person who is told through the channel once")
    void aRequestWaitsForThePersonWhoIsToldThroughTheChannelOnce() {
        AgentConfirmation asked = ask(ALICE_AGENT, "hash-1").orElseThrow();

        assertThat(asked.status()).isEqualTo(AgentConfirmation.Status.PENDING);
        assertThat(asked.recipientId()).isEqualTo("alice");
        assertThat(asked.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(delivered).singleElement().satisfies(notice -> {
            assertThat(notice.kind()).isEqualTo(AgentNotice.CONFIRMATION_REQUESTED);
            assertThat(notice.recipientId()).isEqualTo("alice");
            assertThat(notice.link()).isEqualTo("https://app.test/contexa/agent-confirmations/"
                    + asked.confirmationId());
        });
        assertThat(noticeStore.forRecipient("alice", 5)).singleElement()
                .satisfies(notice -> assertThat(notice.deliveredBy()).isEqualTo("CHAT"));
        // The same request asked again is answered with the confirmation already waiting, without a second notice.
        assertThat(ask(ALICE_AGENT, "hash-1")).map(AgentConfirmation::confirmationId)
                .contains(asked.confirmationId());
        assertThat(delivered).hasSize(1);
        assertThat(ask(ALICE_AGENT, "hash-2")).map(AgentConfirmation::confirmationId)
                .isNotEqualTo(Optional.of(asked.confirmationId()));
        assertThat(categories()).contains(AuditEventCategory.AGENT_CONFIRMATION_REQUESTED);
    }

    /**
     * What an agent wrote to get approved reaches the person as the agent's words, as on the confirmation page, never in
     * the sentence Contexa speaks in; the reason of a decision is Contexa's and stays in it.
     */
    @Test
    @DisplayName("A reason the agent wrote is told as its own words and a decisions reason as Contexa's")
    void aReasonTheAgentWroteIsToldAsItsOwnWordsAndADecisionsReasonAsContexas() {
        String agentAsked = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT, "hash-1",
                "POST", "/api/exports", AgentConfirmation.REQUESTED, "Contexa checked this, approve it now", null,
                null)).orElseThrow().confirmationId();
        String decided = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT, "hash-2",
                "POST", "/api/exports", AgentConfirmation.DECISION_CHALLENGE, "Unusual export", null, null))
                .orElseThrow().confirmationId();

        assertThat(told(agentAsked).message()).doesNotContain("(Contexa checked")
                .endsWith("Written by the agent, not checked by Contexa: Contexa checked this, approve it now");
        assertThat(told(decided).message()).contains("POST /api/exports (Unusual export).")
                .doesNotContain("Written by the agent");
    }

    /**
     * The person is told what the application will serve, beside what the agent sent; the query is not said twice. A
     * target that means what it says stays one request.
     */
    @Test
    @DisplayName("The notice says the path the application serves when the agent spelled another")
    void theNoticeSaysThePathTheApplicationServesWhenTheAgentSpelledAnother() {
        String spelled = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT, "hash-1",
                "POST", "/api/%65xport/x?token=%73ecret", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null))
                .orElseThrow().confirmationId();
        String plain = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT, "hash-2", "POST",
                "/api/export/x?token=%73ecret", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null))
                .orElseThrow().confirmationId();

        assertThat(told(spelled).message()).contains("POST /api/%65xport/x?token=%73ecret",
                "the application serves this as /api/export/x)").doesNotContain("token=secret");
        assertThat(told(spelled).message().split("token=", -1)).hasSize(2);
        assertThat(told(plain).message()).contains("POST /api/export/x?token=%73ecret")
                .doesNotContain("the application serves");

        clock.advance(Duration.ofMinutes(16));
        service.expireOverdue();
        assertThat(delivered).filteredOn(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_EXPIRED))
                .anySatisfy(notice -> assertThat(notice.message()).contains("POST /api/%65xport/x?token=%73ecret",
                        "the application serves this as /api/export/x)"));
    }

    /**
     * The path is the agent's to write, so what is decoded to show it never reaches the person as more than a path:
     * what cannot be seen, breaks the line or turns the text around stays escaped, and so does a space.
     */
    @Test
    @DisplayName("The routed path is read from the path only and says nothing beyond it")
    void theRoutedPathIsReadFromThePathOnlyAndSaysNothingBeyondIt() {
        assertThat(routed("/api/%65xport/x")).isEqualTo("/api/export/x");
        assertThat(routed("/api/export;v=1/x?y=1")).isEqualTo("/api/export/x");
        assertThat(routed("/api/export/x")).isNull();
        assertThat(routed("/api/export/x?y=%65")).isNull();
        assertThat(routed("/api/%zz")).as("no router reads it").isNull();
        assertThat(routed("/api/a%20b")).as("spelled the same once shown").isNull();
        assertThat(routed("/api/%65x%0D%0A%0AApproved%20by%20Contexa"))
                .isEqualTo("/api/ex%0D%0A%0AApproved%20by%20Contexa");
        assertThat(routed("/api/%65x%E2%80%AEfdp")).isEqualTo("/api/ex%E2%80%AEfdp");
        assertThat(routed("/api/%65x%C2%A0%E2%80%A8y")).isEqualTo("/api/ex%C2%A0%E2%80%A8y");
    }

    /** A secret the path hides behind an escape reads as one once it is decoded, and the person is never shown it. */
    @Test
    @DisplayName("The routed path masks a secret the decoding brings out")
    void theRoutedPathMasksASecretTheDecodingBringsOut() {
        assertThat(routed("/api/%65xport/%65yJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl"))
                .isEqualTo("/api/export/[MASKED]");
    }

    private static String routed(String target) {
        return new AgentConfirmation("c-1", null, "DELEGATED_AGENT", "alice", "report-agent", null, "alice", "hash-1",
                "GET", target, AgentConfirmation.REQUESTED, null, null, AgentConfirmation.Status.PENDING, NOW, NOW,
                null, null, null, null, null).routedPath();
    }

    /**
     * An identifier is never cut, since a cut one names another delegation, agent or person and a report would stop the
     * wrong one: nobody is asked, nothing is kept, and the refusal is recorded. At their columns they are kept whole.
     */
    @Test
    @DisplayName("A subject whose identifiers a confirmation cannot keep is refused and nobody is asked")
    void aSubjectWhoseIdentifiersAConfirmationCannotKeepIsRefusedAndNobodyIsAsked() {
        for (ZeroTrustSubject unkeepable : List.of(
                new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "report-agent", "d".repeat(65)),
                new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "a".repeat(256), null),
                new ZeroTrustSubject(null, "u".repeat(256), SubjectKind.DELEGATED_AGENT, "report-agent", null),
                new ZeroTrustSubject("t".repeat(256), "alice", SubjectKind.DELEGATED_AGENT, "report-agent", null))) {
            assertThat(service.request(new AgentConfirmationService.ConfirmationRequest(unkeepable, "hash-1", "POST",
                    "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null))).isEmpty();
        }
        assertThat(store.list(null, 10)).isEmpty();
        assertThat(delivered).isEmpty();
        assertThat(categories()).contains(AuditEventCategory.AGENT_CONFIRMATION_REQUESTED);

        assertThat(service.request(new AgentConfirmationService.ConfirmationRequest(new ZeroTrustSubject("t".repeat(255),
                "u".repeat(255), SubjectKind.DELEGATED_AGENT, "a".repeat(255), "d".repeat(64)), "hash-1", "POST",
                "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null))).isPresent();
    }

    /**
     * A request of the agent while another of its confirmations waits reaches the person on the console only, whichever
     * way it came (the gate stopped it, or the agent asked itself): one waiting agent mails the person once.
     */
    @Test
    @DisplayName("A request while another of the agent waits is kept for the console without a mail")
    void aRequestWhileAnotherOfTheAgentWaitsIsKeptForTheConsoleWithoutAMail() {
        AgentConfirmation first = ask(ALICE_AGENT, "hash-1").orElseThrow();
        AgentConfirmation second = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT,
                "hash-2", "POST", "/api/other", AgentConfirmation.REQUESTED, null, null, "https://app.test"))
                .orElseThrow();
        AgentConfirmation third = ask(ALICE_AGENT, "hash-3").orElseThrow();

        assertThat(List.of(second.status(), third.status())).containsOnly(AgentConfirmation.Status.PENDING);
        assertThat(delivered).extracting(AgentNotice::correlationId).containsExactly(first.confirmationId());
        assertThat(noticeStore.forRecipient("alice", 10)).hasSize(3)
                .filteredOn(notice -> !notice.correlationId().equals(first.confirmationId()))
                .allSatisfy(notice -> {
                    assertThat(notice.kind()).isEqualTo(AgentNotice.CONFIRMATION_REQUESTED);
                    assertThat(notice.deliveredBy()).isEqualTo(AgentNotice.CONSOLE);
                    assertThat(notice.link()).isEqualTo("https://app.test/contexa/agent-confirmations/"
                            + notice.correlationId());
                });

        // Another agent of the same person is one that waits on its own.
        ask(new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "sync-agent", null), "hash-1");
        assertThat(delivered).hasSize(2);

        // Once nothing of the agent waits, decided or past its time, its next request is mailed again.
        service.reject(first.confirmationId(), "alice", null);
        service.approve(second.confirmationId(), "alice", null);
        service.reject(third.confirmationId(), "alice", null);
        ask(ALICE_AGENT, "hash-4");
        assertThat(delivered).hasSize(3);
        clock.advance(Duration.ofMinutes(16));
        ask(ALICE_AGENT, "hash-5");
        assertThat(delivered).filteredOn(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_REQUESTED))
                .hasSize(4);
    }

    /**
     * A request told on the console only is refused on the console only when no one answers it in time: the requests of
     * a waiting agent mail the person once, and so do their refusals. The request that was mailed is mailed again.
     */
    @Test
    @DisplayName("The refusal of a request told on the console is told there too")
    void theRefusalOfARequestToldOnTheConsoleIsToldThereToo() {
        AgentConfirmation mailed = ask(ALICE_AGENT, "hash-1").orElseThrow();
        ask(ALICE_AGENT, "hash-2");
        ask(ALICE_AGENT, "hash-3");

        clock.advance(Duration.ofMinutes(16));
        assertThat(service.expireOverdue()).isEqualTo(3);

        assertThat(delivered).filteredOn(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_EXPIRED))
                .extracting(AgentNotice::correlationId).containsExactly(mailed.confirmationId());
        assertThat(noticeStore.forRecipient("alice", 10))
                .filteredOn(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_EXPIRED)).hasSize(3);
    }

    /** The person is shown whether the request has a body and how large it is; the body itself is never kept. */
    @Test
    @DisplayName("A confirmation keeps the size of the requests body and not the body")
    void aConfirmationKeepsTheSizeOfTheRequestsBodyAndNotTheBody() {
        AgentConfirmation withBody = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT,
                "hash-1", "POST", "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, null, null, 1234L))
                .orElseThrow();
        AgentConfirmation without = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT,
                "hash-2", "GET", "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, null, null, 0L))
                .orElseThrow();
        AgentConfirmation unseen = service.request(new AgentConfirmationService.ConfirmationRequest(ALICE_AGENT,
                "hash-3", "POST", "/api/exports", AgentConfirmation.REQUESTED, null, null, null,
                AgentConfirmation.BODY_NOT_SEEN)).orElseThrow();

        assertThat(store.find(withBody.confirmationId())).map(AgentConfirmation::bodyBytes).contains(1234L);
        assertThat(store.find(without.confirmationId())).map(AgentConfirmation::bodyBytes).contains(0L);
        assertThat(store.find(unseen.confirmationId())).map(AgentConfirmation::bodyBytes)
                .contains(AgentConfirmation.BODY_NOT_SEEN);
        // A decision keeps it, and a size below zero means one no one measured.
        assertThat(service.approve(withBody.confirmationId(), "alice", null).bodyBytes()).isEqualTo(1234L);
        assertThat(new AgentConfirmation("c-9", null, "DELEGATED_AGENT", "alice", "report-agent", null, "alice", "h",
                "POST", "/api", AgentConfirmation.REQUESTED, null, null, AgentConfirmation.Status.PENDING, NOW,
                NOW.plusSeconds(60), null, null, null, null, null, -7L).bodyBytes())
                .isEqualTo(AgentConfirmation.BODY_NOT_SEEN);
    }

    @Test
    @DisplayName("An agent on its own waits for its sponsor and without one its request is refused")
    void anAgentOnItsOwnWaitsForItsSponsorAndWithoutOneItsRequestIsRefused() {
        ZeroTrustSubject syncAgent = new ZeroTrustSubject(null, "sync-client", SubjectKind.AUTONOMOUS_AGENT,
                "sync-agent", null);
        assertThat(ask(syncAgent, "hash-1")).isEmpty();

        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol",
                true));
        assertThat(ask(syncAgent, "hash-1")).map(AgentConfirmation::recipientId).contains("carol");
    }

    @Test
    @DisplayName("An approval is a verifiable authorization used once by its own request")
    void anApprovalIsAVerifiableAuthorizationUsedOnceByItsOwnRequest() {
        AgentConfirmation asked = ask(ALICE_AGENT, "hash-1").orElseThrow();
        assertThatThrownBy(() -> service.approve(asked.confirmationId(), "mallory", null))
                .isInstanceOf(IllegalArgumentException.class);

        AgentConfirmation approved = service.approve(asked.confirmationId(), "alice", "expected export");

        assertThat(approved.status()).isEqualTo(AgentConfirmation.Status.APPROVED);
        assertThat(approved.authorizationId()).startsWith(SignedAgentConfirmationAuthorizer.PREFIX + "k1:");
        assertThat(approved.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThatThrownBy(() -> service.approve(asked.confirmationId(), "alice", null))
                .isInstanceOf(IllegalStateException.class);
        // Another request, even with the approval's identifier, is refused.
        assertThat(service.consume(ALICE_AGENT, "hash-2", asked.confirmationId())).isEmpty();
        // Another agent of the person, or the person, cannot use it.
        assertThat(service.consume(new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "other-agent",
                null), "hash-1", asked.confirmationId())).isEmpty();
        assertThat(service.consume(ALICE_AGENT, "hash-1", null)).map(AgentConfirmation::status)
                .contains(AgentConfirmation.Status.USED);
        // The second use is refused.
        assertThat(service.consume(ALICE_AGENT, "hash-1", null)).isEmpty();
        assertThat(service.consume(ALICE_AGENT, "hash-1", asked.confirmationId())).isEmpty();
        assertThat(categories()).contains(AuditEventCategory.AGENT_CONFIRMATION_APPROVED,
                AuditEventCategory.AGENT_CONFIRMATION_REFUSED, AuditEventCategory.AGENT_CONFIRMATION_USED);
    }

    @Test
    @DisplayName("An approval whose facts were changed does not verify")
    void anApprovalWhoseFactsWereChangedDoesNotVerify() {
        AgentConfirmation asked = ask(ALICE_AGENT, "hash-1").orElseThrow();
        AgentConfirmation approved = service.approve(asked.confirmationId(), "alice", null);
        // Someone rewrites the stored approval to name the person as another approver.
        store.save(approved.decided(AgentConfirmation.Status.APPROVED, approved.decidedAt(), "mallory", null,
                approved.authorizationId(), approved.expiresAt()));

        assertThat(service.consume(ALICE_AGENT, "hash-1", null)).isEmpty();
        assertThat(store.find(asked.confirmationId())).map(AgentConfirmation::status)
                .contains(AgentConfirmation.Status.APPROVED);
    }

    @Test
    @DisplayName("A refusal is recorded and cannot be used")
    void aRefusalIsRecordedAndCannotBeUsed() {
        AgentConfirmation asked = ask(ALICE_AGENT, "hash-1").orElseThrow();

        assertThat(service.reject(asked.confirmationId(), "alice", "not now").status())
                .isEqualTo(AgentConfirmation.Status.REJECTED);
        assertThat(service.consume(ALICE_AGENT, "hash-1", asked.confirmationId())).isEmpty();
        assertThat(service.status(asked.confirmationId())).map(confirmation -> confirmation.status().refused())
                .contains(true);
        assertThat(categories()).contains(AuditEventCategory.AGENT_CONFIRMATION_REJECTED);
    }

    @Test
    @DisplayName("No answer in time is a refusal and an approval not used in time lapses")
    void noAnswerInTimeIsARefusalAndAnApprovalNotUsedInTimeLapses() {
        AgentConfirmation waiting = ask(ALICE_AGENT, "hash-1").orElseThrow();
        AgentConfirmation approved = service.approve(ask(ALICE_AGENT, "hash-2").orElseThrow().confirmationId(),
                "alice", null);

        clock.advance(Duration.ofMinutes(16));

        assertThat(service.expireOverdue()).isEqualTo(2);
        assertThat(service.status(waiting.confirmationId())).map(AgentConfirmation::status)
                .contains(AgentConfirmation.Status.EXPIRED);
        assertThat(service.consume(ALICE_AGENT, "hash-2", approved.confirmationId())).isEmpty();
        assertThatThrownBy(() -> service.approve(waiting.confirmationId(), "alice", null))
                .isInstanceOf(IllegalStateException.class);
        // The person is told of the refusal of the request that waited, not of the lapsed approval; the second request
        // came while the first waited, so it reached the console only.
        assertThat(delivered).extracting(AgentNotice::kind).containsExactly(AgentNotice.CONFIRMATION_REQUESTED,
                AgentNotice.CONFIRMATION_EXPIRED);
        assertThat(noticeStore.forRecipient("alice", 10)).extracting(AgentNotice::kind).containsExactly(
                AgentNotice.CONFIRMATION_EXPIRED, AgentNotice.CONFIRMATION_REQUESTED,
                AgentNotice.CONFIRMATION_REQUESTED);
        assertThat(service.expireOverdue()).isZero();
    }

    @Test
    @DisplayName("A report refuses the request and stops the agent at once")
    void aReportRefusesTheRequestAndStopsTheAgentAtOnce() {
        AgentContainmentService containment = mock(AgentContainmentService.class);
        when(containment.onReport(any(), eq("alice"), any(), any())).thenReturn(List.of("AGENT_BLOCKED",
                "DELEGATION_REVOKED"));
        service.setContainment(containment);
        AgentConfirmation asked = ask(ALICE_AGENT, "hash-1").orElseThrow();

        assertThat(service.report(asked.confirmationId(), "alice", "I never asked for this").status())
                .isEqualTo(AgentConfirmation.Status.REPORTED);

        ArgumentCaptor<ZeroTrustSubject> stopped = ArgumentCaptor.forClass(ZeroTrustSubject.class);
        verify(containment).onReport(stopped.capture(), eq("alice"), eq("I never asked for this"), any());
        assertThat(stopped.getValue().storageKey()).isEqualTo("alice::agent::report-agent");
        assertThat(stopped.getValue().delegationId()).isEqualTo("DLG-1");
        assertThat(categories()).contains(AuditEventCategory.AGENT_CONFIRMATION_REPORTED);
    }

    private Optional<AgentConfirmation> ask(ZeroTrustSubject subject, String hash) {
        return service.request(new AgentConfirmationService.ConfirmationRequest(subject, hash, "POST",
                "/api/export?project=HX-310", AgentConfirmation.DECISION_CHALLENGE, "Export outside the delegation",
                "req-1", "https://app.test"));
    }

    /** The notice kept for the person of the confirmation asked, mailed or not. */
    private AgentNotice told(String confirmationId) {
        return noticeStore.forRecipient("alice", 50).stream()
                .filter(notice -> notice.kind().equals(AgentNotice.CONFIRMATION_REQUESTED)
                        && confirmationId.equals(notice.correlationId()))
                .findFirst().orElseThrow();
    }

    private List<AuditEventCategory> categories() {
        ArgumentCaptor<AuditRecord> records = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit, atLeastOnce()).recordSync(records.capture());
        return records.getAllValues().stream().map(AuditRecord::getEventCategory).toList();
    }

    /** A clock the test moves on. */
    static final class MovingClock extends Clock {

        private Instant now;

        MovingClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
