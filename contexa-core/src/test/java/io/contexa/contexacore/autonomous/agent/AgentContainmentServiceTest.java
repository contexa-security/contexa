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

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.CredentialFacts;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A BLOCK stops the agent only. Acting for a person, its delegation and the tokens its client holds
 * for that person are revoked and the person is told; acting on its own, it is suspended, its tokens are revoked and
 * its sponsor is told. The person's own work and other agents are not touched.
 */
class AgentContainmentServiceTest {

    private static final Instant NOW = Instant.parse("2026-10-24T01:00:00Z");

    private final InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
    private final InMemoryAgentRegistry registry = new InMemoryAgentRegistry(Clock.fixed(NOW, ZoneOffset.UTC));
    private final InMemoryDelegationRegistry delegations = new InMemoryDelegationRegistry(Duration.ofDays(30),
            Clock.fixed(NOW, ZoneOffset.UTC));
    private final List<String> revoked = new ArrayList<>();
    private final InMemoryAgentNoticeStore noticeStore = new InMemoryAgentNoticeStore();
    private final CentralAuditFacade audit = mock(CentralAuditFacade.class);
    private final AgentContainmentService containment = new AgentContainmentService(actions, registry, delegations,
            (principal, clientId) -> {
                revoked.add(principal + "/" + clientId);
                return 2;
            },
            new AgentNotices(noticeStore, notice -> "MAIL", Clock.fixed(NOW, ZoneOffset.UTC)), audit);

    @Test
    @DisplayName("A block of an agent acting for a person revokes its delegation and tokens and tells the person")
    void aBlockOfAnAgentActingForAPersonRevokesItsDelegationAndTokensAndTellsThePerson() {
        registry.register(new AgentRegistrationRequest(null, "report-agent", "Report", null, "report-client",
                "carol", true));
        AgentDelegation delegation = delegations.record(new AgentDelegationRequest(null, "alice", "report-agent", null,
                "REPORTING", "Prepare the weekly HX-310 drawing report", List.of("READ"), List.of("HX-310"), null,
                null, null, NOW.minusSeconds(3600), NOW.plus(Duration.ofDays(3)), null, null));
        actions.saveAction("alice", ZeroTrustAction.ALLOW, Map.of());
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        event.addMetadata("delegationId", delegation.delegationId());
        event.addMetadata(CredentialFacts.CLIENT_ID, "report-client");
        event.addMetadata("requestId", "req-91");

        List<String> steps = containment.onBlock(event, "Export outside the delegation");

        assertThat(steps).containsExactly("DELEGATION_REVOKED", "TOKENS_REVOKED(2)", "DELEGATOR_NOTIFIED(MAIL)");
        assertThat(delegations.find(delegation.delegationId())).map(AgentDelegation::revokedBy)
                .contains(AgentContainmentService.REVOKED_BY);
        // The tokens the agent's client holds for the person, not the person's own.
        assertThat(revoked).containsExactly("alice/report-client");
        assertThat(noticeStore.list(null, 10)).singleElement().satisfies(notice -> {
            assertThat(notice.recipientId()).isEqualTo("alice");
            assertThat(notice.kind()).isEqualTo(AgentNotice.AGENT_STOPPED);
            assertThat(notice.delegationId()).isEqualTo(delegation.delegationId());
            assertThat(notice.correlationId()).isEqualTo("req-91");
            assertThat(notice.deliveredBy()).isEqualTo("MAIL");
        });
        // The person's own decision and the agent's registration stay.
        assertThat(actions.getCurrentAction("alice")).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(registry.find(null, "report-agent")).map(AgentRegistration::status).contains(AgentStatus.ACTIVE);
        AuditRecord record = auditRecord();
        assertThat(record.getEventCategory()).isEqualTo(AuditEventCategory.AGENT_STOPPED);
        assertThat(record.getSubjectKind()).isEqualTo("DELEGATED_AGENT");
        assertThat(record.getDelegatorId()).isEqualTo("alice");
        assertThat(record.getDelegationId()).isEqualTo(delegation.delegationId());
        assertThat(record.getCorrelationId()).isEqualTo("req-91");
        assertThat(record.getDetails()).containsEntry("steps",
                "DELEGATION_REVOKED, TOKENS_REVOKED(2), DELEGATOR_NOTIFIED(MAIL)");
    }

    @Test
    @DisplayName("A block of an agent acting on its own suspends it and tells its sponsor")
    void aBlockOfAnAgentActingOnItsOwnSuspendsItAndTellsItsSponsor() {
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol",
                true));

        List<String> steps = containment.onBlock(new ZeroTrustSubject(null, "sync-client",
                SubjectKind.AUTONOMOUS_AGENT, "sync-agent", null), null,
                null, "Bulk export at night", "req-7");

        assertThat(steps).containsExactly("AGENT_SUSPENDED", "TOKENS_REVOKED(2)", "SPONSOR_NOTIFIED(MAIL)");
        assertThat(registry.find(null, "sync-agent")).hasValueSatisfying(agent -> {
            assertThat(agent.status()).isEqualTo(AgentStatus.SUSPENDED);
            assertThat(agent.statusReason()).isEqualTo("BLOCK: Bulk export at night");
        });
        // Its own tokens: the client is the principal of a client-credentials token.
        assertThat(revoked).containsExactly("sync-client/sync-client");
        // Without an accountable person on the request, the sponsor the registration names is told.
        assertThat(noticeStore.list(null, 10)).singleElement()
                .satisfies(notice -> assertThat(notice.recipientId()).isEqualTo("carol"));
    }

    /**
     * An agent admitted under the single-tenant registration is stopped when a request in a tenant is blocked,
     * as the event publisher reads that registration for the tenant's request.
     */
    @Test
    @DisplayName("A block in a tenant stops the agent registered without a tenant")
    void aBlockInATenantStopsTheAgentRegisteredWithoutATenant() {
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol",
                true));

        List<String> steps = containment.onBlock(new ZeroTrustSubject("tenant-a", "sync-client",
                SubjectKind.AUTONOMOUS_AGENT, "sync-agent", null), null, null, "Bulk export at night", "req-8");

        assertThat(steps).containsExactly("AGENT_SUSPENDED", "TOKENS_REVOKED(2)", "SPONSOR_NOTIFIED(MAIL)");
        assertThat(registry.find(null, "sync-agent")).map(AgentRegistration::status).contains(AgentStatus.SUSPENDED);
    }

    /** The notice and the audit record of a stop outside a request (a passed call limit) name each other too. */
    @Test
    @DisplayName("A stop without a request gives its notice and its record one id")
    void aStopWithoutARequestGivesItsNoticeAndItsRecordOneId() {
        containment.onBlock(new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "report-agent", null),
                null, null, "The agent made 31 calls in a minute", null);

        String recorded = auditRecord().getCorrelationId();
        assertThat(recorded).isNotBlank();
        assertThat(noticeStore.list(null, 10)).singleElement()
                .satisfies(notice -> assertThat(notice.correlationId()).isEqualTo(recorded));
    }

    @Test
    @DisplayName("A reported agent is blocked at once and stopped as a block stops it")
    void aReportedAgentIsBlockedAtOnceAndStoppedAsABlockStopsIt() {
        AgentDelegation delegation = delegations.record(new AgentDelegationRequest(null, "alice", "report-agent", null,
                "REPORTING", "Prepare the weekly HX-310 drawing report", List.of("READ"), List.of("HX-310"), null,
                null, null, NOW.minusSeconds(3600), NOW.plus(Duration.ofDays(3)), null, null));

        List<String> steps = containment.onReport(new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT,
                "report-agent", delegation.delegationId()), "alice", "I never asked for this", "req-5");

        assertThat(steps).startsWith("AGENT_BLOCKED", "DELEGATION_REVOKED");
        assertThat(actions.getCurrentAction("alice::agent::report-agent")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(actions.getCurrentAction("alice")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(delegations.find(delegation.delegationId())).map(AgentDelegation::revokedAt).isPresent();
        assertThat(auditRecord().getReason()).isEqualTo("Reported by alice: I never asked for this");
    }

    @Test
    @DisplayName("A persons block is no agent stop")
    void aPersonsBlockIsNoAgentStop() {
        SecurityEvent event = SecurityEvent.builder().userId("alice").build();

        assertThat(containment.onBlock(event, "Impossible travel")).isEmpty();
        assertThat(containment.onBlock(ZeroTrustSubject.person("alice"), "client", null, "x", null)).isEmpty();
        assertThat(revoked).isEmpty();
        assertThat(noticeStore.list(null, 10)).isEmpty();
        verify(audit, never()).recordSync(any());
    }

    @Test
    @DisplayName("A failing step is recorded and the others still run")
    void aFailingStepIsRecordedAndTheOthersStillRun() {
        AgentContainmentService failing = new AgentContainmentService(actions, registry, delegations,
                (principal, clientId) -> {
                    throw new IllegalStateException("authorization server down");
                }, new AgentNotices(noticeStore, null, Clock.fixed(NOW, ZoneOffset.UTC)), audit);
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol",
                true));

        List<String> steps = failing.onBlock(new ZeroTrustSubject(null, "sync-client",
                SubjectKind.AUTONOMOUS_AGENT, "sync-agent", null), null,
                "dave", "Bulk export", null);

        assertThat(steps).containsExactly("AGENT_SUSPENDED", "TOKEN_REVOCATION_FAILED", "SPONSOR_NOTIFIED(CONSOLE)");
        assertThat(noticeStore.list(null, 10)).singleElement()
                .satisfies(notice -> assertThat(notice.recipientId()).isEqualTo("dave"));
    }

    @Test
    @DisplayName("Releasing an agent stopped for a person clears only its decisions for that person")
    void releasingAnAgentStoppedForAPersonClearsOnlyItsDecisionsForThatPerson() {
        actions.saveAction("alice", ZeroTrustAction.ALLOW, Map.of());
        actions.saveAction("alice::agent::report-agent", ZeroTrustAction.BLOCK, Map.of());
        actions.saveAction("bob::agent::report-agent", ZeroTrustAction.BLOCK, Map.of());

        containment.releaseDelegatedAgent("alice", "report-agent", "admin", "reviewed");

        assertThat(actions.getCurrentAction("alice::agent::report-agent")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(actions.getCurrentAction("bob::agent::report-agent")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(actions.getCurrentAction("alice")).isEqualTo(ZeroTrustAction.ALLOW);
        AuditRecord record = auditRecord();
        assertThat(record.getEventCategory()).isEqualTo(AuditEventCategory.AGENT_RELEASED);
        assertThat(record.getPrincipalName()).isEqualTo("admin");
        assertThat(record.getDelegatorId()).isEqualTo("alice");
        assertThat(record.getReason()).isEqualTo("reviewed");
    }

    @Test
    @DisplayName("Releasing a suspended agent resumes it and clears its own decisions")
    void releasingASuspendedAgentResumesItAndClearsItsOwnDecisions() {
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "carol",
                true));
        registry.suspend(null, "sync-agent", "BLOCK: Bulk export");
        actions.saveAction("sync-client", ZeroTrustAction.BLOCK, Map.of());

        assertThat(containment.releaseAgent(null, "sync-agent", "admin", "reviewed")).isTrue();
        assertThat(containment.releaseAgent(null, "unknown-agent", "admin", "reviewed")).isFalse();

        assertThat(registry.find(null, "sync-agent")).map(AgentRegistration::status).contains(AgentStatus.ACTIVE);
        assertThat(actions.getCurrentAction("sync-client")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThatThrownBy(() -> containment.releaseDelegatedAgent(" ", "report-agent", "admin", "x"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("The key of a confirmation is the key of the decisions")
    void theKeyOfAConfirmationIsTheKeyOfTheDecisions() {
        AgentConfirmation person = new AgentConfirmation("c-1", null, "AUTONOMOUS_AGENT", "console::bot", "agent-1", null,
                "carol", "hash", "POST", "/orders", "trigger", "reason", null, AgentConfirmation.Status.PENDING,
                Instant.parse("2026-11-05T10:00:00Z"), Instant.parse("2026-11-05T11:00:00Z"), null, null, null, null, null);

        assertThat(person.subjectKey()).isEqualTo(ZeroTrustUserKey.person("console::bot"));
    }

    @Test
    @DisplayName("Releasing an agent named as an internal key leaves that keys decisions")
    void releasingAnAgentNamedAsAnInternalKeyLeavesThatKeysDecisions() {
        actions.saveAction("console::admin", ZeroTrustAction.BLOCK, Map.of());
        actions.saveAction(ZeroTrustUserKey.person("console::admin"), ZeroTrustAction.BLOCK, Map.of());

        containment.releaseAgent(null, "console::admin", "admin", "reviewed");

        assertThat(actions.getCurrentAction("console::admin")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(actions.getCurrentAction(ZeroTrustUserKey.person("console::admin")))
                .isNotEqualTo(ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("The kill switch suspends the active agents in scope and its release resumes only those")
    void theKillSwitchSuspendsTheActiveAgentsInScopeAndItsReleaseResumesOnlyThose() {
        registry.register(new AgentRegistrationRequest(null, "a1", "A1", "REPORTING", "c1", "carol", true));
        registry.register(new AgentRegistrationRequest(null, "a2", "A2", "REPORTING", "c2", "carol", true));
        registry.register(new AgentRegistrationRequest(null, "a3", "A3", "SYNC", "c3", "carol", true));
        registry.register(new AgentRegistrationRequest(null, "a4", "A4", "REPORTING", "c4", "carol", true));
        registry.suspend(null, "a2", "BLOCK: earlier decision");

        assertThat(containment.killSwitch(null, "REPORTING", "admin", "incident 42")).containsExactlyInAnyOrder("a1",
                "a4");
        assertThat(registry.find(null, "a3")).map(AgentRegistration::status).contains(AgentStatus.ACTIVE);
        assertThat(registry.find(null, "a1")).map(AgentRegistration::statusReason)
                .contains(AgentContainmentService.KILL_SWITCH_REASON + "incident 42");
        // Kill switch immediately enforces BLOCK on agent and any delegated request acting as that agent (while person stays unaffected)
        ZeroTrustSubject delegatedA1 = new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "a1", null);
        assertThat(actions.getCurrentAction("a1")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(delegatedA1.currentAction(actions)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(ZeroTrustSubject.person("alice").currentAction(actions)).isNotEqualTo(ZeroTrustAction.BLOCK);

        assertThat(containment.releaseKillSwitch(null, "REPORTING", "admin", "incident closed"))
                .containsExactlyInAnyOrder("a1", "a4");
        assertThat(registry.find(null, "a1")).map(AgentRegistration::status).contains(AgentStatus.ACTIVE);
        assertThat(actions.getCurrentAction("a1")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(delegatedA1.currentAction(actions)).isNotEqualTo(ZeroTrustAction.BLOCK);
        // An agent a decision stopped stays stopped.
        assertThat(registry.find(null, "a2")).map(AgentRegistration::status).contains(AgentStatus.SUSPENDED);
        ArgumentCaptor<AuditRecord> records = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit, atLeastOnce()).recordSync(records.capture());
        assertThat(records.getAllValues()).extracting(AuditRecord::getAction)
                .containsExactly("KILL_SWITCH_ON", "KILL_SWITCH_OFF");
    }

    @Test
    @DisplayName("The kill switch suspends and releases more than 10,000 agents without truncating at the old scope limit")
    void theKillSwitchHandlesMoreThanTenThousandAgents() {
        int total = 10_500;
        for (int i = 0; i < total; i++) {
            registry.register(new AgentRegistrationRequest(null, "bulk-" + i, "B" + i, "SWARM", "bc-" + i, "carol", true));
        }
        List<String> stopped = containment.killSwitch(null, "SWARM", "admin", "mass stop");
        assertThat(stopped).hasSize(total);
        assertThat(actions.getCurrentAction("bulk-10499")).isEqualTo(ZeroTrustAction.BLOCK);

        List<String> released = containment.releaseKillSwitch(null, "SWARM", "admin", "mass release");
        assertThat(released).hasSize(total);
        assertThat(actions.getCurrentAction("bulk-10499")).isNotEqualTo(ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("A block without an explicit delegationId resolves and revokes the active delegation from the registry")
    void aBlockWithoutExplicitDelegationIdResolvesAndRevokesActiveDelegation() {
        AgentDelegation active = delegations.record(new AgentDelegationRequest(null, "alice", "report-agent", null,
                "REPORTING", "Prepare report", List.of("READ"), List.of("HX-310"), null,
                null, null, NOW.minusSeconds(3600), NOW.plus(Duration.ofDays(3)), null, null));
        ZeroTrustSubject subjectWithoutDelegationId = new ZeroTrustSubject(null, "alice",
                SubjectKind.DELEGATED_AGENT, "report-agent", null);

        List<String> steps = containment.onBlock(subjectWithoutDelegationId, "report-client", null,
                "Call limit exceeded (STOP)", null);

        assertThat(steps).containsExactly("DELEGATION_REVOKED", "TOKENS_REVOKED(2)", "DELEGATOR_NOTIFIED(MAIL)");
        assertThat(actions.getCurrentAction("alice::agent::report-agent")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(delegations.find(active.delegationId())).map(AgentDelegation::revokedAt).isPresent();
        assertThat(delegations.find(active.delegationId())).map(AgentDelegation::revokedBy)
                .contains(AgentContainmentService.REVOKED_BY);
        assertThat(auditRecord().getDelegationId()).isEqualTo(active.delegationId());
    }

    @Test
    @DisplayName("Action store failure in onBlock does not halt delegation revocation or notification")
    void actionStoreFailureInOnBlockDoesNotHaltContainmentSteps() {
        ZeroTrustActionRepository failingActions = mock(ZeroTrustActionRepository.class);
        when(failingActions.getCurrentAction(any()))
                .thenThrow(new IllegalStateException("Redis unavailable"));
        AgentContainmentService resilient = new AgentContainmentService(failingActions, registry, delegations,
                (principal, clientId) -> {
                    revoked.add(principal + "/" + clientId);
                    return 1;
                },
                new AgentNotices(noticeStore, notice -> "MAIL", Clock.fixed(NOW, ZoneOffset.UTC)), audit);
        AgentDelegation active = delegations.record(new AgentDelegationRequest(null, "alice", "report-agent", null,
                "REPORTING", "Prepare report", List.of("READ"), List.of("HX-310"), null,
                null, null, NOW.minusSeconds(3600), NOW.plus(Duration.ofDays(3)), null, null));

        List<String> steps = resilient.onBlock(new ZeroTrustSubject(null, "alice",
                SubjectKind.DELEGATED_AGENT, "report-agent", null), "report-client", null, "Stopped", null);

        assertThat(steps).containsExactly("DELEGATION_REVOKED", "TOKENS_REVOKED(1)", "DELEGATOR_NOTIFIED(MAIL)");
        assertThat(delegations.find(active.delegationId())).map(AgentDelegation::revokedAt).isPresent();
    }

    private AuditRecord auditRecord() {
        ArgumentCaptor<AuditRecord> record = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit).recordSync(record.capture());
        return record.getValue();
    }
}
