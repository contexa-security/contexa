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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The registry the core keeps when no database registry is configured. */
class InMemoryAgentRegistryTest {

    private static final Instant NOW = Instant.parse("2026-10-22T05:00:00Z");

    private final InMemoryAgentRegistry registry = new InMemoryAgentRegistry(Clock.fixed(NOW, ZoneOffset.UTC));

    /** Removal takes the agent and its history away; another agent and tenant stay. */
    @Test
    @DisplayName("A removed agent is gone with its history")
    void aRemovedAgentIsGoneWithItsHistory() {
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-7", "Report", null, "agent-client",
                "carol", true));
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-8", "Other", null, "other-client",
                "carol", true));

        assertThat(registry.remove("tenant-acme", "agent-7")).isPresent();

        assertThat(registry.find("tenant-acme", "agent-7")).isEmpty();
        assertThat(registry.findByClientId("tenant-acme", "agent-client")).isEmpty();
        assertThat(registry.find("tenant-acme", "agent-8")).isPresent();
        assertThat(registry.remove("tenant-acme", "agent-7")).isEmpty();
    }

    /** The agents counted by status, of a tenant or of every tenant, a state nobody is in left out. */
    @Test
    @DisplayName("The agents are counted by status")
    void theAgentsAreCountedByStatus() {
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-1", "One", null, "client-1", "carol", true));
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-2", "Two", null, "client-2", "carol", true));
        registry.register(new AgentRegistrationRequest("tenant-other", "agent-3", "Three", null, "client-3", "dave", true));
        registry.suspend("tenant-acme", "agent-2", "stopped");

        assertThat(registry.countByStatus(null)).containsExactlyInAnyOrderEntriesOf(Map.of(
                AgentStatus.ACTIVE, 2L, AgentStatus.SUSPENDED, 1L));
        assertThat(registry.countByStatus("tenant-acme")).containsExactlyInAnyOrderEntriesOf(Map.of(
                AgentStatus.ACTIVE, 1L, AgentStatus.SUSPENDED, 1L));
    }

    @Test
    @DisplayName("The first request of an unknown agent registers it as observed")
    void theFirstRequestOfAnUnknownAgentRegistersItAsObserved() {
        AgentRegistration observed = registry.observe(new AgentSighting(
                "tenant-acme", "agent-7", "DELEGATED_AGENT", "agent-client", Instant.parse("2026-10-22T04:00:00Z")));

        assertThat(observed.source()).isEqualTo(AgentRegistrationSource.OBSERVED);
        assertThat(observed.status()).isEqualTo(AgentStatus.ACTIVE);
        assertThat(observed.allowlisted()).isFalse();
        assertThat(observed.sponsorId()).isNull();
        assertThat(observed.clientId()).isEqualTo("agent-client");
        assertThat(observed.lastSubjectKind()).isEqualTo("DELEGATED_AGENT");
        assertThat(observed.firstSeenAt()).isEqualTo(Instant.parse("2026-10-22T04:00:00Z"));
        assertThat(observed.lastSeenAt()).isEqualTo(Instant.parse("2026-10-22T04:00:00Z"));
        assertThat(registry.find("tenant-acme", "agent-7")).contains(observed);
    }

    @Test
    @DisplayName("Later requests move only the last seen time")
    void laterRequestsMoveOnlyTheLastSeenTime() {
        registry.observe(new AgentSighting("tenant-acme", "agent-7", "DELEGATED_AGENT", null,
                Instant.parse("2026-10-22T04:00:00Z")));
        registry.observe(new AgentSighting("tenant-acme", "agent-7", "AUTONOMOUS_AGENT", "agent-client",
                Instant.parse("2026-10-22T04:30:00Z")));
        AgentRegistration latest = registry.observe(new AgentSighting("tenant-acme", "agent-7", "AUTONOMOUS_AGENT",
                null, Instant.parse("2026-10-22T04:10:00Z")));

        assertThat(latest.firstSeenAt()).isEqualTo(Instant.parse("2026-10-22T04:00:00Z"));
        // A late sighting does not move the clock back.
        assertThat(latest.lastSeenAt()).isEqualTo(Instant.parse("2026-10-22T04:30:00Z"));
        assertThat(latest.lastSubjectKind()).isEqualTo("AUTONOMOUS_AGENT");
        assertThat(latest.clientId()).isEqualTo("agent-client");
    }

    @Test
    @DisplayName("A registration approves the agent and names its sponsor")
    void aRegistrationApprovesTheAgentAndNamesItsSponsor() {
        registry.observe(new AgentSighting("tenant-acme", "agent-7", "DELEGATED_AGENT", null,
                Instant.parse("2026-10-22T04:00:00Z")));

        AgentRegistration registered = registry.register(new AgentRegistrationRequest(
                "tenant-acme", "agent-7", "Report assistant", "report-blueprint", "agent-client", "carol", null));

        assertThat(registered.source()).isEqualTo(AgentRegistrationSource.LIFECYCLE);
        assertThat(registered.allowlisted()).isTrue();
        assertThat(registered.sponsorId()).isEqualTo("carol");
        assertThat(registered.displayName()).isEqualTo("Report assistant");
        assertThat(registered.agentType()).isEqualTo("report-blueprint");
        assertThat(registered.registeredAt()).isEqualTo(NOW);
        // What was observed stays.
        assertThat(registered.firstSeenAt()).isEqualTo(Instant.parse("2026-10-22T04:00:00Z"));
    }

    @Test
    @DisplayName("A registration can state the agent is not approved")
    void aRegistrationCanStateTheAgentIsNotApproved() {
        AgentRegistration registered = registry.register(new AgentRegistrationRequest(
                null, "agent-9", null, null, null, "carol", false));

        assertThat(registered.allowlisted()).isFalse();
        assertThat(registered.firstSeenAt()).isNull();
    }

    @Test
    @DisplayName("Deregistering keeps the agent with its reason and a registration restores it")
    void deregisteringKeepsTheAgentWithItsReasonAndARegistrationRestoresIt() {
        registry.register(new AgentRegistrationRequest(null, "agent-7", "Report assistant", null, null, "carol", null));

        AgentRegistration deregistered = registry.deregister(null, "agent-7", "offboarded").orElseThrow();
        AgentRegistration seenAfter = registry.observe(new AgentSighting(null, "agent-7", "AUTONOMOUS_AGENT", null,
                Instant.parse("2026-10-22T06:00:00Z")));
        AgentRegistration restored = registry.register(new AgentRegistrationRequest(
                null, "agent-7", null, null, null, null, null));

        assertThat(deregistered.status()).isEqualTo(AgentStatus.DEREGISTERED);
        assertThat(deregistered.deregisteredAt()).isEqualTo(NOW);
        assertThat(deregistered.statusReason()).isEqualTo("offboarded");
        // A deregistered agent that still calls stays deregistered; the request is a fact, not a re-registration.
        assertThat(seenAfter.status()).isEqualTo(AgentStatus.DEREGISTERED);
        assertThat(restored.status()).isEqualTo(AgentStatus.ACTIVE);
        assertThat(restored.deregisteredAt()).isNull();
        assertThat(restored.sponsorId()).isEqualTo("carol");
        assertThat(restored.displayName()).isEqualTo("Report assistant");
    }

    @Test
    @DisplayName("The sponsor can be transferred")
    void theSponsorCanBeTransferred() {
        registry.register(new AgentRegistrationRequest(null, "agent-7", null, null, null, "carol", null));

        assertThat(registry.transferSponsor(null, "agent-7", "dave").orElseThrow().sponsorId()).isEqualTo("dave");
        assertThat(registry.transferSponsor(null, "unknown-agent", "dave")).isEmpty();
        assertThat(registry.deregister(null, "unknown-agent", "gone")).isEmpty();
    }

    @Test
    @DisplayName("Tenants keep their own agents and the list shows the latest seen first")
    void tenantsKeepTheirOwnAgentsAndTheListShowsTheLatestSeenFirst() {
        registry.observe(new AgentSighting("tenant-a", "agent-1", "DELEGATED_AGENT", null, Instant.parse("2026-10-22T01:00:00Z")));
        registry.observe(new AgentSighting("tenant-a", "agent-2", "DELEGATED_AGENT", null, Instant.parse("2026-10-22T03:00:00Z")));
        registry.observe(new AgentSighting("tenant-b", "agent-1", "AUTONOMOUS_AGENT", null, Instant.parse("2026-10-22T02:00:00Z")));

        assertThat(registry.find("tenant-b", "agent-1").orElseThrow().lastSubjectKind()).isEqualTo("AUTONOMOUS_AGENT");
        assertThat(registry.list("tenant-a", 10)).extracting(AgentRegistration::agentId).containsExactly("agent-2", "agent-1");
        assertThat(registry.list(null, 2)).extracting(AgentRegistration::agentId).containsExactly("agent-2", "agent-1");
        assertThat(registry.list(null, 2)).extracting(AgentRegistration::tenantId).containsExactly("tenant-a", "tenant-b");
    }

    @Test
    @DisplayName("An agent is found by the client its tokens are issued to or by an identifier that is the client")
    void anAgentIsFoundByTheClientItsTokensAreIssuedToOrByAnIdentifierThatIsTheClient() {
        registry.register(new AgentRegistrationRequest(null, "report-bot", "Report bot", null, "report-client", "carol", null));
        registry.register(new AgentRegistrationRequest(null, "sync-bot", "Sync bot", null, null, "dave", null));
        registry.register(new AgentRegistrationRequest("tenant-acme", "acme-bot", "Acme bot", null, "shared-client", "erin", null));

        assertThat(registry.findByClientId(null, "report-client")).map(AgentRegistration::agentId).contains("report-bot");
        assertThat(registry.findByClientId(null, "sync-bot")).map(AgentRegistration::agentId).contains("sync-bot");
        assertThat(registry.findByClientId(null, "shared-client")).isEmpty();
        assertThat(registry.findByClientId("tenant-acme", "shared-client")).map(AgentRegistration::agentId).contains("acme-bot");
        assertThat(registry.findByClientId(null, "unknown-client")).isEmpty();
        assertThat(registry.findByClientId(null, " ")).isEmpty();
    }

    @Test
    @DisplayName("A client match comes before an agent whose identifier is the same text")
    void aClientMatchComesBeforeAnAgentWhoseIdentifierIsTheSameText() {
        registry.register(new AgentRegistrationRequest(null, "worker", "Named like a client", null, null, "carol", null));
        registry.register(new AgentRegistrationRequest(null, "worker-agent", "Issued to worker", null, "worker", "dave", null));

        assertThat(registry.findByClientId(null, "worker")).map(AgentRegistration::agentId).contains("worker-agent");
    }

    /**
     * A suspension keeps its reason and shows on the agent's client at once; a resumption ends only a
     * suspension, a deregistered agent is not suspended, and an unknown agent is neither.
     */
    @Test
    @DisplayName("A suspension keeps its reason and only a resumption ends it")
    void aSuspensionKeepsItsReasonAndOnlyAResumptionEndsIt() {
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-7", "Report", null, "agent-client",
                "carol", true));
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-8", "Gone", null, "gone-client",
                "carol", true));
        registry.deregister("tenant-acme", "agent-8", "retired");

        assertThat(registry.suspend("tenant-acme", "agent-7", "BLOCK: exported every document"))
                .map(AgentRegistration::status).contains(AgentStatus.SUSPENDED);
        assertThat(registry.findByClientId("tenant-acme", "agent-client")).map(AgentRegistration::statusReason)
                .contains("BLOCK: exported every document");
        // A provider's re-registration does not lift a security decision.
        registry.register(new AgentRegistrationRequest("tenant-acme", "agent-7", "Report", null, "agent-client",
                "carol", true));
        assertThat(registry.find("tenant-acme", "agent-7")).map(AgentRegistration::status)
                .contains(AgentStatus.SUSPENDED);

        assertThat(registry.resume("tenant-acme", "agent-7", "RELEASED: reviewed")).map(AgentRegistration::status)
                .contains(AgentStatus.ACTIVE);
        assertThat(registry.find("tenant-acme", "agent-7")).map(AgentRegistration::statusReason)
                .contains("RELEASED: reviewed");
        assertThat(registry.resume("tenant-acme", "agent-7", "again")).map(AgentRegistration::statusReason)
                .contains("RELEASED: reviewed");
        assertThat(registry.suspend("tenant-acme", "agent-8", "BLOCK: late")).map(AgentRegistration::status)
                .contains(AgentStatus.DEREGISTERED);
        assertThat(registry.suspend("tenant-acme", "agent-9", "BLOCK: unknown")).isEmpty();
        assertThat(registry.resume("tenant-other", "agent-7", "wrong tenant")).isEmpty();
    }
}
