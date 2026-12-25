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
package io.contexa.contexacore.autonomous.context;

import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import io.contexa.contexacore.autonomous.baseline.AgentBaselineView;
import io.contexa.contexacommon.security.bridge.CredentialFacts;
import java.time.Instant;
import io.contexa.contexacore.autonomous.context.support.SessionStart;
import java.time.ZoneId;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import io.contexa.contexacore.autonomous.context.collector.SessionNarrativeSnapshot;
import io.contexa.contexacore.testsupport.AdjustableClock;

class DefaultSessionNarrativeCollectorTest {

    private static final String WINDOWS_CHROME = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            + "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    private static final String MAC_SAFARI = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 "
            + "(KHTML, like Gecko) Version/17.5 Safari/605.1.15";

    private SecurityContextDataStore dataStore;
    private DefaultSessionNarrativeCollector collector;

    @BeforeEach
    void setUp() {
        dataStore = new InMemorySecurityContextDataStore();
        collector = new DefaultSessionNarrativeCollector(dataStore);
    }

    @Test
    @DisplayName("Without a session ID no session narrative should be collected")
    void collect_withoutSessionId_returnsEmpty() {
        SecurityEvent event = SecurityEvent.builder()
                .timestamp(LocalDateTime.of(2026, 3, 25, 9, 0).atZone(ZoneId.systemDefault()).toInstant())
                .build();

        // A request without a session cannot be the reference point for comparing rounds, so no narrative may be built.
        assertThat(collect(event)).isEmpty();
    }

    @Test
    @DisplayName("Repeated requests of one session should link the previous path, the interval and the action order exactly")
    void collect_repeatedSessionRequests_buildsNarrativeSnapshot() {
        collect(event(
                "session-1",
                LocalDateTime.of(2026, 3, 25, 9, 0, 0),
                "/api/customer/list",
                "GET",
                true,
                "READ"));

        SessionNarrativeSnapshot snapshot = collect(event(
                        "session-1",
                        LocalDateTime.of(2026, 3, 25, 9, 0, 0, 800_000_000),
                        "/api/customer/export",
                        "POST",
                        true,
                        "EXPORT"))
                .orElseThrow();

        // The previous path, action and interval are the key evidence a later round uses to judge "what came just before".
        assertThat(snapshot.getPreviousPath()).isEqualTo("/api/customer/list");
        assertThat(snapshot.getPreviousActionFamily()).isEqualTo("READ");
        assertThat(snapshot.getLastRequestIntervalMs()).isEqualTo(800L);
        assertThat(snapshot.getSessionActionSequence()).containsExactly("READ", "EXPORT");
        assertThat(snapshot.getSessionProtectableSequence())
                .containsExactly("/api/customer/list", "/api/customer/export");
        assertThat(snapshot.getBurstPattern()).isFalse();
        assertThat(snapshot.getSummary()).contains("Previous path /api/customer/list");
    }

    @Test
    @DisplayName("Protected requests in quick succession should be identified as a burst pattern")
    void collect_threeRapidProtectableRequests_flagsBurstPattern() {
        collect(event(
                "session-rapid",
                LocalDateTime.of(2026, 3, 25, 9, 10, 0),
                "/api/customer/export",
                "POST",
                true,
                "EXPORT"));
        collect(event(
                "session-rapid",
                LocalDateTime.of(2026, 3, 25, 9, 10, 1),
                "/api/customer/export",
                "POST",
                true,
                "EXPORT"));

        SessionNarrativeSnapshot snapshot = collect(event(
                        "session-rapid",
                        LocalDateTime.of(2026, 3, 25, 9, 10, 2, 200_000_000),
                        "/api/customer/export",
                        "POST",
                        true,
                        "EXPORT"))
                .orElseThrow();

        // A burst pattern can be an early sign of account takeover or automated abuse, so it must not be missed.
        assertThat(snapshot.getSessionProtectableSequence()).hasSize(3);
        assertThat(snapshot.getBurstPattern()).isTrue();
    }

    @Test
    @DisplayName("Support paths such as evidence lookups should not pollute the prompt's session history")
    void collect_supportRoute_returnsEmpty() {
        SecurityEvent event = event(
                "session-support",
                LocalDateTime.of(2026, 3, 25, 9, 30, 0),
                "/admin/api/security-test/evidence/server-truth",
                "GET",
                false,
                "READ");

        // A support/evidence path in the session narrative would distort the user prompt's previousPath and action sequence.
        assertThat(collect(event)).isEmpty();
    }

    @Test
    @DisplayName("A request that is not protected stays in the action sequence but should not enter the protectable sequence")
    void collect_nonProtectableRequest_excludesProtectableSequence() {
        SessionNarrativeSnapshot snapshot = collect(event(
                        "session-plain",
                        LocalDateTime.of(2026, 3, 25, 9, 20, 0),
                        "/actuator/health",
                        "GET",
                        false,
                        "READ"))
                .orElseThrow();

        // The LLM compares only the flow of sensitive resources through the protectable sequence, so health-check
        // requests must stay out of it.
        assertThat(snapshot.getSessionActionSequence()).containsExactly("READ");
        assertThat(snapshot.getSessionProtectableSequence()).isEmpty();
        assertThat(snapshot.getBurstPattern()).isFalse();
    }

    @Test
    @DisplayName("a protected method declared privileged makes a protectable request")
    void collect_countsAMethodDeclaredPrivilegedAsProtectable() {
        SecurityEvent grant = SecurityEvent.builder()
                .sessionId("session-grant")
                .timestamp(LocalDateTime.of(2026, 3, 25, 9, 20, 0).atZone(ZoneId.systemDefault()).toInstant())
                .description("POST /api/admin/role-grants")
                .build();
        grant.addMetadata("requestPath", "/api/admin/role-grants");
        grant.addMetadata("httpMethod", "POST");
        grant.addMetadata("actionFamily", "ADMIN");
        grant.addMetadata("protectablePrivileged", true);

        SessionNarrativeSnapshot snapshot = collect(grant).orElseThrow();

        // The method's declaration travels under its own key and still marks the request protectable.
        assertThat(snapshot.getSessionProtectableSequence()).containsExactly("/api/admin/role-grants");
    }

    /** The publisher states a call of a protected method as {@code protectableDeclared}. */
    @Test
    @DisplayName("a call the publisher declares protectable enters the protectable sequence")
    void collect_countsACallThePublisherDeclaresAsProtectable() {
        SecurityEvent read = SecurityEvent.builder()
                .sessionId("session-declared")
                .timestamp(LocalDateTime.of(2026, 3, 25, 9, 20, 0).atZone(ZoneId.systemDefault()).toInstant())
                .description("GET /api/documents/D-1")
                .build();
        read.addMetadata("requestPath", "/api/documents/D-1");
        read.addMetadata("httpMethod", "GET");
        read.addMetadata("actionFamily", "READ");
        read.addMetadata("protectableDeclared", true);

        assertThat(collect(read).orElseThrow().getSessionProtectableSequence()).containsExactly("/api/documents/D-1");
    }

    @Test
    @DisplayName("The real protected resource flow should hold when status or evidence requests come between rounds")
    void collect_noiseBetweenRounds_shouldNotRewritePreviousPathOrActionSequence() {
        collect(event(
                "session-round",
                LocalDateTime.of(2026, 3, 25, 10, 0, 0),
                "/admin/api/security-test/sensitive/resource-001",
                "GET",
                true,
                "READ"));

        SecurityEvent noise = event(
                "session-round",
                LocalDateTime.of(2026, 3, 25, 10, 0, 5),
                "/admin/api/security-test/evidence/server-truth",
                "GET",
                false,
                "READ");
        assertThat(collect(noise)).isEmpty();

        SessionNarrativeSnapshot snapshot = collect(event(
                        "session-round",
                        LocalDateTime.of(2026, 3, 25, 10, 0, 30),
                        "/admin/api/security-test/sensitive/resource-001",
                        "GET",
                        true,
                        "READ"))
                .orElseThrow();

        // If status/evidence calls in the middle of a browser test overwrote previousPath, the next round's prompt
        // would compare against a UI support request instead of "the previous protected request".
        assertThat(snapshot.getPreviousPath()).isEqualTo("/admin/api/security-test/sensitive/resource-001");
        assertThat(snapshot.getPreviousActionFamily()).isEqualTo("READ");
        assertThat(snapshot.getSessionProtectableSequence())
                .containsExactly(
                        "/admin/api/security-test/sensitive/resource-001",
                        "/admin/api/security-test/sensitive/resource-001");
        assertThat(snapshot.getSessionActionSequence()).containsExactly("READ", "READ");
    }

    @Test
    @DisplayName("the session age counts from the sign-in and says so; the first analysed request is a new session")
    void collect_countsTheSessionFromTheSignIn() {
        SecurityEvent first = event("session-login", LocalDateTime.of(2026, 9, 30, 14, 1), "/api/customer/list", "GET",
                false, "READ");
        first.addMetadata("authenticationTime", signInAt().toString());
        SessionNarrativeSnapshot firstSnapshot = collect(first).orElseThrow();

        SecurityEvent later = event("session-login", LocalDateTime.of(2026, 9, 30, 14, 5), "/api/customer/view", "GET",
                false, "READ");
        later.addMetadata("authenticationTime", signInAt().toString());
        SessionNarrativeSnapshot laterSnapshot = collect(later).orElseThrow();

        assertThat(firstSnapshot.getSessionAgeMinutes()).isEqualTo(1);
        assertThat(firstSnapshot.getSessionAgeBasis()).isEqualTo(SessionStart.LOGIN);
        assertThat(firstSnapshot.getNewSession()).isTrue();
        assertThat(laterSnapshot.getSessionAgeMinutes()).isEqualTo(5);
        assertThat(laterSnapshot.getNewSession()).isFalse();
    }

    @Test
    @DisplayName("without a sign-in or creation time the session counts from its first analysed request")
    void collect_countsFromTheFirstAnalysedRequestWithoutAStart() {
        collect(event("session-first", LocalDateTime.of(2026, 9, 30, 14, 1), "/api/customer/list", "GET",
                false, "READ"));
        SessionNarrativeSnapshot snapshot = collect(event("session-first", LocalDateTime.of(2026, 9, 30, 14, 5),
                "/api/customer/view", "GET", false, "READ")).orElseThrow();

        assertThat(snapshot.getSessionAgeMinutes()).isEqualTo(4);
        assertThat(snapshot.getSessionAgeBasis()).isEqualTo(SessionStart.FIRST_ANALYSED_REQUEST);
    }

    @Test
    @DisplayName("after a pause a session that lists its earlier decisions still counts from its first request, is no new session and says where it first came from")
    void collect_keepsTheSessionsStartAndFirstClientThroughAPause() {
        AdjustableClock clock = new AdjustableClock();
        dataStore = new InMemorySecurityContextDataStore(Duration.ofHours(24), Duration.ofDays(7), Duration.ofDays(7), clock);
        collector = new DefaultSessionNarrativeCollector(dataStore);
        collect(clientEvent("session-paused", 0, WINDOWS_CHROME, "10.40.12.7", "CORPORATE"));
        clock.advance(Duration.ofMinutes(45));

        SessionNarrativeSnapshot snapshot = collect(clientEvent("session-paused", 45, MAC_SAFARI, "203.0.113.9",
                "EXTERNAL")).orElseThrow();

        assertThat(snapshot.getSessionDecisions()).hasSize(1);
        assertThat(snapshot.getSessionAgeMinutes()).isEqualTo(45);
        assertThat(snapshot.getSessionAgeBasis()).isEqualTo(SessionStart.FIRST_ANALYSED_REQUEST);
        assertThat(snapshot.getNewSession()).isFalse();
        assertThat(snapshot.getSessionDeviceChange()).isEqualTo("Chrome/140 on WINDOWS -> Safari/17 on MAC");
        assertThat(snapshot.getSessionNetworkChange())
                .isEqualTo("10.40.12.0/24 (CORPORATE) -> 203.0.113.0/24 (EXTERNAL)");
        // The rhythm of the activity ends with the pause: no interval is stated across it.
        assertThat(snapshot.getLastRequestIntervalMs()).isNull();
    }

    @Test
    @DisplayName("the session's earlier decisions are counted and listed oldest first")
    void collect_countsTheSessionsEarlierDecisions() {
        Instant at = Instant.parse("2026-09-30T03:17:00Z");
        dataStore.addSessionDecision("session-decisions", new SessionDecisionRecord(at, "POST",
                "/api/projects/GB-500/exports", null, "EXPORT", "CHALLENGE").encode());
        dataStore.addSessionDecision("session-decisions", new SessionDecisionRecord(at.plusSeconds(60), "POST",
                "/api/projects/GB-500/exports", null, "EXPORT", "CHALLENGE").encode());
        dataStore.addSessionDecision("session-decisions", new SessionDecisionRecord(at.plusSeconds(120), "GET",
                "/api/customers/CUS-0001", null, "READ", SessionDecisionRecord.AUTHORIZATION_DENIED).encode());
        dataStore.addSessionDecision("session-decisions", "not a decision record");

        SessionNarrativeSnapshot snapshot = collect(event("session-decisions",
                LocalDateTime.of(2026, 9, 30, 12, 20), "/api/projects/GB-500/exports", "POST", true, "EXPORT"))
                .orElseThrow();

        assertThat(snapshot.getRecentChallengeCount()).isEqualTo(2);
        assertThat(snapshot.getRecentBlockCount()).isZero();
        assertThat(snapshot.getRecentEscalationCount()).isZero();
        assertThat(snapshot.getSessionDecisionHistory()).containsExactly(
                "2026-09-30T03:17:00Z | POST /api/projects/GB-500/exports | EXPORT | CHALLENGE",
                "2026-09-30T03:18:00Z | POST /api/projects/GB-500/exports | EXPORT | CHALLENGE",
                "2026-09-30T03:19:00Z | GET /api/customers/CUS-0001 | READ | AUTHORIZATION_DENIED");
    }

    @Test
    @DisplayName("the user's requests of the last hour are counted across the sessions the user holds")
    void collect_countsTheUsersRequestsOfTheLastHourAcrossTheirSessions() {
        Instant at = LocalDateTime.of(2026, 9, 30, 12, 20).atZone(ZoneId.systemDefault()).toInstant();
        dataStore.trackUserSession("alice", "session-a");
        dataStore.trackUserSession("alice", "session-b");
        dataStore.addSessionDecision("session-a", new SessionDecisionRecord(at.minusSeconds(600), "GET",
                "/api/projects", null, "READ", "ALLOW").encode());
        // A refused request counts as much as an allowed one; one an hour and more before does not count.
        dataStore.addSessionDecision("session-b", new SessionDecisionRecord(at.minusSeconds(300), "POST",
                "/api/projects/GB-500/exports", null, "EXPORT", "CHALLENGE").encode());
        dataStore.addSessionDecision("session-b", new SessionDecisionRecord(at.minusSeconds(3_700), "GET",
                "/api/projects", null, "READ", "ALLOW").encode());
        SecurityEvent request = event("session-a", LocalDateTime.of(2026, 9, 30, 12, 20),
                "/api/projects/GB-500/exports", "POST", true, "EXPORT");
        request.setUserId("alice");

        SessionNarrativeSnapshot snapshot = collect(request).orElseThrow();

        // Two earlier decisions within the hour, in two sessions, and this request.
        assertThat(snapshot.getUserRequestsLastHour()).isEqualTo(3);
    }

    @Test
    @DisplayName("the session's decisions are passed as records with their targets and item counts")
    void collect_passesTheSessionsDecisionsAsRecords() {
        Instant at = Instant.parse("2026-09-30T14:20:00Z");
        SessionDecisionRecord export = new SessionDecisionRecord(at, "POST", "/api/projects/GB-500/exports", null,
                "EXPORT", "ALLOW", "projectKey=GB-500", 480);
        dataStore.addSessionDecision("session-records", export.encode());

        SessionNarrativeSnapshot snapshot = collect(event("session-records",
                LocalDateTime.of(2026, 9, 30, 14, 21), "/api/projects/GB-500/exports", "POST", true, "EXPORT"))
                .orElseThrow();

        assertThat(snapshot.getSessionDecisions()).containsExactly(export);
    }

    @Test
    @DisplayName("every earlier decision is counted; the listed history is the most recent ten")
    void collect_countsEveryDecisionAndListsTheMostRecent() {
        Instant at = Instant.parse("2026-09-30T03:00:00Z");
        for (int minute = 0; minute < 12; minute++) {
            dataStore.addSessionDecision("session-many", new SessionDecisionRecord(at.plusSeconds(60L * minute), "GET",
                    "/api/customers", null, "READ", "BLOCK").encode());
        }

        SessionNarrativeSnapshot snapshot = collect(event("session-many",
                LocalDateTime.of(2026, 9, 30, 12, 20), "/api/customers", "GET", true, "READ")).orElseThrow();

        assertThat(snapshot.getRecentBlockCount()).isEqualTo(12);
        assertThat(snapshot.getSessionDecisionHistory()).hasSize(10);
        assertThat(snapshot.getSessionDecisionHistory().get(0)).startsWith("2026-09-30T03:02:00Z");
    }

    private static Instant signInAt() {
        return LocalDateTime.of(2026, 9, 30, 14, 0).atZone(ZoneId.systemDefault()).toInstant();
    }

    @Test
    @DisplayName("an event description is not an action: a request with no action source is UNKNOWN")
    void collect_withoutAnActionSource_recordsUnknownNotTheDescription() {
        SecurityEvent event = SecurityEvent.builder()
                .sessionId("session-description")
                .timestamp(LocalDateTime.of(2026, 3, 25, 9, 0).atZone(ZoneId.systemDefault()).toInstant())
                .description("LLM-challenged MFA success - learning")
                .build();
        event.addMetadata("requestPath", "/api/customer/list");
        event.addMetadata("isProtectable", true);

        SessionNarrativeSnapshot snapshot = collect(event).orElseThrow();

        assertThat(snapshot.getSessionActionSequence()).containsExactly("UNKNOWN");
    }

    @Test
    @DisplayName("families stored in the earlier vocabulary read as the family they name")
    void collect_readsStoredFamiliesInTheOneVocabulary() {
        dataStore.addSessionNarrativeActionFamily("session-old", "CREATE");

        SessionNarrativeSnapshot snapshot = collect(event(
                        "session-old",
                        LocalDateTime.of(2026, 3, 25, 9, 1, 0),
                        "/api/customer/list",
                        "GET",
                        true,
                        "READ"))
                .orElseThrow();

        assertThat(snapshot.getSessionActionSequence()).containsExactly("WRITE", "READ");
        assertThat(snapshot.getPreviousActionFamily()).isEqualTo("WRITE");
    }

    @Test
    @DisplayName("a change of device and of network is stated against the client the session first came from")
    void collect_statesTheChangesAgainstTheSessionsFirstClient() {
        SessionNarrativeSnapshot first = collect(clientEvent("session-client", 0, WINDOWS_CHROME, "10.40.12.7",
                "CORPORATE")).orElseThrow();
        SessionNarrativeSnapshot moved = collect(clientEvent("session-client", 1, MAC_SAFARI, "203.0.113.9",
                "EXTERNAL")).orElseThrow();
        SessionNarrativeSnapshot back = collect(clientEvent("session-client", 2, WINDOWS_CHROME, "10.40.12.40",
                "CORPORATE")).orElseThrow();

        assertThat(first.getSessionDeviceChange()).isNull();
        assertThat(first.getSessionNetworkChange()).isNull();
        assertThat(moved.getSessionDeviceChange()).isEqualTo("Chrome/140 on WINDOWS -> Safari/17 on MAC");
        assertThat(moved.getSessionNetworkChange()).isEqualTo("10.40.12.0/24 (CORPORATE) -> 203.0.113.0/24 (EXTERNAL)");
        // The comparison is with the first client, not the previous request: back on it, nothing changed.
        assertThat(back.getSessionDeviceChange()).isNull();
        assertThat(back.getSessionNetworkChange()).isNull();
    }

    @Test
    @DisplayName("the first client is recorded once a decision is known; a browser update is no change of device")
    void collect_recordsTheFirstClientOnCommitAndSetsTheBrowserVersionAside() {
        SecurityEvent first = clientEvent("session-commit", 0, WINDOWS_CHROME, "10.40.12.7", null);
        collector.collect(first);
        assertThat(dataStore.getSessionFirstClient("session-commit")).isNull();
        collector.recorder().commit(first, "CHALLENGE", false);
        assertThat(dataStore.getSessionFirstClient("session-commit")).isEqualTo("UA|WINDOWS|Chrome/140|10.40.12.0/24|");

        SessionNarrativeSnapshot updated = collect(clientEvent("session-commit", 1,
                WINDOWS_CHROME.replace("Chrome/140", "Chrome/141"), "10.40.12.7", null)).orElseThrow();

        assertThat(updated.getSessionDeviceChange()).isNull();
        assertThat(updated.getSessionNetworkChange()).isNull();
    }

    @Test
    @DisplayName("a client that names no browser is a change from a browser; a request without one is not compared")
    void collect_aScriptClientIsAChangeAndAMissingUserAgentIsNotCompared() {
        collect(clientEvent("session-script", 0, WINDOWS_CHROME, "10.40.12.7", null));

        SessionNarrativeSnapshot script = collect(clientEvent("session-script", 1, "python-requests/2.31", "10.40.12.7",
                null)).orElseThrow();
        SessionNarrativeSnapshot unnamed = collect(clientEvent("session-script", 2, null, "10.40.12.7", null)).orElseThrow();

        assertThat(script.getSessionDeviceChange())
                .isEqualTo("Chrome/140 on WINDOWS -> a client that names no browser or operating system");
        assertThat(unnamed.getSessionDeviceChange()).isNull();
        assertThat(unnamed.getSessionNetworkChange()).isNull();
    }

    @Test
    @DisplayName("an agent session compares the agent's client; a person's line stays as it was")
    void collect_anAgentSessionStatesAChangeOfTheAgentsClientAndKeepsAPersonsLine() {
        SecurityEvent first = agentClientEvent("agent:sid:taken", 0, "report-agent/1.0", "10.60.1.43");
        collect(first);
        String client = "report-client #" + AgentBaselineView.digest("report-agent/1.0");
        assertThat(dataStore.getSessionFirstClient("agent:sid:taken"))
                .isEqualTo("UA|||10.60.1.0/24|CORPORATE|" + client);

        SessionNarrativeSnapshot same = collect(agentClientEvent("agent:sid:taken", 1, "report-agent/1.0", "10.60.1.44"))
                .orElseThrow();
        SessionNarrativeSnapshot taken = collect(agentClientEvent("agent:sid:taken", 2, "python-httpx/0.27.2",
                "203.0.113.9")).orElseThrow();

        assertThat(same.getSessionDeviceChange()).isNull();
        assertThat(taken.getSessionDeviceChange()).as("the stolen token's runtime names no browser either")
                .isEqualTo(client + " -> report-client #" + AgentBaselineView.digest("python-httpx/0.27.2"));
        assertThat(taken.getSessionNetworkChange()).isEqualTo("10.60.1.0/24 (CORPORATE) -> 203.0.113.0/24");

        // A person's two script clients stay uncompared and the person's line keeps its five parts.
        SecurityEvent person = clientEvent("session-person-script", 0, "curl/8.5", "10.40.12.7", null);
        person.setUserId("alice");
        collect(person);
        SecurityEvent personLater = clientEvent("session-person-script", 1, "python-requests/2.31", "10.40.12.7", null);
        personLater.setUserId("alice");
        assertThat(collect(personLater).orElseThrow().getSessionDeviceChange()).isNull();
        assertThat(dataStore.getSessionFirstClient("session-person-script")).isEqualTo("UA|||10.40.12.0/24|");
    }

    @Test
    @DisplayName("a line stored before an agent's client was kept is read as before")
    void collect_aLineStoredWithoutTheAgentsClientIsComparedAsBefore() {
        dataStore.setSessionFirstClientIfAbsent("agent:sid:older", "UA|||10.60.1.0/24|CORPORATE");

        SessionNarrativeSnapshot later = collect(agentClientEvent("agent:sid:older", 1, "python-httpx/0.27.2",
                "10.60.1.43")).orElseThrow();

        assertThat(later.getSessionDeviceChange()).isNull();
        assertThat(later.getSessionNetworkChange()).isNull();
    }

    @Test
    @DisplayName("the first client follows the session to the id it gets at a step-up")
    void collect_comparesWithTheFirstClientAfterTheSessionIdChanges() {
        collect(clientEvent("session-before-step-up", 0, WINDOWS_CHROME, "10.40.12.7", null));
        dataStore.moveSessionRecords("session-before-step-up", "session-after-step-up");

        SessionNarrativeSnapshot after = collect(clientEvent("session-after-step-up", 1, MAC_SAFARI, "10.40.12.7", null))
                .orElseThrow();

        assertThat(after.getSessionDeviceChange()).isEqualTo("Chrome/140 on WINDOWS -> Safari/17 on MAC");
    }

    @Test
    @DisplayName("requests of one session decided out of the order they were made are read in the order made")
    void requestsDecidedOutOfOrderAreReadInTheOrderTheyWereMade() {
        SecurityEvent first = event("session-order", LocalDateTime.of(2026, 3, 25, 9, 0, 0),
                "/api/projects/A/documents", "GET", true, "READ");
        first.addMetadata("requestId", "request-a");
        SecurityEvent second = event("session-order", LocalDateTime.of(2026, 3, 25, 9, 0, 1),
                "/api/projects/B/exports", "POST", true, "EXPORT");
        second.addMetadata("requestId", "request-b");
        // Both are resolved before either is decided, and the later one is decided first.
        collector.collect(first);
        collector.collect(second);
        collector.recorder().commit(second, "CHALLENGE", true);
        collector.recorder().commit(first, "ALLOW", true);

        SecurityEvent next = event("session-order", LocalDateTime.of(2026, 3, 25, 9, 0, 11),
                "/api/customer/list", "GET", true, "READ");
        next.addMetadata("requestId", "request-c");
        SessionNarrativeSnapshot snapshot = collector.collect(next).orElseThrow();

        assertThat(snapshot.getSessionProtectableSequence())
                .containsExactly("/api/projects/A/documents", "/api/projects/B/exports", "/api/customer/list");
        assertThat(snapshot.getSessionActionSequence()).containsExactly("READ", "EXPORT", "READ");
        assertThat(snapshot.getPreviousPath()).isEqualTo("/api/projects/B/exports");
        assertThat(snapshot.getLastRequestIntervalMs()).isEqualTo(10_000L);
        assertThat(snapshot.getSessionDecisions()).extracting(SessionDecisionRecord::path)
                .containsExactly("/api/projects/A/documents", "/api/projects/B/exports");
    }

    private SecurityEvent clientEvent(String sessionId, int minute, String userAgent, String sourceIp, String zone) {
        SecurityEvent event = event(sessionId, LocalDateTime.of(2026, 3, 25, 9, minute), "/api/customer/list", "GET",
                true, "READ");
        event.setUserAgent(userAgent);
        event.setSourceIp(sourceIp);
        if (zone != null) {
            event.addMetadata("networkZone", zone);
        }
        return event;
    }

    private SecurityEvent agentClientEvent(String sessionId, int minute, String userAgent, String sourceIp) {
        SecurityEvent event = clientEvent(sessionId, minute, userAgent, sourceIp,
                sourceIp.startsWith("10.60.") ? "CORPORATE" : null);
        event.setUserId("alice");
        event.addMetadata("executionSubjectKind", "DELEGATED_AGENT");
        event.addMetadata("agentId", "report-agent");
        event.addMetadata(CredentialFacts.CLIENT_ID, "report-client");
        return event;
    }

    private SecurityEvent event(String sessionId,
                                LocalDateTime timestamp,
                                String requestPath,
                                String httpMethod,
                                boolean protectable,
                                String actionFamily) {
        SecurityEvent event = SecurityEvent.builder()
                .sessionId(sessionId)
                .timestamp(timestamp.atZone(ZoneId.systemDefault()).toInstant())
                .description(httpMethod + " " + requestPath)
                .build();
        event.addMetadata("requestPath", requestPath);
        event.addMetadata("httpMethod", httpMethod);
        event.addMetadata("actionFamily", actionFamily);
        event.addMetadata("isProtectable", protectable);
        if (protectable) {
            event.addMetadata("className", "io.contexa.CustomerExportController");
            event.addMetadata("methodName", "handle");
            event.addMetadata("granted", true);
        }
        return event;
    }

    /** One request seen through to an enforced ALLOW, the way the pipeline records it. */
    private Optional<SessionNarrativeSnapshot> collect(SecurityEvent event) {
        Optional<SessionNarrativeSnapshot> snapshot = collector.collect(event);
        collector.recorder().commit(event, "ALLOW", true);
        return snapshot;
    }
}
