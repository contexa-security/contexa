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

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** What the collectors observed about a request is recorded once, under the request's final outcome. */
class ContextObservationRecorderTest {

    @Test
    @DisplayName("A request is known by its request ID else its correlation ID else its event ID")
    void aRequestIsKnownByItsRequestIdElseItsCorrelationIdElseItsEventId() {
        SecurityEvent event = SecurityEvent.builder().eventId("event-1").build();
        assertThat(ContextObservationRecorder.requestKey(event)).isEqualTo("event-1");
        event.addMetadata("correlationId", "correlation-1");
        assertThat(ContextObservationRecorder.requestKey(event)).isEqualTo("correlation-1");
        event.addMetadata("requestId", "request-1");
        assertThat(ContextObservationRecorder.requestKey(event)).isEqualTo("request-1");
        assertThat(ContextObservationRecorder.requestKey(null)).isNull();
        // A protected method's call is a request of its own within the HTTP request.
        event.addMetadata("resourceId", "ops#readDocument");
        assertThat(ContextObservationRecorder.requestKey(event)).isEqualTo("request-1|ops#readDocument");
        event.addMetadata("protectableResourceId", "ops#exportDocuments");
        assertThat(ContextObservationRecorder.requestKey(event)).isEqualTo("request-1|ops#exportDocuments");
    }

    @Test
    @DisplayName("Each protected call of one HTTP request is staged and recorded on its own")
    void eachProtectedCallOfOneHttpRequestIsStagedAndRecordedOnItsOwn() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityEvent read = event("request-1");
        read.addMetadata("protectableResourceId", "ops#readDocument");
        SecurityEvent export = event("request-1");
        export.addMetadata("protectableResourceId", "ops#exportDocuments");
        List<String> recorded = new ArrayList<>();

        recorder.stage(read, ContextObservationRecorder.WORK_PROFILE, "read snapshot", commit -> recorded.add("read "
                + commit.outcome()));
        recorder.commit(read, "ALLOW", true);
        // The second call of the request is not answered with the first call's snapshot, and is recorded itself.
        assertThat(recorder.resolved(export, ContextObservationRecorder.WORK_PROFILE, String.class)).isEmpty();
        recorder.stage(export, ContextObservationRecorder.WORK_PROFILE, "export snapshot", commit -> recorded.add(
                "export " + commit.outcome()));
        recorder.commit(export, "CHALLENGE", true);

        assertThat(recorded).containsExactly("read ALLOW", "export CHALLENGE");
        assertThat(recorder.resolved(export, ContextObservationRecorder.WORK_PROFILE, String.class))
                .contains("export snapshot");
        assertThat(store.getRecentSessionDecisions("session-1", 10)).hasSize(2);
    }

    @Test
    @DisplayName("The staged snapshot answers a second resolution and the observations are recorded once")
    void theStagedSnapshotAnswersASecondResolutionAndTheObservationsAreRecordedOnce() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityEvent event = event("request-1");
        List<String> recorded = new ArrayList<>();

        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, "snapshot",
                commit -> recorded.add(commit.outcome() + " learnable=" + commit.learnable()));

        assertThat(recorder.resolved(event, ContextObservationRecorder.WORK_PROFILE, String.class)).contains("snapshot");
        assertThat(recorder.resolved(event, ContextObservationRecorder.ROLE_SCOPE, String.class)).isEmpty();
        assertThat(recorded).isEmpty();
        assertThat(recorder.committed(event)).isFalse();

        recorder.commit(event, "ALLOW", true);
        recorder.commit(event, "BLOCK", true);
        // Staging after the commit (a resolution after the decision) changes nothing and records nothing.
        recorder.stage(event, ContextObservationRecorder.WORK_PROFILE, "later", commit -> recorded.add("later"));

        assertThat(recorded).containsExactly("ALLOW learnable=true");
        assertThat(recorder.committed(event)).isTrue();
        assertThat(recorder.resolved(event, ContextObservationRecorder.WORK_PROFILE, String.class)).contains("snapshot");
        assertThat(store.getRecentSessionDecisions("session-1", 10)).singleElement()
                .satisfies(line -> assertThat(SessionDecisionRecord.decode(line).outcome()).isEqualTo("ALLOW"));
    }

    @Test
    @DisplayName("Only an enforced allow is learnable and no decision means no decision line")
    void onlyAnEnforcedAllowIsLearnableAndNoDecisionMeansNoDecisionLine() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();

        for (String[] outcome : new String[][]{{"request-allow-shadow", "ALLOW", "false"},
                {"request-challenge", "CHALLENGE", "true"}, {"request-denied", "AUTHORIZATION_DENIED", "true"},
                {"request-none", null, "false"}}) {
            SecurityEvent event = event(outcome[0]);
            recorder.stage(event, ContextObservationRecorder.ROLE_SCOPE, null, commit -> recorded.add(outcome[0]
                    + " learnable=" + commit.learnable() + " denied=" + commit.authorizationDenied()));
            recorder.commit(event, outcome[1], Boolean.parseBoolean(outcome[2]));
        }

        assertThat(recorded).containsExactly(
                "request-allow-shadow learnable=false denied=false",
                "request-challenge learnable=false denied=false",
                "request-denied learnable=false denied=true",
                "request-none learnable=false denied=false");
        assertThat(store.getRecentSessionDecisions("session-1", 10)).hasSize(3);
    }

    /**
     * A synchronous method runs after its request was allowed and recorded. When the application then refuses the
     * request, the session holds one record of it, the refusal.
     */
    @Test
    @DisplayName("A request allowed before its method ran is recorded once more when the application refuses it")
    void aRequestAllowedBeforeItsMethodRanIsRecordedOnceMoreWhenTheApplicationRefusesIt() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        List<String> recorded = new ArrayList<>();
        SecurityEvent earlier = beforeItRan("request-earlier");
        recorder.commit(earlier, "ALLOW", true);
        SecurityEvent allowed = beforeItRan("request-1");
        recorder.stage(allowed, ContextObservationRecorder.WORK_PROFILE, "snapshot",
                commit -> recorded.add("profile " + commit.outcome()));
        recorder.commit(allowed, "ALLOW", true);

        SecurityEvent refused = beforeItRan("request-1");
        recorder.reopenRefused(refused);
        assertThat(recorder.committed(refused)).isFalse();
        recorder.stage(refused, ContextObservationRecorder.ROLE_SCOPE, null,
                commit -> recorded.add("scope " + commit.outcome()));
        recorder.commit(refused, SessionDecisionRecord.AUTHORIZATION_DENIED, true);
        // The refusal is final: nothing said later changes it.
        recorder.reopenRefused(refused);
        recorder.commit(refused, "ALLOW", true);

        assertThat(recorded).containsExactly("profile ALLOW", "scope AUTHORIZATION_DENIED");
        assertThat(outcomes(store)).containsExactly("ALLOW", "AUTHORIZATION_DENIED");
    }

    @Test
    @DisplayName("A request decided after its method ran or stopped by its decision keeps its record")
    void aRequestDecidedAfterItsMethodRanOrStoppedByItsDecisionKeepsItsRecord() {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityEvent ran = event("request-ran");
        ran.addMetadata("methodExecutionOutcome", "COMPLETED");
        SecurityEvent challenged = beforeItRan("request-challenged");
        recorder.commit(ran, "ALLOW", true);
        recorder.commit(challenged, "CHALLENGE", true);

        for (SecurityEvent request : List.of(ran, challenged)) {
            recorder.reopenRefused(request);
            recorder.commit(request, SessionDecisionRecord.AUTHORIZATION_DENIED, true);
        }
        recorder.reopenRefused(beforeItRan("request-unknown"));

        assertThat(outcomes(store)).containsExactly("ALLOW", "CHALLENGE");
    }

    private static SecurityEvent beforeItRan(String requestId) {
        SecurityEvent event = event(requestId);
        event.addMetadata("methodExecutionOutcome", "NOT_RUN");
        return event;
    }

    private static List<String> outcomes(InMemorySecurityContextDataStore store) {
        return store.getRecentSessionDecisions("session-1", 10).stream()
                .map(line -> SessionDecisionRecord.decode(line).outcome()).toList();
    }

    @Test
    @DisplayName("The session a decision is recorded under is among the users sessions")
    void theSessionADecisionIsRecordedUnderIsAmongTheUsersSessions() {
        // A token login (sid) or a client's own token session is counted with the user's other sessions; an
        // agent acting for a person is not counted as that person.
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        ContextObservationRecorder recorder = new ContextObservationRecorder(store);
        SecurityEvent tokenLogin = event("request-login");
        tokenLogin.setSessionId("login-1");
        tokenLogin.setUserId("alice");
        SecurityEvent delegated = event("request-agent");
        delegated.setSessionId("agent:sid:0123456789abcdef0123456789abcdef");
        delegated.setUserId("alice");
        SecurityEvent client = event("request-client");
        client.setSessionId("client:jti:0123456789abcdef0123456789abcdef");
        client.setUserId("report-client");

        recorder.commit(tokenLogin, "ALLOW", true);
        recorder.commit(delegated, "ALLOW", true);
        recorder.commit(client, "ALLOW", true);

        assertThat(store.getUserSessions("alice")).containsExactly("login-1");
        assertThat(store.getUserSessions("report-client")).containsExactly("client:jti:0123456789abcdef0123456789abcdef");
    }

    private static SecurityEvent event(String requestId) {
        SecurityEvent event = SecurityEvent.builder()
                .sessionId("session-1")
                .timestamp(Instant.parse("2026-09-30T03:17:00Z"))
                .build();
        event.addMetadata("requestId", requestId);
        event.addMetadata("requestPath", "/api/projects/GB-500/exports");
        event.addMetadata("httpMethod", "POST");
        return event;
    }
}
