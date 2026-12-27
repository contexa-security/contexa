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
package io.contexa.contexacore.autonomous.service;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.AgentAllowReuse;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * An agent's event that waited its turn in the queue is read against the stored state again when the turn
 * comes. A restriction stored meanwhile, or an ALLOW anchor that now reaches it, answers it without a new analysis.
 */
class QueuedAgentEventRecheckTest {

    private static final String SUBJECT = "agent-key";
    private static final String CONTEXT = "ctx-hash";

    private final ZeroTrustActionRepository repository = mock(ZeroTrustActionRepository.class);
    private final UnanalysedRequestRecorder recorder = mock(UnanalysedRequestRecorder.class);
    private final AgentAllowReuse reuse = new AgentAllowReuse(10, 3, 1, null);
    private final QueuedAgentEventRecheck recheck = new QueuedAgentEventRecheck(repository, reuse, recorder);

    private static SecurityEvent event(String kind, String path, String importance) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("requestPath", path);
        metadata.put("httpMethod", "GET");
        metadata.put("executionSubjectKind", kind);
        metadata.put("contextBindingHash", CONTEXT);
        if (importance != null) {
            metadata.put("resourceImportance", importance);
        }
        return SecurityEvent.builder().eventId("event-" + path).userId(SUBJECT).sessionId("session-1")
                .metadata(metadata).build();
    }

    @Test
    @DisplayName("A restriction stored before its turn answers the event without an analysis")
    void aRestrictionStoredBeforeItsTurnAnswersTheEventWithoutAnAnalysis() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.BLOCK);
        SecurityEvent event = event("DELEGATED_AGENT", "/api/projects/GB-500/exports", "SENSITIVE");

        assertThat(recheck.answeredWithoutAnalysis(event)).isTrue();

        verify(recorder).recordQueued(event, ZeroTrustAction.BLOCK);
    }

    @Test
    @DisplayName("Every restriction answers and a pending or expired state does not")
    void everyRestrictionAnswersAndAPendingOrExpiredStateDoesNot() {
        for (ZeroTrustAction restriction : new ZeroTrustAction[] {ZeroTrustAction.BLOCK, ZeroTrustAction.CHALLENGE,
                ZeroTrustAction.ESCALATE}) {
            when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(restriction);
            assertThat(recheck.answeredWithoutAnalysis(event("AUTONOMOUS_AGENT", "/api/docs/1", null)))
                    .as(restriction.name()).isTrue();
        }
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(recheck.answeredWithoutAnalysis(event("AUTONOMOUS_AGENT", "/api/docs/1", null))).isFalse();
    }

    @Test
    @DisplayName("An allow anchor that reaches the event now answers it without an analysis")
    void anAllowAnchorThatReachesTheEventNowAnswersItWithoutAnAnalysis() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);
        reuse.decided(SUBJECT, CONTEXT, ActionFamily.READ, "/api/docs/1", false);
        SecurityEvent event = event("DELEGATED_AGENT", "/api/docs/2", "NON_SENSITIVE");

        assertThat(recheck.answeredWithoutAnalysis(event)).isTrue();

        verify(recorder).recordQueued(event, ZeroTrustAction.ALLOW);
    }

    /** The ALLOW of a sensitive record named in the query answers that record's event and leaves another's to analysis. */
    @Test
    @DisplayName("An allow of a sensitive record answers only the event of that record")
    void anAllowOfASensitiveRecordAnswersOnlyTheEventOfThatRecord() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);
        SecurityEvent record = event("DELEGATED_AGENT", "/api/customers", "SENSITIVE");
        record.addMetadata(RequestFactRedaction.QUERY_REFERENCE, "qry-1");
        SecurityEvent another = event("DELEGATED_AGENT", "/api/customers", "SENSITIVE");
        another.addMetadata(RequestFactRedaction.QUERY_REFERENCE, "qry-2");
        reuse.decided(SUBJECT, CONTEXT, ActionFamily.READ,
                AgentAllowReuse.resource(record.getMetadata(), "/api/customers"), true);

        assertThat(recheck.answeredWithoutAnalysis(record)).isTrue();
        assertThat(recheck.answeredWithoutAnalysis(another)).isFalse();
    }

    @Test
    @DisplayName("An event nothing answers is analysed")
    void anEventNothingAnswersIsAnalysed() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);
        reuse.decided(SUBJECT, CONTEXT, ActionFamily.READ, "/api/docs/1", false);

        // a sensitive record is not answered by the ALLOW of a general resource
        SecurityEvent sensitive = event("DELEGATED_AGENT", "/api/customers/CUS-1", "SENSITIVE");
        assertThat(recheck.answeredWithoutAnalysis(sensitive)).isFalse();
        // nor is another operation
        Map<String, Object> exportMetadata = new LinkedHashMap<>(event("DELEGATED_AGENT", "/api/projects/1/exports", null)
                .getMetadata());
        exportMetadata.put("httpMethod", "POST");
        SecurityEvent export = SecurityEvent.builder().eventId("export").userId(SUBJECT).sessionId("session-1")
                .metadata(exportMetadata).build();
        assertThat(recheck.answeredWithoutAnalysis(export)).isFalse();

        verify(recorder, never()).recordQueued(any(SecurityEvent.class), any(ZeroTrustAction.class));
    }

    private static SecurityEvent personsRequest() {
        SecurityEvent event = event("HUMAN_USER", "/api/docs/1", null);
        event.addMetadata("zerotrust.category", "AUTHORIZATION");
        return event;
    }

    // A person's calls that waited their turn cost one decision, not one each.
    @Test
    @DisplayName("A decision in force answers a persons request that waited its turn")
    void aDecisionInForceAnswersAPersonsRequestThatWaitedItsTurn() {
        for (ZeroTrustAction decision : new ZeroTrustAction[] {ZeroTrustAction.BLOCK, ZeroTrustAction.CHALLENGE,
                ZeroTrustAction.ESCALATE, ZeroTrustAction.ALLOW}) {
            when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(decision);
            SecurityEvent event = personsRequest();

            assertThat(recheck.answeredWithoutAnalysis(event)).as(decision.name()).isTrue();

            verify(recorder).recordQueued(event, decision);
        }
    }

    /** An ALLOW does not answer a person's high-risk call, so an analysis in line of its session does not stand for it. */
    @Test
    @DisplayName("A persons high risk call is analysed on its own and an ordinary one is not")
    void aPersonsHighRiskCallIsAnalysedOnItsOwnAndAnOrdinaryOneIsNot() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);
        SecurityEvent export = personsRequest();
        export.addMetadata("exportSensitive", true);
        SecurityEvent ofAnAgent = event("DELEGATED_AGENT", "/api/docs/1", null);
        ofAnAgent.addMetadata("exportSensitive", true);

        assertThat(recheck.analysedOnItsOwn(export)).isTrue();
        assertThat(recheck.answeredWithoutAnalysis(export)).isFalse();
        assertThat(recheck.analysedOnItsOwn(personsRequest())).isFalse();
        assertThat(recheck.analysedOnItsOwn(ofAnAgent)).isFalse();
        assertThat(recheck.analysedOnItsOwn(null)).isFalse();
    }

    @Test
    @DisplayName("A persons request nothing answers is analysed")
    void aPersonsRequestNothingAnswersIsAnalysed() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.PENDING_ANALYSIS);

        assertThat(recheck.answeredWithoutAnalysis(personsRequest())).isFalse();
    }

    /** Only the model ends a CHALLENGE no model decided, so the next analysis is what the user waits for. */
    @Test
    @DisplayName("A challenge no model decided answers no persons request")
    void aChallengeNoModelDecidedAnswersNoPersonsRequest() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.CHALLENGE);
        when(repository.isTechnicalChallenge(SUBJECT)).thenReturn(true);

        assertThat(recheck.answeredWithoutAnalysis(personsRequest())).isFalse();
    }

    /** A sign-in is what it is whatever is in force: it is analysed, as it always was. */
    @Test
    @DisplayName("A persons sign in is analysed whatever is in force")
    void aPersonsSignInIsAnalysedWhateverIsInForce() {
        when(repository.getCurrentAction(any(), any())).thenReturn(ZeroTrustAction.BLOCK);
        SecurityEvent signIn = event("HUMAN_USER", "/login", null);
        signIn.addMetadata("zerotrust.category", "AUTHENTICATION");

        assertThat(recheck.answeredWithoutAnalysis(signIn)).isFalse();

        verify(repository, never()).getCurrentAction(eq(SUBJECT), any());
    }

    /** A person's request left out of the user's share ran without a verdict: it stays a fact of the session. */
    @Test
    @DisplayName("A request left out of the users share is kept in its session")
    void aRequestLeftOutOfTheUsersShareIsKeptInItsSession() {
        SecurityEvent event = personsRequest();

        recheck.leftOut(event);

        verify(recorder).recordPassed(event);
    }

    @Test
    @DisplayName("A refused request left out is not kept as passed")
    void aRefusedRequestLeftOutIsNotKeptAsPassed() {
        SecurityEvent event = personsRequest();
        event.addMetadata("methodExecutionOutcome", "NOT_RUN");

        recheck.leftOut(event);

        verify(recorder, never()).recordPassed(event);
    }

    @Test
    @DisplayName("An unreadable state leaves the event to its analysis")
    void anUnreadableStateLeavesTheEventToItsAnalysis() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenThrow(new IllegalStateException("store down"));

        assertThat(recheck.answeredWithoutAnalysis(event("DELEGATED_AGENT", "/api/docs/1", null))).isFalse();
    }

    @Test
    @DisplayName("An event without a context or a user is analysed")
    void anEventWithoutAContextOrAUserIsAnalysed() {
        SecurityEvent noUser = SecurityEvent.builder().eventId("e").metadata(Map.of("executionSubjectKind",
                "DELEGATED_AGENT")).build();

        assertThat(recheck.answeredWithoutAnalysis(noUser)).isFalse();
        assertThat(recheck.answeredWithoutAnalysis(null)).isFalse();
    }

    @Test
    @DisplayName("A high-risk async person request bypasses stored ALLOW during queue recheck while routine CONFIDENTIAL READ still reuses ALLOW")
    void highRiskAsyncPersonRequestBypassesStoredAllowDuringRecheck() {
        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.ALLOW);

        SecurityEvent highRiskDownload = personsRequest();
        highRiskDownload.addMetadata("exportSensitive", true);
        highRiskDownload.addMetadata("protectableActionFamily", "EXPORT");
        assertThat(recheck.answeredWithoutAnalysis(highRiskDownload)).isFalse();

        SecurityEvent routineRead = personsRequest();
        routineRead.addMetadata("resourceSensitivity", "RESTRICTED");
        routineRead.addMetadata("protectableActionFamily", "READ");
        assertThat(recheck.answeredWithoutAnalysis(routineRead)).isTrue();

        SecurityEvent restrictedWrite = personsRequest();
        restrictedWrite.addMetadata("resourceSensitivity", "RESTRICTED");
        restrictedWrite.addMetadata("protectableActionFamily", "WRITE");
        assertThat(recheck.answeredWithoutAnalysis(restrictedWrite)).isFalse();

        when(repository.getCurrentAction(SUBJECT, CONTEXT)).thenReturn(ZeroTrustAction.BLOCK);
        assertThat(recheck.answeredWithoutAnalysis(highRiskDownload)).isTrue();
    }
}
