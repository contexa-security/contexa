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
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.context.collector.ProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.RoleScopeCollector;
import io.contexa.contexacore.autonomous.service.RecordedDecisionLearning.RecordedRequest;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.service.SecurityDecisionPostProcessor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import java.time.Instant;
import java.time.ZoneId;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** What a decision taught is changed from its record alone, once an administrator finds the decision wrong. */
class RecordedDecisionLearningTest {

    private static final Instant TAKEN_IN = Instant.parse("2026-12-29T01:00:00Z");
    private static final Instant DECIDED = Instant.parse("2026-12-29T01:00:04Z");

    private InMemorySecurityContextDataStore store;
    private BaselineLearningService baselines;
    private SecurityDecisionPostProcessor postProcessor;
    private ProtectableWorkProfileCollector workProfile;
    private RoleScopeCollector roleScope;
    private SecurityLearningService learning;
    private VerificationLearningService verified;
    private RecordedDecisionLearning recorded;

    @BeforeEach
    void setUp() {
        store = new InMemorySecurityContextDataStore();
        baselines = mock(BaselineLearningService.class);
        postProcessor = mock(SecurityDecisionPostProcessor.class);
        workProfile = mock(ProtectableWorkProfileCollector.class);
        roleScope = mock(RoleScopeCollector.class);
        learning = mock(SecurityLearningService.class);
        verified = mock(VerificationLearningService.class);
        recorded = new RecordedDecisionLearning(store, baselines, postProcessor, workProfile, roleScope, learning, verified);
        when(baselines.unlearn(anyString(), anyCollection())).thenReturn(true);
    }

    @Test
    @DisplayName("The requests of a breach are taken back from every store, the baselines last")
    void theRequestsOfABreachAreTakenBackFromEveryStoreTheBaselinesLast() {
        assertThat(recorded.reverse(List.of(request("e-1", "r-1"), request("e-2", "r-2")))).isTrue();

        InOrder order = inOrder(postProcessor, workProfile, roleScope, baselines);
        order.verify(postProcessor).removeAllowedRecords(List.of("e-1", "e-2"));
        order.verify(workProfile).forget(anyCollection());
        order.verify(roleScope).forget(anyCollection());
        ArgumentCaptor<Collection<SecurityEvent>> events = ArgumentCaptor.captor();
        order.verify(baselines).unlearn(eq("alice"), events.capture());
        assertThat(events.getValue()).extracting(SecurityEvent::getEventId).containsExactly("e-1", "e-2");
        SecurityEvent event = events.getValue().iterator().next();
        // The request as it was taken in, not as its decision was recorded.
        assertThat(event.getTimestamp()).isEqualTo(TAKEN_IN);
        assertThat(event.getLocalTimestamp()).isEqualTo(TAKEN_IN.atZone(ZoneId.of("Asia/Seoul")).toLocalDateTime());
        assertThat(event.getSourceIp()).isEqualTo("203.0.113.77");
        assertThat(event.getUserAgent()).isEqualTo("Mozilla/5.0 Firefox/140.0");
        assertThat(event.getSessionId()).isEqualTo("sid-0123456789abcdef01234567");
        assertThat(event.getDescription()).isEqualTo("GET /documents/{no}/file");
        // A value the record masks is no value of the request.
        assertThat(event.getMetadata()).doesNotContainKey("authMethod");
    }

    @Test
    @DisplayName("A store that fails before the baselines leaves them as they are, so the reversal can be made again")
    void aStoreThatFailsLeavesTheBaselines() {
        doThrow(new IllegalStateException("vector store down")).when(postProcessor).removeAllowedRecords(anyCollection());

        assertThat(recorded.reverse(List.of(request("e-1", "r-1")))).isFalse();

        verify(baselines, never()).unlearn(anyString(), anyCollection());
    }

    @Test
    @DisplayName("A baseline that could not be taken back is told")
    void aBaselineThatCouldNotBeTakenBackIsTold() {
        when(baselines.unlearn(anyString(), anyCollection())).thenReturn(false);

        assertThat(recorded.reverse(List.of(request("e-1", "r-1")))).isFalse();
    }

    @Test
    @DisplayName("A request still held for promotion is given up, and the baselines never counted it")
    void aHeldRequestIsGivenUpAndTheBaselinesNeverCountedIt() {
        store.holdPromotionLearning("alice", "r-1", "{}");
        assertThat(store.promotionLearning("alice")).containsKey("r-1");

        assertThat(recorded.reverse(List.of(request("e-1", "r-1"), request("e-2", "r-2")))).isTrue();

        assertThat(store.promotionLearning("alice")).isEmpty();
        ArgumentCaptor<Collection<SecurityEvent>> events = ArgumentCaptor.captor();
        verify(baselines).unlearn(eq("alice"), events.capture());
        assertThat(events.getValue()).extracting(SecurityEvent::getEventId).containsExactly("e-2");
    }

    @Test
    @DisplayName("A request SHADOW would have blocked in error is learned as one an administrator released")
    void aRequestBlockedInErrorIsLearnedAsReleased() {
        recorded.learnReleased(request("e-1", "r-1"));

        ArgumentCaptor<SecurityEvent> event = ArgumentCaptor.forClass(SecurityEvent.class);
        ArgumentCaptor<SecurityDecision> decision = ArgumentCaptor.forClass(SecurityDecision.class);
        verify(learning).learnReleased(eq("alice"), decision.capture(), event.capture());
        assertThat(decision.getValue().getAction()).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(event.getValue().getMetadata()).containsEntry("verifiedBy", "ADMIN_RELEASE");
        verify(verified).learnWorkProfile(event.getValue());
    }

    @Test
    @DisplayName("A key that is no person's name is learned for no one")
    void aKeyThatIsNoPersonsNameIsLearnedForNoOne() {
        recorded.learnReleased(new RecordedRequest("e-1", " ", null, DECIDED, Map.of()));

        verify(learning, never()).learnReleased(any(), any(), any());
        verifyNoInteractions(verified);
    }

    /** A decision's request with the names its record keeps them under. */
    private static RecordedRequest request(String eventId, String requestId) {
        return new RecordedRequest(eventId, "alice", "sid-0123456789abcdef01234567", DECIDED, Map.of(
                "requestId", requestId, "clientIp", "203.0.113.77", "userAgent", "Mozilla/5.0 Firefox/140.0",
                "ingestAt", TAKEN_IN.toEpochMilli(), "eventTimeZone", "Asia/Seoul", "authMethod", "[REDACTED]",
                RecordedDecisionLearning.EVENT_DESCRIPTION, "GET /documents/{no}/file"));
    }
}
