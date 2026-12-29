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

import io.contexa.contexacommon.domain.EventTimeZone;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.context.collector.ProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.RoleScopeCollector;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.service.SecurityDecisionPostProcessor;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

import java.time.DateTimeException;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Changes what a decision that is over taught, once an administrator found the decision wrong: the requests of a
 * confirmed breach stop being their user's usual behaviour, and a request SHADOW would have blocked in error becomes
 * part of it, as ENFORCE learns a request whose block is released. The request is drawn from what the decision's record
 * keeps of it; a value the record masks is no value of it.
 */
@Slf4j
public class RecordedDecisionLearning {

    /** The record's metadata that keeps the request's own description, by which its work profile observation is known. */
    public static final String EVENT_DESCRIPTION = "eventDescription";
    /** What a value the record does not keep reads as. */
    private static final String MASKED = "[REDACTED]";

    /**
     * A decision's request as its record keeps it.
     *
     * @param sessionReference the reference of its session, null without one
     * @param decidedAt        when the decision was recorded, for a record that keeps no time of the request
     */
    public record RecordedRequest(String eventId, String userId, @Nullable String sessionReference,
                                  @Nullable Instant decidedAt, Map<String, Object> metadata) {
    }

    private final SecurityContextDataStore dataStore;
    private final BaselineLearningService baselineLearningService;
    private final SecurityDecisionPostProcessor postProcessor;
    private final ProtectableWorkProfileCollector workProfileCollector;
    private final RoleScopeCollector roleScopeCollector;
    private final SecurityLearningService securityLearningService;
    private final VerificationLearningService verificationLearningService;

    public RecordedDecisionLearning(@Nullable SecurityContextDataStore dataStore,
                                    @Nullable BaselineLearningService baselineLearningService,
                                    @Nullable SecurityDecisionPostProcessor postProcessor,
                                    @Nullable ProtectableWorkProfileCollector workProfileCollector,
                                    @Nullable RoleScopeCollector roleScopeCollector,
                                    @Nullable SecurityLearningService securityLearningService,
                                    @Nullable VerificationLearningService verificationLearningService) {
        this.dataStore = dataStore;
        this.baselineLearningService = baselineLearningService;
        this.postProcessor = postProcessor;
        this.workProfileCollector = workProfileCollector;
        this.roleScopeCollector = roleScopeCollector;
        this.securityLearningService = securityLearningService;
        this.verificationLearningService = verificationLearningService;
    }

    /**
     * Takes back what these allowed requests of one user taught: their past records, the work profile, the role scope,
     * the requests that wait for promotion and the baselines. The baselines come last, since a value taken back twice
     * counts twice there and nowhere else: a store that fails before them leaves a reversal that can be made again.
     *
     * @return false when a store failed and the requests still teach something
     */
    public boolean reverse(List<RecordedRequest> requests) {
        List<SecurityEvent> events = requests.stream().map(RecordedDecisionLearning::eventOf)
                .filter(event -> StringUtils.hasText(event.getUserId()) && event.getEventId() != null).toList();
        if (events.isEmpty()) {
            return true;
        }
        try {
            if (postProcessor != null) {
                postProcessor.removeAllowedRecords(events.stream().map(SecurityEvent::getEventId).toList());
            }
            if (workProfileCollector != null) {
                workProfileCollector.forget(events);
            }
            if (roleScopeCollector != null) {
                roleScopeCollector.forget(events);
            }
            List<SecurityEvent> learned = new ArrayList<>(events);
            learned.removeAll(giveUpHeld(events));
            return baselineLearningService == null
                    || baselineLearningService.unlearn(events.get(0).getUserId(), learned);
        } catch (RuntimeException e) {
            log.error("[RecordedDecisionLearning] What reversed requests taught could not be taken back: requests={}",
                    events.size(), e);
            return false;
        }
    }

    /** Learns a request SHADOW would have blocked, once an administrator found the block wrong. */
    public void learnReleased(RecordedRequest request) {
        SecurityEvent event = eventOf(request);
        // The learning is kept under a name: a key that is no name of a person is learned for no one.
        if (securityLearningService == null || !StringUtils.hasText(event.getUserId())
                || !Objects.equals(ZeroTrustUserKey.person(event.getUserId()), event.getUserId())) {
            return;
        }
        event.addMetadata(VerificationLearningService.VERIFIED_BY,
                VerificationLearningService.Verification.ADMIN_RELEASE.name());
        securityLearningService.learnReleased(event.getUserId(), SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .riskScore(0.0)
                .confidence(0.95)
                .reasoning("An administrator found the block SHADOW decided wrong")
                .analysisTime(System.currentTimeMillis())
                .build(), event);
        if (verificationLearningService != null) {
            verificationLearningService.learnWorkProfile(event);
        }
    }

    /** Gives up the requests still held for promotion, which taught nothing but their past record yet. */
    private List<SecurityEvent> giveUpHeld(List<SecurityEvent> events) {
        List<SecurityEvent> held = new ArrayList<>();
        if (dataStore == null) {
            return held;
        }
        Map<String, List<String>> requestIds = new LinkedHashMap<>();
        for (SecurityEvent event : events) {
            LearningSubject subject = LearningSubject.of(event);
            Object requestId = event.getMetadata().get("requestId");
            if (subject != null && requestId != null
                    && dataStore.promotionLearning(subject.tenantKey()).containsKey(requestId.toString())) {
                requestIds.computeIfAbsent(subject.tenantKey(), key -> new ArrayList<>()).add(requestId.toString());
                held.add(event);
            }
        }
        requestIds.forEach(dataStore::removePromotionLearning);
        return held;
    }

    private static SecurityEvent eventOf(RecordedRequest request) {
        Map<String, Object> metadata = new LinkedHashMap<>();
        request.metadata().forEach((key, value) -> {
            if (value != null && !MASKED.equals(value)) {
                metadata.put(key, value);
            }
        });
        ZoneId zone = zoneOf(metadata.get(PromptExecutionMetadata.EVENT_TIME_ZONE));
        if (zone != null) {
            metadata.put(EventTimeZone.EVENT_METADATA_KEY, zone);
        } else {
            metadata.remove(EventTimeZone.EVENT_METADATA_KEY);
        }
        return SecurityEvent.builder()
                .eventId(request.eventId())
                .source(SecurityEvent.EventSource.IAM)
                .timestamp(metadata.get(DeletedAccountWriteFence.TAKEN_IN_AT) instanceof Number at
                        ? Instant.ofEpochMilli(at.longValue()) : request.decidedAt())
                .userId(request.userId())
                .sessionId(request.sessionReference())
                .sourceIp(text(metadata.get("clientIp")))
                .userAgent(text(metadata.get("userAgent")))
                .description(text(metadata.get(EVENT_DESCRIPTION)))
                .metadata(metadata)
                .build();
    }

    @Nullable
    private static ZoneId zoneOf(@Nullable Object name) {
        try {
            return name != null ? ZoneId.of(name.toString()) : null;
        } catch (DateTimeException unknown) {
            return null;
        }
    }

    @Nullable
    private static String text(@Nullable Object value) {
        return value != null && StringUtils.hasText(value.toString()) ? value.toString() : null;
    }
}
