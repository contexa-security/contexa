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
package io.contexa.contexacore.autonomous.tiered.service;

import java.util.Locale;
import io.contexa.contexacore.autonomous.agent.AgentLearningControl;
import io.contexa.contexacore.autonomous.audit.AgentDecisionRecord;
import io.contexa.contexacommon.security.bridge.ArgumentOrigins;
import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.context.decision.LearningPromotionPolicy;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.context.support.ActionFamilyResolver;
import io.contexa.contexacore.autonomous.context.support.LearnedBy;
import io.contexa.contexacore.autonomous.context.support.SecuritySemanticNormalizer;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.tiered.util.SecurityEventEnricher;
import io.contexa.contexacore.domain.VectorDocumentType;
import io.contexa.contexacore.std.rag.constants.VectorDocumentMetadata;
import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordQuery;
import io.contexa.contexacore.autonomous.context.support.VocabularyVersion;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.std.rag.service.UnifiedVectorService;
import io.contexa.contexacore.utils.ErrorLogThrottle;
import io.contexa.contexacore.utils.InfrastructureErrorDiagnostics;
import java.time.Duration;
import java.time.format.DateTimeFormatter;
import java.time.LocalDateTime;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.document.Document;


@Slf4j
public class SecurityDecisionPostProcessor {

    private final SecurityContextDataStore dataStore;
    /** The learning state a quarantined record had (PgVectorPastRecordQuery). */
    private static final String STATE_BEFORE_QUARANTINE = "learningStateBeforeQuarantine";
    /** The document types of the decisions that did not allow, which a verification can lift. */
    private static final Set<String> NOT_ALLOWED_TYPES = Set.of(VectorDocumentType.SUSPICIOUS.getValue(),
            VectorDocumentType.THREAT.getValue(), VectorDocumentType.AMBIGUOUS.getValue());
    private final UnifiedVectorService unifiedVectorService;
    private static final Duration STORE_FAILURE_LOG_INTERVAL = Duration.ofMinutes(1);
    private final ErrorLogThrottle storeFailureLog = new ErrorLogThrottle(STORE_FAILURE_LOG_INTERVAL);

    private LearningPromotionPolicy.Settings learningPromotionSettings = LearningPromotionPolicy.Settings.DEFAULTS;

    public SecurityDecisionPostProcessor(
            SecurityContextDataStore dataStore,
            UnifiedVectorService unifiedVectorService) {
        this.dataStore = dataStore;
        this.unifiedVectorService = unifiedVectorService;
        // A record the store retry stored late is a row the verification could not write on when it ended.
        if (unifiedVectorService != null) {
            unifiedVectorService.addRetriedStoreListener(this::writeOutcomesOnRetriedStores);
        }
    }

    /** The learning promotion that marks an allowed request's past record held; the core default without it. */
    public void setLearningPromotionSettings(LearningPromotionPolicy.Settings learningPromotionSettings) {
        this.learningPromotionSettings = learningPromotionSettings != null
                ? learningPromotionSettings : LearningPromotionPolicy.Settings.DEFAULTS;
    }

    public void updateSessionContext(SecurityEvent event, SecurityDecision decision) {
        String sessionId = event.getSessionId();
        if (sessionId == null || dataStore == null) {
            return;
        }

        try {
            // The session's decision history keeps one line per request with its final outcome; it is recorded where
            // that outcome is known (ContextObservationRecorder), not by each analysis layer.
            dataStore.addSessionAction(sessionId, buildBehaviorSentence(event, decision));
        } catch (Exception e) {
            log.error(e.getMessage(), e);
        }
    }

    public void storeInVectorDatabase(SecurityEvent event, SecurityDecision decision) {
        if (unifiedVectorService == null) {
            return;
        }
        store(event, decision, unifiedVectorService::storeDocument, true);
    }

    /**
     * The document {@link #storeInVectorDatabase} stores, left to the vector store retry without a store
     * attempt, because the learning executor had no room for its store. Nothing here waits for the embedding or the
     * store. The verification outcome of a decision that did not allow is written when the retry has stored the record
     * ({@link #writeOutcomesOnRetriedStores}), as for a record whose first store failed.
     */
    public void deferInVectorDatabase(SecurityEvent event, SecurityDecision decision) {
        if (unifiedVectorService == null) {
            return;
        }
        store(event, decision, unifiedVectorService::storeLater, false);
    }

    private void store(SecurityEvent event, SecurityDecision decision, Consumer<Document> writer,
                       boolean writeOutcome) {
        try {
            ZeroTrustAction action = decision.resolveAutonomousAction();
            if (action == null) {
                log.error("[SecurityDecisionPostProcessor] Decision action is null, skipping vector storage: eventId={}",
                        event.getEventId());
                return;
            }

            switch (action) {
                case ALLOW -> storeBehaviorDocument(event, decision, writer);
                case BLOCK -> storeThreatDocument(event, decision, writer);
                case CHALLENGE -> storeSuspiciousDocument(event, decision, writer);
                case ESCALATE, PENDING_ANALYSIS -> storeAmbiguousDocument(event, decision, writer);
            }
            if (writeOutcome && action != ZeroTrustAction.ALLOW) {
                writeVerificationOutcome(event.getEventId());
            }

        } catch (Exception e) {
            logStoreFailure("vector", event, e);
        }
    }

    /**
     * A store that keeps failing (the embedding service or the vector store is down) fails for every decision: the
     * failure is logged with its trace once per interval, with how many were not logged in between.
     */
    private void logStoreFailure(String kind, SecurityEvent event, Exception e) {
        long notLogged = storeFailureLog.tryAcquire();
        if (notLogged != ErrorLogThrottle.SUPPRESSED) {
            if (InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(e)) {
                log.error("[SecurityDecisionPostProcessor] Failed to store {} document: eventId={}, "
                        + "similarSinceLastReport={} | {}", kind, event.getEventId(), notLogged,
                        InfrastructureErrorDiagnostics.summarize(e));
                log.debug("[SecurityDecisionPostProcessor] Failed to store {} document trace: eventId={}",
                        kind, event.getEventId(), e);
            } else {
                log.error("[SecurityDecisionPostProcessor] Failed to store {} document: eventId={}, "
                        + "similarSinceLastReport={}", kind, event.getEventId(), notLogged, e);
            }
        } else {
            log.debug("[SecurityDecisionPostProcessor] Failed to store {} document: eventId={}, cause={}",
                    kind, event.getEventId(), e.toString());
        }
    }

    /**
     * Removes the record {@link #storeInVectorDatabase} stored for the event's decision, by the id the event and the
     * decision's document type give it: a record stored while the purge of its deleted account ran may be one
     * the purge did not see, and the record of an allowed request the application then refused tells of a request that
     * never ran.
     */
    public void removeStoredRecord(SecurityEvent event, SecurityDecision decision) {
        ZeroTrustAction action = decision != null ? decision.resolveAutonomousAction() : null;
        if (unifiedVectorService == null || action == null || event == null || event.getEventId() == null) {
            return;
        }
        VectorDocumentType type = switch (action) {
            case ALLOW -> VectorDocumentType.BEHAVIOR;
            case BLOCK -> VectorDocumentType.THREAT;
            case CHALLENGE -> VectorDocumentType.SUSPICIOUS;
            case ESCALATE, PENDING_ANALYSIS -> VectorDocumentType.AMBIGUOUS;
        };
        try {
            unifiedVectorService.deleteDocuments(
                    List.of(UnifiedVectorService.documentId(type.getValue(), event.getEventId())));
        } catch (Exception e) {
            log.error("[SecurityDecisionPostProcessor] Failed to remove a stored record: eventId={}",
                    event.getEventId(), e);
        }
    }

    /**
     * Removes the past records of these allowed requests at once, those that wait for a store retry included: an
     * administrator found the requests to be a breach, so no later decision reads them as the user's own.
     *
     * @throws RuntimeException when the store did not remove them
     */
    public void removeAllowedRecords(Collection<String> eventIds) {
        if (unifiedVectorService == null || eventIds == null || eventIds.isEmpty()) {
            return;
        }
        unifiedVectorService.deleteDocuments(eventIds.stream()
                .map(eventId -> UnifiedVectorService.documentId(VectorDocumentType.BEHAVIOR.getValue(), eventId))
                .toList());
    }

    /**
     * Writes on the stored record of a decision that did not allow how its verification ended, when the user was
     * verified before the record was stored. The verification keeps its outcome by the event before it writes
     * the record, and the kept outcome is read here after the record is stored, so the outcome reaches the record
     * whichever ends first.
     */
    private void writeVerificationOutcome(String eventId) {
        if (dataStore == null || eventId == null) {
            return;
        }
        String outcome = dataStore.verificationOutcome(eventId);
        PastRecordQuery query = outcome != null ? unifiedVectorService.pastRecordQuery() : null;
        if (query == null) {
            return;
        }
        for (String documentId : PastDeniedDecisions.documentIds(eventId)) {
            query.recordOutcome(documentId, outcome);
        }
    }

    /**
     * The records of decisions that did not allow (suspicious, threat, ambiguous) the vector store retry stored
     * after their first store failed. Such a row did not exist when the verification ended or when the first store
     * would have written the outcome, so the outcome the verification kept by the event is written on it now, as
     * {@link #writeVerificationOutcome(String)} writes it for a record stored at once. A behavior record, a record of
     * another kind and a record without an event are left alone. A failure here is logged: the record is stored.
     */
    private void writeOutcomesOnRetriedStores(List<Document> documents) {
        for (Document document : documents) {
            Map<String, Object> metadata = document != null ? document.getMetadata() : null;
            Object type = metadata != null ? metadata.get("documentType") : null;
            Object eventId = metadata != null ? metadata.get("eventId") : null;
            if (type == null || eventId == null || !NOT_ALLOWED_TYPES.contains(type.toString())) {
                continue;
            }
            try {
                writeVerificationOutcome(eventId.toString());
            } catch (RuntimeException e) {
                log.error("[SecurityDecisionPostProcessor] Failed to write the verification outcome on a record stored "
                        + "by a retry: eventId={}", eventId, e);
            }
        }
    }

    private void storeBehaviorDocument(SecurityEvent event, SecurityDecision decision, Consumer<Document> writer) {
        try {
            String content = buildBehaviorContent(event, decision);
            Map<String, Object> metadata = buildEnrichedMetadata(event, decision, VectorDocumentType.BEHAVIOR.getValue());
            // A request held for promotion is not retrieved as a past record until it is promoted.
            if (!LearningPromotionPolicy.heldDifferences(event, learningPromotionSettings).isEmpty()) {
                // A quarantined record keeps its hold for the release.
                metadata.put(metadata.containsKey(STATE_BEFORE_QUARANTINE) ? STATE_BEFORE_QUARANTINE
                        : VectorDocumentMetadata.LEARNING_STATE, VectorDocumentMetadata.LEARNING_STATE_HELD);
            }

            Document document = new Document(content, metadata);
            writer.accept(document);
        } catch (Exception e) {
            logStoreFailure("behavior", event, e);
        }
    }

    private String buildBehaviorSentence(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sentence = new StringBuilder();

        String method = null;
        String path = extractPath(event);
        if (event.getMetadata() != null) {
            Object m = event.getMetadata().get("httpMethod");
            if (m != null) method = m.toString();
        }

        sentence.append("User accessed ");
        if (path != null) {
            sentence.append(path);
        } else if (event.getDescription() != null) {
            sentence.append(event.getDescription());
        }
        if (method != null) {
            sentence.append(" via ").append(method);
        }
        if (event.getSourceIp() != null) {
            sentence.append(" from ").append(event.getSourceIp());
        }

        String browser = SecurityEventEnricher.extractBrowserSignature(event.getUserAgent());
        String os = SecurityEventEnricher.extractOSFromUserAgent(event.getUserAgent());
        if (browser != null) {
            sentence.append(" using ").append(browser);
        }
        if (os != null) {
            sentence.append(" on ").append(os);
        }

        if (event.getTimestamp() != null) {
            sentence.append(String.format(Locale.ROOT, " at %02d:%02d",
                    event.getLocalTimestamp().getHour(),
                    event.getLocalTimestamp().getMinute()));
        }

        ZeroTrustAction observedAction = decision.resolveAutonomousAction();
        if (observedAction != null) {
            sentence.append(", observed ").append(observedAction.name().toLowerCase(Locale.ROOT));
        }

        return sentence.toString();
    }

    /**
     * The embedded text of a past record: what was done, and how the record was learned. The decision and its scores
     * are not embedded: they are metadata, which an exact lookup reads, and a similarity search over them only
     * matched records by their verdict.
     */
    private String buildBehaviorContent(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sb = new StringBuilder();

        sb.append(buildActionSummary(event, decision));
        sb.append("\n");
        // A request allowed only after its user was verified is learned at a reduced weight, and says so.
        Object verifiedBy = event.getMetadata() != null ? event.getMetadata().get("verifiedBy") : null;
        if (verifiedBy != null) {
            sb.append("LearnedAfter: ").append(verifiedBy).append(" verification");
            Object weight = event.getMetadata().get("verificationWeight");
            if (weight != null) {
                sb.append(" at weight ").append(weight);
            }
            sb.append("\n");
        }

        if (Boolean.TRUE.equals(decision.getAutonomyConstraintApplied())) {
            sb.append("AutonomyConstraint: ")
                    .append(truncate(decision.getAutonomyConstraintSummary(), 220))
                    .append("\n");
        }
        appendSessionContext(sb, event);

        return sb.toString();
    }

    private void storeThreatDocument(SecurityEvent event, SecurityDecision decision, Consumer<Document> writer) {
        try {
            String content = buildThreatContent(event, decision);
            Map<String, Object> metadata = buildEnrichedMetadata(event, decision, VectorDocumentType.THREAT.getValue());

            if (decision.getBehaviorPatterns() != null && !decision.getBehaviorPatterns().isEmpty()) {
                metadata.put("behaviorPatterns", String.join(", ", decision.getBehaviorPatterns()));
            }

            Document threatDoc = new Document(content, metadata);
            writer.accept(threatDoc);
        } catch (Exception e) {
            logStoreFailure("threat", event, e);
        }
    }

    private String buildThreatContent(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sb = new StringBuilder();

        sb.append(buildActionSummary(event, decision));
        sb.append("\n");

        if (decision.getThreatCategory() != null) {
            sb.append("ThreatCategory: ").append(decision.getThreatCategory()).append("\n");
        }

        if (decision.getBehaviorPatterns() != null && !decision.getBehaviorPatterns().isEmpty()) {
            sb.append("BehaviorPatterns: ").append(String.join(", ", decision.getBehaviorPatterns())).append("\n");
        }

        appendSessionContext(sb, event);

        return sb.toString();
    }

    private void storeSuspiciousDocument(SecurityEvent event, SecurityDecision decision, Consumer<Document> writer) {
        try {
            String content = buildSuspiciousContent(event, decision);
            Map<String, Object> metadata = buildEnrichedMetadata(event, decision, VectorDocumentType.SUSPICIOUS.getValue());

            Document doc = new Document(content, metadata);
            writer.accept(doc);
        } catch (Exception e) {
            logStoreFailure("suspicious", event, e);
        }
    }

    private String buildSuspiciousContent(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sb = new StringBuilder();

        sb.append(buildActionSummary(event, decision));
        sb.append("\n");

        appendSessionContext(sb, event);

        return sb.toString();
    }

    private void storeAmbiguousDocument(SecurityEvent event, SecurityDecision decision, Consumer<Document> writer) {
        try {
            String content = buildAmbiguousContent(event, decision);
            Map<String, Object> metadata = buildEnrichedMetadata(event, decision, VectorDocumentType.AMBIGUOUS.getValue());

            Document doc = new Document(content, metadata);
            writer.accept(doc);
        } catch (Exception e) {
            logStoreFailure("ambiguous", event, e);
        }
    }

    private String buildAmbiguousContent(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sb = new StringBuilder();

        sb.append(buildActionSummary(event, decision));
        sb.append("\n");

        appendSessionContext(sb, event);

        return sb.toString();
    }

    private String buildActionSummary(SecurityEvent event, SecurityDecision decision) {
        StringBuilder sentence = new StringBuilder();

        String method = extractMetaString(event, "httpMethod");
        String path = extractPath(event);

        sentence.append("User accessed ");
        if (path != null) {
            sentence.append(path);
        } else if (event.getDescription() != null) {
            sentence.append(event.getDescription());
        }
        if (method != null) {
            sentence.append(" via ").append(method);
        }
        if (event.getSourceIp() != null) {
            sentence.append(" from ").append(event.getSourceIp());
        }

        String browser = SecurityEventEnricher.extractBrowserSignature(event.getUserAgent());
        String os = SecurityEventEnricher.extractOSFromUserAgent(event.getUserAgent());
        if (browser != null) {
            sentence.append(" using ").append(browser);
        }
        if (os != null) {
            sentence.append(" on ").append(os);
        }

        if (event.getTimestamp() != null) {
            sentence.append(String.format(Locale.ROOT, " at %02d:%02d",
                    event.getLocalTimestamp().getHour(),
                    event.getLocalTimestamp().getMinute()));
            int dow = event.getLocalTimestamp().getDayOfWeek().getValue();
            sentence.append(" (").append(dayOfWeekLabel(dow)).append(")");
        }

        return sentence.toString();
    }

    private void appendSessionContext(StringBuilder sb, SecurityEvent event) {
        if (event.getMetadata() == null) return;

        Object mfaVerified = event.getMetadata().get("mfaVerified");
        if (mfaVerified != null) {
            sb.append("MfaVerified: ").append(mfaVerified).append("\n");
        }

        Object isNewDevice = event.getMetadata().get("isNewDevice");
        if (Boolean.TRUE.equals(isNewDevice)) {
            sb.append("NewDevice: true\n");
        }

        Object isNewSession = event.getMetadata().get("isNewSession");
        if (Boolean.TRUE.equals(isNewSession)) {
            sb.append("NewSession: true\n");
        }

        Object recentRequestCount = event.getMetadata().get("recentRequestCount");
        if (recentRequestCount instanceof Number) {
            sb.append("RecentRequestCount: ").append(recentRequestCount).append("\n");
        }

        Object failedLoginAttempts = event.getMetadata().get("failedLoginAttempts");
        if (failedLoginAttempts == null) {
            failedLoginAttempts = event.getMetadata().get("auth.failure_count");
        }
        if (failedLoginAttempts instanceof Number && ((Number) failedLoginAttempts).intValue() > 0) {
            sb.append("FailedLoginAttempts: ").append(failedLoginAttempts).append("\n");
        }

        Object isSensitive = event.getMetadata().get("isSensitiveResource");
        if (Boolean.TRUE.equals(isSensitive)) {
            sb.append("SensitiveResource: true\n");
        }
    }

    /** Whether the method of the event's request had run, and returned or failed, before the decision on it. */
    private static boolean ranBeforeDecision(SecurityEvent event) {
        Object outcome = event.getMetadata() != null ? event.getMetadata().get("methodExecutionOutcome") : null;
        return ZeroTrustEventPublisher.METHOD_COMPLETED.equals(outcome) || ZeroTrustEventPublisher.METHOD_FAILED.equals(outcome);
    }

    private Map<String, Object> buildEnrichedMetadata(SecurityEvent event, SecurityDecision decision, String documentType) {
        Map<String, Object> metadata = new HashMap<>();

        metadata.put("documentType", documentType);

        metadata.put(VectorDocumentMetadata.SOURCE_TYPE, documentType);
        metadata.put(VectorDocumentMetadata.ACCESS_SCOPE, event.getUserId() != null ? "USER" : "GLOBAL");
        metadata.put(VectorDocumentMetadata.ARTIFACT_ID, event.getEventId() != null ? event.getEventId() : UUID.randomUUID().toString());
        metadata.put(VectorDocumentMetadata.ARTIFACT_VERSION, "1.0");
        metadata.put(VectorDocumentMetadata.VOCABULARY_VERSION, VocabularyVersion.CURRENT);
        metadata.put(VectorDocumentMetadata.RETRIEVAL_PURPOSE, "security_investigation");
        metadata.put(VectorDocumentMetadata.PROVENANCE_SUMMARY, "Security decision memory from runtime event");

        String eventTimestamp = event.getTimestamp() != null
                ? event.getLocalTimestamp().toString()
                : LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
        metadata.put("timestamp", eventTimestamp);

        if (event.getTimestamp() != null) {
            metadata.put("hour", event.getLocalTimestamp().getHour());
            metadata.put("dayOfWeek", event.getLocalTimestamp().getDayOfWeek().getValue());
        }

        if (event.getEventId() != null) {
            metadata.put("eventId", event.getEventId());
        }
        Object enforcementOutcome = event.getMetadata() != null
                ? event.getMetadata().get(AgentDecisionRecord.ENFORCEMENT_OUTCOME) : null;
        if (enforcementOutcome != null) {
            metadata.put(AgentDecisionRecord.ENFORCEMENT_OUTCOME, enforcementOutcome.toString());
        }
        if (event.getUserId() != null) {
            metadata.put("userId", event.getUserId());
            // An agent's record is the agent's, so that it is never read as the person's.
            LearningSubject subject = LearningSubject.of(event);
            if (subject != null && subject.subjectKind() != null) {
                metadata.put(LearningSubject.SUBJECT_KIND, subject.subjectKind());
            }
            if (subject != null && subject.agent()) {
                metadata.put(LearningSubject.AGENT_ID, subject.agentId());
                if (subject.delegationId() != null) {
                    metadata.put(LearningSubject.DELEGATION_ID, subject.delegationId());
                }
                // What a quarantined agent or delegation does is stored quarantined, never read.
                if (AgentLearningControl.recordsQuarantined(dataStore, subject)) {
                    metadata.put(VectorDocumentMetadata.LEARNING_STATE,
                            VectorDocumentMetadata.LEARNING_STATE_QUARANTINED);
                    metadata.put(STATE_BEFORE_QUARANTINE, "");
                }
            }
            String organizationId = resolveOrganizationId(event);
            if (organizationId != null) {
                metadata.put(VectorDocumentMetadata.ORGANIZATION_ID, organizationId);
            }
        }
        if (event.getSourceIp() != null) {
            metadata.put("sourceIp", event.getSourceIp());
        }
        if (event.getSessionId() != null) {
            metadata.put("sessionId", RequestFactRedaction.sessionReference(event.getSessionId()));
        }

        if (decision.getAction() != null) {
            metadata.put("proposedAction", decision.getAction().name());
        }
        ZeroTrustAction autonomousAction = decision.resolveAutonomousAction();
        if (autonomousAction != null) {
            metadata.put("action", autonomousAction.name());
            metadata.put("autonomousAction", autonomousAction.name());
            if (autonomousAction == ZeroTrustAction.CHALLENGE && ranBeforeDecision(event)) {
                metadata.put(PastDeniedDecisions.RAN_BEFORE_DECISION_KEY, true);
            }
        }
        Double effectiveRiskScore = resolveEffectiveRiskScore(decision);
        Double auditRiskScore = decision.resolveAuditRiskScore();
        metadata.put("riskScore", sanitizeScore(effectiveRiskScore != null ? effectiveRiskScore : auditRiskScore));
        if (auditRiskScore != null) {
            metadata.put("llmAuditRiskScore", sanitizeScore(auditRiskScore));
        }

        Double effectiveConfidence = resolveEffectiveConfidence(decision);
        Double auditConfidence = decision.resolveAuditConfidence();
        metadata.put("confidence", sanitizeScore(effectiveConfidence != null ? effectiveConfidence : auditConfidence));
        if (auditConfidence != null) {
            metadata.put("llmAuditConfidence", sanitizeScore(auditConfidence));
        }
        if (decision.getTechnicalFallbackApplied() != null) {
            metadata.put("technicalFallbackApplied", decision.getTechnicalFallbackApplied());
        }
        putIfNotBlank(metadata, "technicalFallbackCategory", decision.getTechnicalFallbackCategory());
        putIfNotBlank(metadata, "technicalFallbackReason", decision.getTechnicalFallbackReason());
        putIfNotBlank(metadata, "technicalFallbackAction", decision.getTechnicalFallbackAction());
        if (decision.getResponseActionFallbackApplied() != null) {
            metadata.put("responseActionFallbackApplied", decision.getResponseActionFallbackApplied());
        }
        putIfNotBlank(metadata, "responseActionFallbackCategory", decision.getResponseActionFallbackCategory());
        putIfNotBlank(metadata, "responseActionFallbackReason", decision.getResponseActionFallbackReason());
        putIfNotBlank(metadata, "responseActionFallbackAction", decision.getResponseActionFallbackAction());
        if (decision.getFieldProvenance() != null && !decision.getFieldProvenance().isEmpty()) {
            metadata.put("fieldProvenance", Map.copyOf(decision.getFieldProvenance()));
        }
        if (Boolean.TRUE.equals(decision.getAutonomyConstraintApplied())) {
            metadata.put("autonomyConstraintApplied", true);
            if (decision.getAutonomyConstraintSummary() != null) {
                metadata.put("autonomyConstraintSummary", decision.getAutonomyConstraintSummary());
            }
            if (decision.getAutonomyConstraintReasons() != null && !decision.getAutonomyConstraintReasons().isEmpty()) {
                metadata.put("autonomyConstraintReasons", decision.getAutonomyConstraintReasons());
            }
            putIfNotBlank(metadata, "autonomyConstraintPolicy", decision.getAutonomyConstraintPolicy());
            putIfNotBlank(metadata, "autonomyConstraintSource", decision.getAutonomyConstraintSource());
            putIfNotBlank(metadata, "autonomyConstraintVersion", decision.getAutonomyConstraintVersion());
        }
        if (decision.getProcessingLayer() > 0) {
            metadata.put("analysisDepth", decision.getProcessingLayer());
        }

        if (decision.getThreatCategory() != null) {
            metadata.put("threatCategory", decision.getThreatCategory());
        }

        String requestPath = extractPath(event);
        if (requestPath != null) {
            metadata.put("requestPath", requestPath);
            // The path family of the past record is the one the context gives the request (URL template first).
            String pathFamily = SecuritySemanticNormalizer.pathFamilyOf(event.getMetadata(), requestPath);
            if (pathFamily != null) {
                metadata.put("pathFamily", pathFamily);
            }
        }

        String httpMethod = extractMetaString(event, "httpMethod");
        if (httpMethod != null) {
            metadata.put("httpMethod", httpMethod);
        }
        // The request's action family as the context gave it; the decision (ALLOW, CHALLENGE) is not an action.
        ActionFamilyResolver.Resolution action = ActionFamilyResolver.resolve(event.getMetadata());
        if (action.family() != ActionFamily.UNKNOWN) {
            metadata.put("actionFamily", action.family().name());
            metadata.put("actionFamilySource", action.source());
        }

        if (event.getUserAgent() != null && !event.getUserAgent().isEmpty()) {
            metadata.put("userAgent", event.getUserAgent());
            String userAgentOS = SecurityEventEnricher.extractOSFromUserAgent(event.getUserAgent());
            if (userAgentOS != null) {
                metadata.put("userAgentOS", userAgentOS);
            }

            String browser = SecurityEventEnricher.extractBrowserSignature(event.getUserAgent());
            if (browser != null) {
                metadata.put("userAgentBrowser", browser);
            }
        }

        Map<String, Object> eventMeta = event.getMetadata();
        if (eventMeta != null) {
            copyIfPresent(eventMeta, metadata, "tenantId");
            copyIfPresent(eventMeta, metadata, "tenant_id");
            copyIfPresent(eventMeta, metadata, "organizationId");
            copyIfPresent(eventMeta, metadata, "organization_id");
            copyIfPresent(eventMeta, metadata, "orgId");
            copyIfPresent(eventMeta, metadata, "resourceId");
            copyIfPresent(eventMeta, metadata, "verifiedBy");
            copyIfPresent(eventMeta, metadata, "verificationWeight");
            // How the record was learned, when its store path stated a source this engine knows.
            LearnedBy learnedBy = LearnedBy.of(eventMeta.get(VectorDocumentMetadata.LEARNED_BY));
            if (learnedBy != null) {
                metadata.put(VectorDocumentMetadata.LEARNED_BY, learnedBy.name());
            }
            // The origin class of the call's arguments, by argument name; never a value or a sentence.
            // A request learned later (held, then verified or promoted) carries the classification it kept, not the origins.
            Map<String, String> argSources = ArgumentOrigins.classificationOf(eventMeta.get(ArgumentOrigins.KEY));
            if (argSources.isEmpty()) {
                argSources = ArgumentOrigins.classificationFrom(eventMeta.get(VectorDocumentMetadata.ARG_SOURCES));
            }
            if (!argSources.isEmpty()) {
                metadata.put(VectorDocumentMetadata.ARG_SOURCES, argSources);
            }
            copyIfPresent(eventMeta, metadata, "resourceType");
            copyIfPresent(eventMeta, metadata, "resourceCategory");
            copyIfPresent(eventMeta, metadata, "resourceSensitivity");
            copyIfPresent(eventMeta, metadata, "resourceBusinessLabel");
            copyIfPresent(eventMeta, metadata, "resourceLabel");
            copyIfPresent(eventMeta, metadata, "businessLabel");
            copyIfPresent(eventMeta, metadata, "authenticationType");
            copyIfPresent(eventMeta, metadata, "mfaVerified");
            copyIfPresent(eventMeta, metadata, "currentAccessHour");
            copyIfPresent(eventMeta, metadata, "concurrentSessions");
            copyIfPresent(eventMeta, metadata, "passwordAgeDays");
            copyIfPresent(eventMeta, metadata, "sessionAgeMinutes");
            copyIfPresent(eventMeta, metadata, "country");
            copyIfPresent(eventMeta, metadata, "city");
            copyIfPresent(eventMeta, metadata, "ipBand");
            // The past record form states the request's item count and network zone: the values the decision
            // used (the canonical context, where a host may state the zone), else the event's.
            CanonicalSecurityContext decided = eventMeta.get("sealedEvidence.canonicalContext") instanceof CanonicalSecurityContext context
                    ? context
                    : null;
            putFirstPresent(metadata, "requestItems",
                    decided != null && decided.getResource() != null ? decided.getResource().getRequestedItems() : null,
                    eventMeta.get("requestItems"));
            putFirstPresent(metadata, "networkZone",
                    decided != null && decided.getLocation() != null ? decided.getLocation().getNetworkZone() : null,
                    eventMeta.get("networkZone"));
            copyIfPresent(eventMeta, metadata, "asn");
            copyIfPresent(eventMeta, metadata, "deviceOs");
            copyIfPresent(eventMeta, metadata, "deviceOsVersion");
            copyIfPresent(eventMeta, metadata, "deviceBrowser");
            copyIfPresent(eventMeta, metadata, "deviceBrowserVersion");
            copyIfPresent(eventMeta, metadata, "deviceScreenResolution");
            copyIfPresent(eventMeta, metadata, "deviceLanguage");
            copyIfPresent(eventMeta, metadata, "deviceFingerprintMatch");
            copyIfPresent(eventMeta, metadata, "intentBotUserAgent");
            copyIfPresent(eventMeta, metadata, "intentMissingReferer");
            copyIfPresent(eventMeta, metadata, "intentLanguageMismatch");
            copyIfPresent(eventMeta, metadata, "intentTlsFingerprintAltered");
            copyIfPresent(eventMeta, metadata, "intentAbnormalHeaderOrder");
            copyIfPresent(eventMeta, metadata, "isSensitiveResource");
            copyIfPresent(eventMeta, metadata, "geoCountry");
            copyIfPresent(eventMeta, metadata, "geoCity");
            copyIfPresent(eventMeta, metadata, "geoLatitude");
            copyIfPresent(eventMeta, metadata, "geoLongitude");
            if (Boolean.TRUE.equals(eventMeta.get("impossibleTravel"))) {
                metadata.put("impossibleTravel", true);
                copyIfPresent(eventMeta, metadata, "travelDistanceKm");
                copyIfPresent(eventMeta, metadata, "travelElapsedMinutes");
                copyIfPresent(eventMeta, metadata, "previousLocation");
            }
        }

        String normalizedAuthenticationType = SecuritySemanticNormalizer.normalizeAuthenticationType(
                eventMeta != null ? eventMeta.get("authMethod") : null,
                metadata.get("authenticationType"));
        if (normalizedAuthenticationType != null) {
            metadata.put("authenticationType", normalizedAuthenticationType);
        }
        // The record keeps the request's class under resourceFamily, from the classification values only.
        String normalizedResourceFamily = SecuritySemanticNormalizer.normalizeResourceClass(
                metadata.get("resourceSensitivity"),
                metadata.get("resourceType"));
        if (normalizedResourceFamily != null) {
            metadata.put("resourceFamily", normalizedResourceFamily);
        }
        String normalizedNetwork = SecuritySemanticNormalizer.normalizeNetwork(
                textValue(metadata.get("sourceIp")),
                textValue(metadata.get("ipBand")));
        if (normalizedNetwork != null) {
            metadata.put("ipBand", normalizedNetwork);
        }

        return metadata;
    }

    private String extractPath(SecurityEvent event) {
        if (event.getMetadata() != null) {
            Object uri = event.getMetadata().get("requestPath");
            if (uri != null) {
                return uri.toString();
            }

            Object fullPath = event.getMetadata().get("fullPath");
            if (fullPath != null) {
                return fullPath.toString();
            }
        }
        return null;
    }

    private String extractMetaString(SecurityEvent event, String key) {
        if (event.getMetadata() == null) return null;
        Object val = event.getMetadata().get(key);
        return val != null ? val.toString() : null;
    }

    private static void copyIfPresent(Map<String, Object> source, Map<String, Object> target, String key) {
        Object val = source.get(key);
        if (val != null) {
            target.put(key, val);
        }
    }

    private static void putFirstPresent(Map<String, Object> target, String key, Object decided, Object stated) {
        Object value = decided != null ? decided : stated;
        if (value != null) {
            target.put(key, value);
        }
    }

    private static String resolveOrganizationId(SecurityEvent event) {
        if (event == null) {
            return null;
        }
        return VectorDocumentMetadata.organizationIdOf(event.getMetadata());
    }

    private static String textValue(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isEmpty() ? null : text;
    }

    private static Double resolveEffectiveRiskScore(SecurityDecision decision) {
        if (decision == null) {
            return null;
        }
        return decision.getRiskScore() != null ? decision.getRiskScore() : decision.resolveAuditRiskScore();
    }

    private static Double resolveEffectiveConfidence(SecurityDecision decision) {
        if (decision == null) {
            return null;
        }
        return decision.getConfidence() != null ? decision.getConfidence() : decision.resolveAuditConfidence();
    }

    private static double sanitizeScore(Double score) {
        if (score == null || Double.isNaN(score)) {
            return -1.0;
        }
        return score;
    }

    private static void putIfNotBlank(Map<String, Object> target, String key, String value) {
        if (value != null && !value.isBlank()) {
            target.put(key, value);
        }
    }

    private static String truncate(String text, int maxLen) {
        if (text == null) return "";
        return text.length() > maxLen ? text.substring(0, maxLen) + "..." : text;
    }

    private static String dayOfWeekLabel(int dow) {
        return switch (dow) {
            case 1 -> "Mon";
            case 2 -> "Tue";
            case 3 -> "Wed";
            case 4 -> "Thu";
            case 5 -> "Fri";
            case 6 -> "Sat";
            case 7 -> "Sun";
            default -> "?";
        };
    }
}
