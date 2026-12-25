package io.contexa.contexacore.verification.evidence;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordCounts;
import io.contexa.contexacore.autonomous.learning.evidence.LearningContextEvidenceAssembler;
import io.contexa.contexacore.autonomous.learning.evidence.RetrievedBehaviorEvidence;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.tiered.prompt.PastRecordLineValues;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptSections;
import io.contexa.contexacore.autonomous.tiered.prompt.SimilarCases;
import io.contexa.contexacore.verification.replay.SealedDecisionReplayInputs;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.verification.capture.SealedEvidencePromptTraceStore;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.document.Document;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The sealed package keeps what the prompt inspector compares a prompt with: the fact ids, the event time zone and the
 * retrieval state the render drew, the entries it took out for its budget, and every field a past record line draws.
 */
class SealedEvidencePackageAssemblerInspectionSourcesTest {

    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };

    private final SealedEvidencePromptTraceStore traceStore = new SealedEvidencePromptTraceStore();
    private final SealedEvidencePackageAssembler assembler = new SealedEvidencePackageAssembler(
            JSON, new CanonicalSecurityContextSerializer(JSON), new SealedEvidencePackageIntegrity(), traceStore);

    @Test
    @DisplayName("The sealed execution metadata keeps the render facts the prompt inspector reads")
    void theSealedExecutionMetadataKeepsTheRenderFactsThePromptInspectorReads() throws Exception {
        Map<String, Object> ragState = new LinkedHashMap<>();
        ragState.put("retrievalState", "RETRIEVED");
        ragState.put("relatedDocumentCount", 2);
        Map<String, Object> promptMetadata = new HashMap<>();
        promptMetadata.put("promptFactIds", Map.of("RepeatInSession", "F1", "AuthorizationEffect", "F2"));
        promptMetadata.put("eventTimeZone", "Asia/Seoul");
        promptMetadata.put("promptRagState", ragState);
        promptMetadata.put("omittedSections", List.of("DECISION_FACTS.Travel"));
        Map<String, Object> counts = new LinkedHashMap<>();
        counts.put("action", "EXPORT");
        counts.put("sameTarget", 2);
        promptMetadata.put("promptPastRecordCounts", counts);
        promptMetadata.put("promptBaselineStatus", "PROVISIONAL");
        promptMetadata.put("promptPastRecordIds", List.of("rec-1", "rec-2"));

        SealedEvidencePackage sealed = seal("req-1", promptMetadata, List.of());

        Map<String, Object> metadata = JSON.readValue(sealed.getPromptExecutionMetadataJson(), MAP);
        // No check reads the fact ids, so the package does not keep them.
        assertThat(metadata).doesNotContainKey("promptFactIds");
        assertThat(metadata.get("eventTimeZone")).isEqualTo("Asia/Seoul");
        assertThat(metadata.get("promptRagState")).isEqualTo(ragState);
        assertThat(metadata.get("omittedSections")).isEqualTo(List.of("DECISION_FACTS.Travel"));
        assertThat(metadata.get("promptPastRecordCounts")).isEqualTo(counts);
        assertThat(metadata.get("promptBaselineStatus")).isEqualTo("PROVISIONAL");
        // The seal names the past records the model was given.
        assertThat(metadata.get("promptPastRecordIds")).isEqualTo(List.of("rec-1", "rec-2"));
    }

    @Test
    @DisplayName("The sealed past records keep every field a past record line draws")
    void theSealedPastRecordsKeepEveryFieldAPastRecordLineDraws() throws Exception {
        Map<String, Object> recordMetadata = new HashMap<>();
        recordMetadata.put("id", "doc-1");
        recordMetadata.put("timestamp", "2026-10-08T03:17:00Z");
        recordMetadata.put("actionFamily", "EXPORT");
        recordMetadata.put("requestItems", 4831);
        recordMetadata.put("ipBand", "10.40.12.0/24");
        recordMetadata.put("networkZone", "CORPORATE");
        recordMetadata.put("userAgentBrowser", "Chrome/140");
        recordMetadata.put("userAgentOS", "WINDOWS");
        recordMetadata.put("authenticationType", "MFA");
        recordMetadata.put("autonomousAction", "ALLOW");
        Document record = Document.builder().id("doc-1").text("EXPORT /api/projects/PLM-OPS/exports")
                .metadata(recordMetadata).score(0.83d).build();

        SealedEvidencePackage sealed = seal("req-2", Map.of(), List.of(record));

        Map<String, Object> rag = JSON.readValue(sealed.getRagResultsJson(), MAP);
        @SuppressWarnings("unchecked")
        Map<String, Object> summary = ((List<Map<String, Object>>) rag.get("relatedDocuments")).get(0);
        assertThat(summary).containsEntry("actionFamily", "EXPORT")
                .containsEntry("requestItems", 4831)
                .containsEntry("ipBand", "10.40.12.0/24")
                .containsEntry("networkZone", "CORPORATE")
                .containsEntry("userAgentBrowser", "Chrome/140")
                .containsEntry("userAgentOS", "WINDOWS")
                .containsEntry("authenticationType", "MFA")
                .containsEntry("autonomousAction", "ALLOW")
                .containsEntry("score", 0.83d);
    }

    /**
     * A sealed past record reads back into the record the render read, so that the prompt
     * inspector draws the line the render drew. The record holds, for some fields, only keys the render does not read
     * (an allowed flag, a sensitivity, a resource path without its template), so no fallback or derived value may join it.
     */
    @Test
    @DisplayName("A sealed past record reads back into the record the render read")
    void aSealedPastRecordReadsBackIntoTheRecordTheRenderRead() {
        Map<String, Object> recordMetadata = new HashMap<>();
        recordMetadata.put("id", "doc-3");
        recordMetadata.put("timestamp", "2026-10-08T03:17:00Z");
        recordMetadata.put("actionFamily", "EXPORT");
        recordMetadata.put("allowed", "true");
        recordMetadata.put("sensitivity", "HIGH");
        recordMetadata.put("resourcePath", "/api/projects/PLM-OPS/exports/77");
        recordMetadata.put("httpMethod", "POST");
        Document record = Document.builder().id("doc-3").text("export of the design archive")
                .metadata(recordMetadata).score(0.8d).build();

        SealedEvidencePackage sealed = seal("req-3", Map.of(), List.of(record));

        LocalDateTime requestTime = LocalDateTime.parse("2026-10-12T03:17:00");
        List<Document> readBack = SealedPastRecordSummary.records(sealed.getRagResultsJson());
        assertThat(PastRecordLineValues.of(readBack, document -> "no", requestTime))
                .isEqualTo(PastRecordLineValues.of(List.of(record), document -> "no", requestTime));
    }

    /**
     * The closest past record of the baseline comparison is read on the record's hour, login method and
     * browser, and the comparison with the usual days on its day of week (learning evidence). A sealed past record
     * keeps the hour and the day of week it was written with, so that the evidence of the record read back is the
     * evidence of the record the render read.
     */
    @Test
    @DisplayName("A sealed past record keeps the clock the baseline comparison reads")
    void aSealedPastRecordKeepsTheClockTheBaselineComparisonReads() {
        Map<String, Object> recordMetadata = new HashMap<>();
        recordMetadata.put("id", "doc-4");
        recordMetadata.put("documentType", "behavior");
        recordMetadata.put("userId", "alice");
        recordMetadata.put("timestamp", "2026-09-29T12:55");
        recordMetadata.put("hour", 12);
        recordMetadata.put("dayOfWeek", 2);
        recordMetadata.put("authenticationType", "PASSWORD");
        recordMetadata.put("userAgentBrowser", "Edge/140");
        Document record = Document.builder().id("doc-4").text("download of a test sheet")
                .metadata(recordMetadata).score(0.7d).build();

        SealedEvidencePackage sealed = seal("req-4", Map.of(), List.of(record));

        LearningContextEvidenceAssembler assembler = new LearningContextEvidenceAssembler();
        RetrievedBehaviorEvidence original = assembler.normalizeRetrievedBehaviorEvidence("alice", record);
        RetrievedBehaviorEvidence readBack = assembler.normalizeRetrievedBehaviorEvidence("alice",
                SealedPastRecordSummary.records(sealed.getRagResultsJson()).get(0));
        assertThat(Arrays.asList(readBack.accessHour(), readBack.accessDay(), readBack.authenticationType(),
                readBack.browser()))
                .containsExactly(original.accessHour(), original.accessDay(), original.authenticationType(),
                        original.browser())
                .containsExactly("12", "2", "PASSWORD", "Edge/140");
    }

    /**
     * The seal reads whether the past records reached the prompt from the IDs the render drew
     * against the records the lookup returned, not from how many it returned, and keeps how they were chosen.
     */
    @Test
    @DisplayName("The projection is read from the drawn IDs and the way the records were chosen is sealed")
    void theProjectionIsReadFromTheDrawnIdsAndTheWayTheRecordsWereChosenIsSealed() throws Exception {
        Document drawn = Document.builder().id("doc-1").text("EXPORT /api/projects/PLM-OPS/exports")
                .metadata(Map.of("timestamp", "2026-10-08T03:17:00Z")).build();
        Document notDrawn = Document.builder().id("doc-2").text("EXPORT /api/projects/PLM-OPS/exports")
                .metadata(Map.of("id", "rec-2", "timestamp", "2026-10-07T03:17:00Z")).build();
        Map<String, Object> searchScope = new LinkedHashMap<>();
        searchScope.put("userId", "alice");
        searchScope.put("actionFamily", "EXPORT");
        searchScope.put("limit", 5);
        searchScope.put("order", List.of("timestamp desc"));

        SealedEvidencePackage sealed = seal("req-6", Map.of("promptPastRecordIds", List.of("doc-1", "doc-9")),
                List.of(drawn, notDrawn), Map.of("ragSearchScope", searchScope, "ragProjectedToFinalPrompt", true));

        Map<String, Object> rag = JSON.readValue(sealed.getRagResultsJson(), MAP);
        assertThat(rag.get("ragSearchScope")).isEqualTo(searchScope);
        assertThat(rag.get("projectedDocumentIds")).isEqualTo(List.of("doc-1"));
        assertThat(rag.get("unmatchedDrawnIds")).isEqualTo(List.of("doc-9"));
        assertThat(rag.get("ragProjectedToFinalPrompt")).isEqualTo(true);

        // The budget took the past records out: two came back from the lookup and none reached the prompt.
        SealedEvidencePackage withheld = seal("req-7", Map.of("promptPastRecordIds", List.of()),
                List.of(drawn, notDrawn), Map.of("ragProjectedToFinalPrompt", true));

        Map<String, Object> withheldRag = JSON.readValue(withheld.getRagResultsJson(), MAP);
        assertThat(withheldRag.get("projectedDocumentIds")).isEqualTo(List.of());
        assertThat(withheldRag.get("ragProjectedToFinalPrompt")).isEqualTo(false);
        assertThat(withheldRag).doesNotContainKey("unmatchedDrawnIds");
    }

    /**
     * v1.0: the similar cases a similar-case variant drew are sealed apart from the past records, each with its
     * relation to the request; the past record count is the exact lookup's, and the replay reads the similar cases back
     * marked, so a replay of the variant draws them again.
     */
    @Test
    @DisplayName("The similar cases are sealed apart and read back marked")
    void theSimilarCasesAreSealedApartAndReadBackMarked() throws Exception {
        Document record = Document.builder().id("doc-exact").text("EXPORT /api/projects/PLM-OPS/exports")
                .metadata(new HashMap<>(Map.of("id", "doc-exact", "actionFamily", "EXPORT",
                        "requestPath", "/api/projects/PLM-OPS/exports")))
                .build();
        Document similar = SimilarCases.join(List.of(), List.of(Document.builder().id("doc-similar")
                .text("READ /api/documents/HX-1/download")
                .metadata(new HashMap<>(Map.of("id", "doc-similar", "actionFamily", "READ",
                        "requestPath", "/api/documents/HX-1/download")))
                .build())).get(0);

        SealedEvidencePackage sealed = seal("req-similar", Map.of(), List.of(record, similar));

        Map<String, Object> rag = JSON.readValue(sealed.getRagResultsJson(), MAP);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> records = (List<Map<String, Object>>) rag.get("relatedDocuments");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> similarCases = (List<Map<String, Object>>) rag.get(SimilarCases.SEALED_KEY);
        assertThat(records).extracting(summary -> summary.get("id")).containsExactly("doc-exact");
        assertThat(similarCases).extracting(summary -> summary.get("id")).containsExactly("doc-similar");
        assertThat(similarCases.get(0)).containsKeys("relation", "sameTarget");
        assertThat(rag).containsEntry("relatedDocumentCount", 1);

        CanonicalSecurityContextSerializer serializer = new CanonicalSecurityContextSerializer(JSON);
        sealed.setCanonicalContextJson(serializer.serialize(CanonicalSecurityContext.builder().build()));
        List<Document> replayed = SealedDecisionReplayInputs.of(sealed, "replay-similar", JSON, serializer).documents();
        assertThat(replayed).extracting(Document::getId).containsExactly("doc-exact", "doc-similar");
        assertThat(SimilarCases.isSimilarCase(replayed.get(0))).isFalse();
        assertThat(SimilarCases.isSimilarCase(replayed.get(1))).isTrue();
    }

    /**
     * The counted past records and the decisions that did not allow are sealed as the render drew them, so a replay of
     * the decision draws the same two lines; read from another place than the one they are sealed in, both were gone from
     * every replayed prompt.
     */
    @Test
    @DisplayName("A replay reads back the past record counts and the denied decisions the prompt drew")
    void aReplayReadsBackThePastRecordCountsAndTheDeniedDecisionsThePromptDrew() {
        PastRecordCounts counts = new PastRecordCounts("WRITE", "POST /api/work-orders/{key}/update", 2,
                LocalDateTime.of(2026, 11, 16, 11, 56), 5, LocalDateTime.of(2026, 11, 18, 9, 30), 0, 7);
        PastDeniedDecisions denied = new PastDeniedDecisions(List.of(new PastDeniedDecisions.Entry(
                LocalDateTime.of(2026, 11, 16, 11, 56, 37), "WRITE", "key=WO1", "CHALLENGE",
                PastDeniedDecisions.NOT_ASKED)));
        SealedEvidencePackage sealed = seal("req-past", Map.of(
                PromptExecutionMetadata.PROMPT_PAST_RECORD_COUNTS, counts.toMetadata(),
                PromptExecutionMetadata.PROMPT_PAST_DENIED_DECISIONS, denied.toMetadata()), List.of());
        SealedEvidencePackage without = seal("req-no-past", Map.of(), List.of());

        Map<String, Object> replayed = replayed(sealed);
        Map<String, Object> replayedWithout = replayed(without);

        assertThat(PastRecordCounts.fromMetadata(replayed.get(PastRecordCounts.EVENT_METADATA_KEY))).isEqualTo(counts);
        assertThat(PastDeniedDecisions.fromMetadata(replayed.get(PastDeniedDecisions.EVENT_METADATA_KEY))).isEqualTo(denied);
        assertThat(replayedWithout).doesNotContainKeys(PastRecordCounts.EVENT_METADATA_KEY,
                PastDeniedDecisions.EVENT_METADATA_KEY);
    }

    private static Map<String, Object> replayed(SealedEvidencePackage sealed) {
        CanonicalSecurityContextSerializer serializer = new CanonicalSecurityContextSerializer(JSON);
        sealed.setCanonicalContextJson(serializer.serialize(CanonicalSecurityContext.builder().build()));
        return SealedDecisionReplayInputs.of(sealed, "replay-past", JSON, serializer).event().getMetadata();
    }

    /**
     * The sealed package keeps the version the prompt was drawn with and its content hash beside the
     * prompt; a prompt that did not state them is sealed with the version fixed on the event when the decision started.
     */
    @Test
    @DisplayName("The sealed package names the version the decision ran and its content hash")
    void theSealedPackageNamesTheVersionTheDecisionRanAndItsContentHash() throws Exception {
        String hash = "a".repeat(64);
        SealedEvidencePackage drawn = seal("req-version", Map.of(PromptExecutionMetadata.PROMPT_VERSION_NAME, "v2.0",
                PromptExecutionMetadata.PROMPT_CONTENT_HASH, hash), List.of());
        SealedEvidencePackage fixed = seal("req-version-event", Map.of(), List.of(), Map.of(
                SecurityDecisionPromptSections.EVENT_BUNDLE_VERSION, "v3.0",
                SecurityDecisionPromptSections.EVENT_BUNDLE_CONTENT_HASH, "b".repeat(64)));

        assertThat(JSON.readValue(drawn.getPromptExecutionMetadataJson(), MAP))
                .containsEntry(PromptExecutionMetadata.PROMPT_VERSION_NAME, "v2.0")
                .containsEntry(PromptExecutionMetadata.PROMPT_CONTENT_HASH, hash);
        assertThat(JSON.readValue(fixed.getPromptExecutionMetadataJson(), MAP))
                .containsEntry(PromptExecutionMetadata.PROMPT_VERSION_NAME, "v3.0")
                .containsEntry(PromptExecutionMetadata.PROMPT_CONTENT_HASH, "b".repeat(64));
    }

    /**
     * The capture window reads the version the assembled package names, not the bundle every version shares, so
     * the label moving from one version to another opens the window again.
     */
    @Test
    @DisplayName("The capture window opens again when the assembled packages name another version")
    void theCaptureWindowOpensAgainWhenTheAssembledPackagesNameAnotherVersion() {
        VersionChangeCaptureSampling sampling = new VersionChangeCaptureSampling(1, 1, JSON);
        String outside = "req-outside";
        while (Math.floorMod(outside.hashCode(), 100) < 1) {
            outside = outside + "x";
        }
        String hash = "a".repeat(64);
        SealedEvidencePackage first = seal(outside, Map.of(), List.of(), Map.of(
                SecurityDecisionPromptSections.EVENT_BUNDLE_VERSION, "v2.0",
                SecurityDecisionPromptSections.EVENT_BUNDLE_CONTENT_HASH, hash));
        SealedEvidencePackage again = seal(outside, Map.of(), List.of(), Map.of(
                SecurityDecisionPromptSections.EVENT_BUNDLE_VERSION, "v2.0",
                SecurityDecisionPromptSections.EVENT_BUNDLE_CONTENT_HASH, hash));
        SealedEvidencePackage moved = seal(outside, Map.of(), List.of(), Map.of(
                SecurityDecisionPromptSections.EVENT_BUNDLE_VERSION, "v3.0",
                SecurityDecisionPromptSections.EVENT_BUNDLE_CONTENT_HASH, "b".repeat(64)));

        assertThat(sampling.shouldSeal(first)).isTrue();
        assertThat(sampling.shouldSeal(again)).as("the window of v2.0 is used up").isFalse();
        assertThat(sampling.shouldSeal(moved)).as("the label moved to v3.0").isTrue();
    }

    private SealedEvidencePackage seal(String requestId, Map<String, Object> promptMetadata, List<Document> documents) {
        return seal(requestId, promptMetadata, documents, Map.of());
    }

    private SealedEvidencePackage seal(String requestId, Map<String, Object> promptMetadata, List<Document> documents,
                                       Map<String, Object> eventMetadata) {
        SecurityEvent event = SecurityEvent.builder().eventId("evt-" + requestId).userId("alice").sessionId("s-1").build();
        Map<String, Object> metadata = new HashMap<>(eventMetadata);
        metadata.put("requestId", requestId);
        metadata.put("requestPath", "/api/projects/PLM-OPS/exports");
        event.setMetadata(metadata);

        PromptGenerationResult promptResult = mock(PromptGenerationResult.class);
        when(promptResult.getSystemPrompt()).thenReturn("system prompt");
        when(promptResult.getUserPrompt()).thenReturn("user prompt");
        when(promptResult.getRawSystemPrompt()).thenReturn("system prompt");
        when(promptResult.getRawUserPrompt()).thenReturn("user prompt");
        when(promptResult.getMetadata()).thenReturn(promptMetadata);
        SecurityDecisionContext capture = mock(SecurityDecisionContext.class);
        when(capture.getSecurityEvent()).thenReturn(event);
        when(capture.getRelatedDocuments()).thenReturn(documents);
        traceStore.capture(capture, promptResult);
        traceStore.complete(event);

        SecurityEventContext context = new SecurityEventContext(event);
        ProcessingResult result = ProcessingResult.builder().success(true).build();
        result.setAction("ALLOW");
        context.addMetadata("processingResult", result);
        SealedEvidencePackage sealed = assembler.assemble(context);
        assertThat(sealed).isNotNull();
        return sealed;
    }
}
