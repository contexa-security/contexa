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
package io.contexa.contexacore.std.components.prompt;

import io.contexa.contexacore.utils.SensitiveValueSanitizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class PromptRuntimeTelemetrySupport {

    private static final List<String> RUNTIME_SELECTION_OPTION_KEYS = List.of(
            "decisionBoundaryMode",
            "requestedModelId",
            "requestedModelSourceKey",
            "preferredModel",
            "temperature",
            "topP",
            "seed",
            "maxTokens",
            "disableRetries",
            "disableOllamaThinking"
    );

    private static final List<String> RUNTIME_TELEMETRY_KEYS = List.of(
            "promptKey",
            "templateKey",
            "promptVersion",
            "contractVersion",
            "promptReleaseStatus",
            "promptOwner",
            "promptReleaseApprovalReference",
            "promptEvaluationBaselineReference",
            "promptRollbackVersion",
            "promptChangeSummary",
            "promptSupportedModelProfiles",
            "promptTemplateClass",
            "budgetProfile",
            "budgetProfileDescription",
            "budgetMaxInputTokens",
            "budgetSystemReserveTokens",
            "budgetUserReserveTokens",
            "budgetOutputReserveTokens",
            "budgetExpansionAllowed",
            "promptTokenEstimator",
            "estimatedSystemTokens",
            "estimatedUserTokens",
            "estimatedTotalTokens",
            "promptBudgetRemainingTokens",
            "promptBudgetUtilizationRate",
            "promptBudgetExceeded",
            "promptBudgetEnforcementMode",
            "promptCompressionApplied",
            "promptTransformationMode",
            "promptRawTruthParity",
            "promptCompressionOperationCount",
            "promptCompressionSavedCharacters",
            "promptCompressionSavedEstimatedTokens",
            "promptCompressionLedger",
            "promptSourceContextFieldCount",
            "promptSourceContextTraversalDepthLimitCount",
            "promptSourceContextTraversalCycleCount",
            "promptSourceContextTraversalErrorCount",
            "promptSourceContextExhaustive",
            "promptSourceContextFailureCount",
            "promptFieldStateCount",
            "promptBlockingFieldStateCount",
            "promptRawUserFieldCount",
            "promptFinalUserFieldCount",
            "promptUserFieldDiffCount",
            "promptUserFieldLossCount",
            "promptUserFieldChangedCount",
            "promptUserFieldAddedCount",
            "promptUserFieldCompactedMarkerCount",
            "promptUserFieldTruncatedMarkerCount",
            "promptSectionSet",
            "omittedSections",
            "omissionLedger",
            "promptEvidenceCompleteness",
            "promptEvidenceCompletenessReasons",
            "learningPersonalBaselineEstablished",
            "learningSupportingBaselineAvailable",
            "supportingBaselineUsed",
            "personalRetrievedDocCount",
            "supportingRetrievedDocCount",
            "supportingComparableCount",
            "learningCarryRequiredFacts",
            "learningCarryMissingFacts",
            "renderedDeltaCount",
            "strongestLearningDelta",
            "historicalComparableCount",
            "historicalComparableScope",
            "observedPatternEvidenceScope",
            "currentRequestCombinationSeenCount",
            "currentRequestCombinationEvidenceScope",
            "currentRequestCombinationComparedDimensions",
            "currentRequestClosestObservedOverlap",
            "strongestCurrentRequestCombinationDelta",
            "currentRequestCombinationSummary",
            "observedComparableCombination1",
            "learningSectionPresent",
            "supportingLearningSectionPresent",
            "renderedRequestSnapshot",
            "renderedLearningSnapshot",
            "renderedLabelMatrix",
            "compactedLineCountBySection",
            "promptContractViolations",
            "promptContractViolationCount",
            "promptOmissionCount",
            "promptHash",
            "systemPromptHash",
            "userPromptHash",
            "staticPromptPrefixHash",
            "promptCacheEligible",
            "promptCacheHit",
            "cachedPromptTokens",
            "promptCacheKey",
            "promptCacheKeyApplied",
            "rawPromptHash",
            "rawSystemPromptHash",
            "rawUserPromptHash",
            "structuredOutputMode",
            "structuredOutputPolicy",
            "structuredOutputProviderFamily",
            "structuredOutputNativeSupported",
            "structuredOutputValidationAdvisorSupported",
            "structuredOutputCapabilitySource",
            "entityExecutionAttempted",
            "entityExecutionSucceeded",
            "rawExecutionAttempted",
            "rawExecutionSucceeded",
            "structuredOutputFailureCategory",
            "securityDecisionParsingMode",
            "securityDecisionCoreFieldsPresent",
            "securityDecisionParsingFallbackApplied",
            "securityDecisionFallbackApplied",
            "securityDecisionFallbackAction",
            "securityDecisionFallbackReason",
            "securityDecisionOutputRepairApplied",
            "securityDecisionOutputRepairFields",
            "securityDecisionParseFailureCategory",
            "securityDecisionRawOutputHash",
            "securityDecisionRawOutputLength",
            "securityDecisionRawExecutionFailureClass",
            "securityDecisionRawExecutionFailureMessage",
            "syntheticSecurityDecisionApplied",
            "llmDecisionPresent",
            "technicalFallbackApplied",
            "technicalFallbackCategory",
            "technicalFallbackReason",
            "technicalFallbackAction",
            "providerResponseId",
            "providerResponseModel",
            // The model's first verdict and the re-call.
            "securityDecisionInitialProposedAction",
            "securityDecisionInitialSemanticViolation",
            "securityDecisionInitialParseFailureCategory",
            "securityDecisionInitialFallbackAction",
            "securityDecisionOutputRetryAttempted",
            "securityDecisionOutputRetryReason",
            "securityDecisionOutputRetrySucceeded",
            "securityDecisionOutputRetryFailureReason",
            "securityDecisionRetryAction",
            "securityDecisionContractFallbackAction",
            "providerFinishReason",
            // The reasoning effort sent and the determinism settings, recorded with every decision.
            "providerReasoningEffort",
            "platformDeterminismTemperature",
            "platformDeterminismSeed",
            "determinismNotApplied",
            // The context the model server was asked for, the prompt estimate and a cut the server made.
            "providerContextLength",
            "estimatedPromptTokens",
            "promptTruncatedByProvider",
            // What the call sent for Anthropic thinking, recorded with every decision.
            "providerThinkingRequested",
            "providerEffortRequested",
            "providerThinking",
            "providerThinkingBudgetTokens",
            "providerThinkingSource",
            "providerThinkingAdjustment",
            "providerRejectedFields",
            "providerMaxTokensSent",
            "actualPromptTokens",
            "actualCompletionTokens",
            "actualTotalTokens",
            "actualTokenUsageAvailable",
            "actualPromptBudgetRemainingTokens",
            "actualPromptBudgetUtilizationRate",
            "actualPromptBudgetExceeded",
            "actualPromptUsageSource",
            "requestedModelId",
            "requestedModelSourceKey",
            "selectedModelId",
            "selectedModelProvider",
            "runtimeModelId",
            "modelSelectionSource",
            "modelSelectionFallbackUsed",
            "modelSelectionFailure",
            "modelSelectionCandidates",
            "temperature",
            "topP",
            "seed",
            "maxTokens",
            "disableRetries",
            "disableOllamaThinking",
            "decisionBoundaryMode",
            "systemPromptLength",
            "userPromptLength",
            "totalPromptLength",
            "rawSystemPromptLength",
            "rawUserPromptLength",
            "rawTotalPromptLength",
            "llmSystemPromptLength",
            "llmUserPromptLength",
            "llmTotalPromptLength",
            "promptGeneratedAtEpochMs",
            "promptBuildLatencyMs",
            "contextRetrievalMs",
            "preprocessingMs",
            "pipelinePromptGenerationMs",
            "llmExecutionLatencyMs",
            "llmStepMs",
            "responseParsingMs",
            "securityDecisionParseMs",
            "postprocessingLatencyMs",
            "chatModelClass",
            "providerModelSelectionMs",
            "providerChatClientBuildMs",
            "providerPromptSpecPrepareMs",
            "providerThrottleEnabled",
            "providerThrottleSkippedReason",
            "providerThrottleWaitMs",
            "providerThrottleEstimatedTokens",
            "providerThrottleRequestsPerMinute",
            "providerThrottleTokensPerMinute",
            "providerThrottleMaxWaitMs",
            "providerRetryCount",
            "providerCallMs",
            "providerCallTimeoutMs",
            "providerCallExceededTimeout",
            "providerCallFailed",
            "providerCallFailureCategory",
            "providerCallFailureClass",
            "providerCallFailureMessage",
            "providerResponseMetadataMs",
            "responseExtractMs",
            "layer1SessionContextMs",
            "layer1RagSearchMs",
            "layer1BehaviorAnalysisMs",
            "layer1PromptPreparationMs",
            "layer1PipelineBlockMs",
            "layer1ResponseValidateMs",
            "layer1PostProcessMs",
            "layer1TotalMs",
            "processingStrategyMs",
            "processingStrategyMode"
    );

    private static final List<String> CLEARABLE_RUNTIME_TELEMETRY_KEYS = RUNTIME_TELEMETRY_KEYS.stream()
            .filter(key -> !RUNTIME_SELECTION_OPTION_KEYS.contains(key))
            .toList();

    /**
     * The model's raw answers. They reach the event on a path of their own, like the prompt texts, and
     * not through the record keys the forwarding mappers read.
     */
    private static final List<String> MODEL_OUTPUT_TEXT_KEYS = List.of(
            "securityDecisionRawOutput",
            "securityDecisionInitialRawOutput",
            "securityDecisionRetryRawOutput"
    );

    /**
     * The model output the seal keeps with the decision: the first verdict, the re-call, the raw
     * answers and the effective settings the call ran with.
     */
    private static final List<String> MODEL_OUTPUT_RECORD_KEYS = List.of(
            "securityDecisionInitialProposedAction",
            "securityDecisionInitialSemanticViolation",
            "securityDecisionInitialParseFailureCategory",
            "securityDecisionInitialFallbackAction",
            "securityDecisionOutputRetryAttempted",
            "securityDecisionOutputRetryReason",
            "securityDecisionOutputRetrySucceeded",
            "securityDecisionOutputRetryFailureReason",
            "securityDecisionRetryAction",
            "securityDecisionContractFallbackAction",
            "providerFinishReason",
            "securityDecisionRawOutput",
            "securityDecisionInitialRawOutput",
            "securityDecisionRetryRawOutput",
            "maxTokens",
            "providerReasoningEffort",
            "providerResponseModel",
            "platformDeterminismTemperature",
            "platformDeterminismSeed",
            "determinismNotApplied",
            // What the call sent for Anthropic thinking, recorded with every decision.
            "providerThinkingRequested",
            "providerEffortRequested",
            "providerThinking",
            "providerThinkingBudgetTokens",
            "providerThinkingSource",
            "providerThinkingAdjustment",
            "providerRejectedFields",
            "providerMaxTokensSent"
    );

    /**
     * The event metadata key of the first user prompt drawn for the event; the Layer2 second pass reads it,
     * and the cold path drops it once the analysis ends.
     */
    public static final String FIRST_PASS_USER_PROMPT = "firstPassUserPrompt";

    /**
     * The event metadata key of the last user prompt drawn for the event; the decision record names the facts a reason
     * cites from it, and the cold path drops it with the first one, so no prompt text is stored with the event.
     */
    public static final String LAST_USER_PROMPT = "lastUserPrompt";

    /**
     * The event metadata key of the reason codes the first pass's model gave; a Layer2 second pass that keeps
     * the first verdict without a model call keeps them, and the cold path drops them once the analysis ends.
     */
    public static final String FIRST_PASS_REASON_CODES = "firstPassReasonCodes";

    /**
     * The event metadata key of the explanations the first pass's v21 model weighed; kept with the
     * first verdict as its reason codes are, and dropped with them once the analysis ends.
     */
    public static final String FIRST_PASS_HYPOTHESES = "firstPassHypotheses";

    /**
     * The event metadata key of the model call stages of a decision: one entry per layer that called the model,
     * kept when the next layer clears its telemetry.
     */
    public static final String MODEL_CALL_STAGES = "modelCallStages";

    /**
     * The key of a decision's output retries in the order they were asked: why each was asked, whether its
     * answer kept the response contract and, when that answer did not, what it broke. A pipeline run lists its own; the
     * event lists those of every layer, each naming its layer, and keeps them when the next layer clears its telemetry,
     * as it keeps the model call stages, while the single retry fields still hold the last layer's retry only. The
     * list travels on a path of its own, not through the record keys the forwarding mappers read, and the seal keeps
     * it with the model output.
     */
    public static final String OUTPUT_RETRIES = "securityDecisionOutputRetries";

    /**
     * The event metadata key of the decision rules a model answer that was kept breaks,
     * one entry per layer whose answer broke one ({@code layer}, {@code rule}). The pipeline keeps the rule a run's
     * answer broke under its own key; the event keeps every layer's, so the decision record and the review queue see
     * it. A layer that runs again replaces its entry, and a run of it without a broken rule removes it.
     */
    public static final String RULE_BREACHES = "securityDecisionRuleBreaches";

    /**
     * Adds the stage the layer just ran to the event's model call stages: the layer, the prompt hashes it sent
     * and the model output it got (the first answer, a corrective retry with its reason, the answer it kept). The texts
     * are not copied again; the seal keeps the applied stage's prompt once.
     */
    public static void appendModelCallStage(Map<String, Object> eventMetadata, String layer) {
        if (eventMetadata == null) {
            return;
        }
        Map<String, Object> stage = new LinkedHashMap<>();
        stage.put("layer", layer);
        for (String key : List.of("userPromptHash", "systemPromptHash")) {
            Object value = eventMetadata.get(key);
            if (value != null) {
                stage.put(key, value);
            }
        }
        for (String key : MODEL_OUTPUT_RECORD_KEYS) {
            Object value = eventMetadata.get(key);
            if (value != null) {
                stage.put(key, value);
            }
        }
        List<Object> stages = new ArrayList<>();
        if (eventMetadata.get(MODEL_CALL_STAGES) instanceof List<?> earlier) {
            stages.addAll(earlier);
        }
        stages.add(stage);
        eventMetadata.put(MODEL_CALL_STAGES, List.copyOf(stages));
    }

    /**
     * Adds the retries of the run a layer just finished to the event's retries, after those of the layers
     * before it and in their order, each naming the layer; a run without a retry leaves them as they are.
     */
    public static void appendOutputRetries(Map<String, Object> eventMetadata, String layer, Object runRetries) {
        appendNamed(eventMetadata, OUTPUT_RETRIES, layer, runRetries);
    }

    /** Adds the entries a layer's run left under a key to the event's own, each naming the layer. */
    private static void appendNamed(Map<String, Object> eventMetadata, String key, String layer, Object runEntries) {
        if (eventMetadata == null || !(runEntries instanceof List<?> entries) || entries.isEmpty()) {
            return;
        }
        List<Object> all = new ArrayList<>();
        if (eventMetadata.get(key) instanceof List<?> earlier) {
            all.addAll(earlier);
        }
        for (Object one : entries) {
            if (one instanceof Map<?, ?> entry) {
                Map<String, Object> named = new LinkedHashMap<>();
                named.put("layer", layer);
                entry.forEach((name, value) -> named.putIfAbsent(String.valueOf(name), value));
                all.add(named);
            }
        }
        eventMetadata.put(key, List.copyOf(all));
    }

    /**
     * Keeps the decision rule the run of a layer broke on the event, in place of the layer's earlier entry; a run
     * that broke none removes the layer's entry, and the key goes when no layer's entry is left.
     */
    public static void recordRuleBreach(Map<String, Object> eventMetadata, String layer, Object runBreach) {
        if (eventMetadata == null) {
            return;
        }
        String rule = runBreach == null || runBreach.toString().isBlank() ? null : runBreach.toString().trim();
        List<Object> breaches = new ArrayList<>();
        if (eventMetadata.get(RULE_BREACHES) instanceof List<?> earlier) {
            for (Object entry : earlier) {
                if (!(entry instanceof Map<?, ?> map) || !Objects.equals(layer, map.get("layer"))) {
                    breaches.add(entry);
                }
            }
        }
        if (rule != null) {
            Map<String, Object> breach = new LinkedHashMap<>();
            breach.put("layer", layer);
            breach.put("rule", rule);
            breaches.add(breach);
        }
        if (breaches.isEmpty()) {
            eventMetadata.remove(RULE_BREACHES);
        } else {
            eventMetadata.put(RULE_BREACHES, List.copyOf(breaches));
        }
    }

    /**
     * The key of a run's model calls in the order they were made (the first answer, its corrective
     * retry), each with how long the provider call took ({@code callMs}), how long it waited at the model server's
     * gate ({@code gateWaitMs}), its time limit ({@code timeoutMs}), the tokens it read and wrote ({@code promptTokens},
     * {@code cachedPromptTokens}, {@code outputTokens}) and whether it ended without an answer ({@code failed}). The
     * single timing and token fields hold the last call only. The list travels on a path of its own to the pipeline
     * response, where a replay reads it; the event keeps the calls of every layer, each naming its layer.
     */
    public static final String MODEL_CALLS = "securityDecisionModelCalls";

    /**
     * The request parameter a replay sets so that the prompts drawn for its model call come back on
     * the pipeline response. A decision does not set it, so its response carries no prompt text.
     */
    public static final String KEEP_DRAWN_PROMPTS = "securityDecisionKeepDrawnPrompts";

    /** The response metadata key of the system prompt drawn, for a request that asked to keep the drawn prompts. */
    public static final String DRAWN_SYSTEM_PROMPT = "securityDecisionDrawnSystemPrompt";

    /** The response metadata key of the user prompt drawn, likewise. */
    public static final String DRAWN_USER_PROMPT = "securityDecisionDrawnUserPrompt";

    /**
     * The run's model calls with one more at the end; a time that was not measured is left out.
     */
    public static List<Object> withModelCall(Object runCalls, Object callMs, Object gateWaitMs, Object timeoutMs,
                                             boolean failed) {
        return withModelCall(runCalls, callMs, gateWaitMs, timeoutMs, null, null, null, failed);
    }

    /** The run's model calls with one more at the end; a time or a token count the call did not report is left out. */
    public static List<Object> withModelCall(Object runCalls, Object callMs, Object gateWaitMs, Object timeoutMs,
                                             Object promptTokens, Object cachedPromptTokens, Object outputTokens,
                                             boolean failed) {
        List<Object> calls = new ArrayList<>();
        if (runCalls instanceof List<?> earlier) {
            calls.addAll(earlier);
        }
        Map<String, Object> call = new LinkedHashMap<>();
        if (callMs instanceof Number number) {
            call.put("callMs", number.longValue());
        }
        if (gateWaitMs instanceof Number number) {
            call.put("gateWaitMs", number.longValue());
        }
        if (timeoutMs instanceof Number number) {
            call.put("timeoutMs", number.longValue());
        }
        if (promptTokens instanceof Number number) {
            call.put("promptTokens", number.longValue());
        }
        if (cachedPromptTokens instanceof Number number) {
            call.put("cachedPromptTokens", number.longValue());
        }
        if (outputTokens instanceof Number number) {
            call.put("outputTokens", number.longValue());
        }
        call.put("failed", failed);
        calls.add(call);
        return List.copyOf(calls);
    }

    /**
     * Adds the model calls of the run a layer just finished to the event's calls, after those of the layers before it
     * and in their order, each naming the layer.
     */
    public static void appendModelCalls(Map<String, Object> eventMetadata, String layer, Object runCalls) {
        appendNamed(eventMetadata, MODEL_CALLS, layer, runCalls);
    }

    /**
     * What a list of model calls adds up to; a sum is null when no call of the list reported it.
     *
     * @param calls              how many calls were made
     * @param callMs             how long the provider calls took together
     * @param promptTokens       the tokens the calls read, the cached ones included
     * @param cachedPromptTokens those of them the provider served from its cache
     * @param outputTokens       the tokens the calls wrote
     */
    public record ModelCallTotals(int calls, Long callMs, Long promptTokens, Long cachedPromptTokens,
                                  Long outputTokens) {
    }

    /** The totals of a list of model calls as {@link #withModelCall} keeps them. */
    public static ModelCallTotals modelCallTotals(Object modelCalls) {
        int calls = 0;
        Long callMs = null;
        Long promptTokens = null;
        Long cachedPromptTokens = null;
        Long outputTokens = null;
        if (modelCalls instanceof List<?> kept) {
            for (Object entry : kept) {
                if (entry instanceof Map<?, ?> call) {
                    calls++;
                    callMs = plus(callMs, call.get("callMs"));
                    promptTokens = plus(promptTokens, call.get("promptTokens"));
                    cachedPromptTokens = plus(cachedPromptTokens, call.get("cachedPromptTokens"));
                    outputTokens = plus(outputTokens, call.get("outputTokens"));
                }
            }
        }
        return new ModelCallTotals(calls, callMs, promptTokens, cachedPromptTokens, outputTokens);
    }

    private static Long plus(Long sum, Object value) {
        if (!(value instanceof Number number)) {
            return sum;
        }
        return (sum == null ? 0L : sum) + number.longValue();
    }

    /**
     * The run's retries with one more at the end: why it was asked, whether its answer kept the contract and,
     * when that answer did not, what it broke (a retry whose call failed names nothing).
     */
    public static List<Object> withOutputRetry(Object runRetries, String reason, boolean succeeded,
                                               String failureReason) {
        List<Object> retries = new ArrayList<>();
        if (runRetries instanceof List<?> earlier) {
            retries.addAll(earlier);
        }
        Map<String, Object> retry = new LinkedHashMap<>();
        retry.put("reason", reason);
        retry.put("succeeded", succeeded);
        if (failureReason != null) {
            retry.put("failureReason", failureReason);
        }
        retries.add(retry);
        return List.copyOf(retries);
    }

    private PromptRuntimeTelemetrySupport() {
    }

    /** The event metadata keys that live only while the event is analysed; no record of the event keeps them. */
    public static List<String> analysisOnlyKeys() {
        return List.of(FIRST_PASS_USER_PROMPT, LAST_USER_PROMPT, FIRST_PASS_REASON_CODES, FIRST_PASS_HYPOTHESES);
    }

    public static List<String> modelOutputTextKeys() {
        return MODEL_OUTPUT_TEXT_KEYS;
    }

    public static List<String> modelOutputRecordKeys() {
        return MODEL_OUTPUT_RECORD_KEYS;
    }

    public static List<String> runtimeTelemetryKeys() {
        return RUNTIME_TELEMETRY_KEYS;
    }

    public static List<String> runtimeSelectionOptionKeys() {
        return RUNTIME_SELECTION_OPTION_KEYS;
    }

    public static List<String> clearableRuntimeTelemetryKeys() {
        return CLEARABLE_RUNTIME_TELEMETRY_KEYS;
    }

    public static Map<String, Object> extractRuntimeTelemetry(Map<String, Object> metadata) {
        Map<String, Object> telemetry = new LinkedHashMap<>();
        if (metadata == null || metadata.isEmpty()) {
            return telemetry;
        }
        for (String key : RUNTIME_TELEMETRY_KEYS) {
            Object value = metadata.get(key);
            if (value != null) {
                telemetry.put(key, SensitiveValueSanitizer.sanitizeValueForKey(key, value));
            }
        }
        return telemetry;
    }
}

