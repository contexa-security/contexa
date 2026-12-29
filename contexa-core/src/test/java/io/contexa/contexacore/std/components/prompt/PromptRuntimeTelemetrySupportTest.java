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

import java.util.LinkedHashMap;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PromptRuntimeTelemetrySupportTest {

    /**
     * The provider prompt cache key and whether it was sent travel with the decision's telemetry, and a new run
     * clears them first so a key of an earlier layer is not kept.
     */
    @Test
    @DisplayName("The telemetry carries the prompt cache key and whether it was sent")
    void theTelemetryCarriesThePromptCacheKeyAndWhetherItWasSent() {
        Map<String, Object> telemetry = PromptRuntimeTelemetrySupport.extractRuntimeTelemetry(Map.of(
                "promptCacheKey", "contexa-0123456789abcdef",
                "promptCacheKeyApplied", true,
                "cachedPromptTokens", 3072));

        assertThat(telemetry)
                .containsEntry("promptCacheKey", "contexa-0123456789abcdef")
                .containsEntry("promptCacheKeyApplied", true)
                .containsEntry("cachedPromptTokens", 3072);
        assertThat(PromptRuntimeTelemetrySupport.clearableRuntimeTelemetryKeys())
                .contains("promptCacheKey", "promptCacheKeyApplied");
    }

    /**
     * The record keys carry the re-call and the model's first verdict; the raw answers travel on a path
     * of their own (not through the record keys the forwarding mappers read), and the seal's model output block names
     * both with the effective settings.
     */
    @Test
    @DisplayName("The model output is recorded and its raw answers travel apart")
    void theModelOutputIsRecordedAndItsRawAnswersTravelApart() {
        Map<String, Object> telemetry = PromptRuntimeTelemetrySupport.extractRuntimeTelemetry(Map.of(
                "securityDecisionOutputRetryAttempted", true,
                "securityDecisionOutputRetryReason", "REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH",
                "securityDecisionInitialProposedAction", "CHALLENGE",
                "securityDecisionContractFallbackAction", "ALLOW",
                "providerFinishReason", "stop",
                "securityDecisionRawOutput", "{\"action\":\"ALLOW\"}"));

        assertThat(telemetry)
                .containsEntry("securityDecisionOutputRetryAttempted", true)
                .containsEntry("securityDecisionOutputRetryReason", "REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH")
                .containsEntry("securityDecisionInitialProposedAction", "CHALLENGE")
                .containsEntry("securityDecisionContractFallbackAction", "ALLOW")
                .containsEntry("providerFinishReason", "stop")
                .doesNotContainKey("securityDecisionRawOutput");
        assertThat(PromptRuntimeTelemetrySupport.modelOutputTextKeys()).containsExactly(
                "securityDecisionRawOutput", "securityDecisionInitialRawOutput", "securityDecisionRetryRawOutput");
        assertThat(PromptRuntimeTelemetrySupport.modelOutputRecordKeys())
                .contains("securityDecisionInitialProposedAction", "securityDecisionOutputRetryAttempted",
                        "securityDecisionRetryAction", "securityDecisionRawOutput", "securityDecisionInitialRawOutput",
                        "securityDecisionRetryRawOutput", "providerFinishReason", "maxTokens", "providerReasoningEffort",
                        "providerResponseModel");
    }

    /**
     * A layer's output retries join the event's after those of the layers before it, in their order and each
     * naming its layer; a layer without a retry leaves them as they are. The list travels apart from the record keys
     * the forwarding mappers read (the keys the next layer clears), and no model call stage holds it.
     */
    @Test
    @DisplayName("A layers output retries join the events in their order")
    void aLayersOutputRetriesJoinTheEventsInTheirOrder() {
        Map<String, Object> metadata = new HashMap<>();

        PromptRuntimeTelemetrySupport.appendOutputRetries(metadata, "Layer1", List.of(Map.of("reason",
                "OUTPUT_TRUNCATED", "succeeded", false, "failureReason", "REASON_CODE_MISMATCH")));
        PromptRuntimeTelemetrySupport.appendOutputRetries(metadata, "Layer2", List.of());
        PromptRuntimeTelemetrySupport.appendOutputRetries(metadata, "Layer2", List.of(Map.of("reason",
                "REASON_CODE_MISMATCH", "succeeded", true)));

        assertThat(metadata.get(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES)).isEqualTo(List.of(
                Map.of("layer", "Layer1", "reason", "OUTPUT_TRUNCATED", "succeeded", false,
                        "failureReason", "REASON_CODE_MISMATCH"),
                Map.of("layer", "Layer2", "reason", "REASON_CODE_MISMATCH", "succeeded", true)));
        assertThat(PromptRuntimeTelemetrySupport.runtimeTelemetryKeys())
                .doesNotContain(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES);
        assertThat(PromptRuntimeTelemetrySupport.modelOutputRecordKeys())
                .doesNotContain(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES);
    }

    /**
     * The model calls of each layer join the event's in their order, each naming its layer, and add up to what the
     * decision took; what no call reported stays unknown, and a call without an answer still took its time.
     */
    @Test
    @DisplayName("The model calls of every layer join the event and add up")
    void theModelCallsOfEveryLayerJoinTheEventAndAddUp() {
        Map<String, Object> metadata = new HashMap<>();

        PromptRuntimeTelemetrySupport.appendModelCalls(metadata, "Layer1", PromptRuntimeTelemetrySupport.withModelCall(
                PromptRuntimeTelemetrySupport.withModelCall(null, 900L, 5L, 30_000L, 5_580, null, 89, false),
                400L, 5L, 30_000L, null, null, null, true));
        PromptRuntimeTelemetrySupport.appendModelCalls(metadata, "Layer2", List.of());
        PromptRuntimeTelemetrySupport.appendModelCalls(metadata, "Layer2", PromptRuntimeTelemetrySupport.withModelCall(
                null, 700L, 5L, 30_000L, 6_000L, null, 110L, false));

        Object calls = metadata.get(PromptRuntimeTelemetrySupport.MODEL_CALLS);
        assertThat(calls).asInstanceOf(InstanceOfAssertFactories.list(Map.class)).extracting(call -> call.get("layer"))
                .containsExactly("Layer1", "Layer1", "Layer2");
        assertThat(PromptRuntimeTelemetrySupport.modelCallTotals(calls)).isEqualTo(
                new PromptRuntimeTelemetrySupport.ModelCallTotals(3, 2_000L, 11_580L, null, 199L));
        assertThat(PromptRuntimeTelemetrySupport.modelCallTotals(null)).isEqualTo(
                new PromptRuntimeTelemetrySupport.ModelCallTotals(0, null, null, null, null));
        // The list is no key of the decision record; the forwarding mappers read those.
        assertThat(PromptRuntimeTelemetrySupport.runtimeTelemetryKeys())
                .doesNotContain(PromptRuntimeTelemetrySupport.MODEL_CALLS);
    }

    /** The completeness reasons travel with the decision. */
    @Test
    @DisplayName("The telemetry carries the completeness reasons")
    void theTelemetryCarriesTheCompletenessReasons() {
        Map<String, Object> telemetry = PromptRuntimeTelemetrySupport.extractRuntimeTelemetry(Map.of(
                "promptEvidenceCompleteness", "PARTIAL",
                "promptEvidenceCompletenessReasons", List.of("not-integrated: ClientSignals")));

        assertThat(telemetry).containsEntry("promptEvidenceCompletenessReasons", List.of("not-integrated: ClientSignals"));
    }

    /**
     * What a call sent for Anthropic thinking travels with the decision's telemetry and is kept with
     * the model output of each stage and the seal; a new run clears it.
     */
    @Test
    @DisplayName("The telemetry carries the thinking the call sent")
    void theTelemetryCarriesTheThinkingTheCallSent() {
        Map<String, Object> sent = new LinkedHashMap<>();
        sent.put("providerThinkingRequested", "OFF");
        sent.put("providerThinking", "DISABLED");
        sent.put("providerThinkingBudgetTokens", 2048);
        sent.put("providerThinkingSource", "LAYER_SETTING");
        sent.put("providerEffortRequested", "LOW");
        sent.put("providerThinkingAdjustment", List.of("NOT_EXPRESSIBLE_SPRING_AI_1_1"));
        sent.put("providerRejectedFields", List.of("thinking"));
        sent.put("providerMaxTokensSent", 2560);

        Map<String, Object> telemetry = PromptRuntimeTelemetrySupport.extractRuntimeTelemetry(sent);

        assertThat(telemetry).containsAllEntriesOf(sent);
        assertThat(PromptRuntimeTelemetrySupport.modelOutputRecordKeys()).containsAll(sent.keySet());
        assertThat(PromptRuntimeTelemetrySupport.clearableRuntimeTelemetryKeys()).containsAll(sent.keySet());
    }

    /**
     * Every decision records the model version the provider answered with, the reasoning effort sent and the
     * determinism settings; a new run clears them. The host's reasoning effort option is not cleared.
     */
    @Test
    @DisplayName("The telemetry carries the model version the reasoning effort and the determinism")
    void theTelemetryCarriesTheModelVersionTheReasoningEffortAndTheDeterminism() {
        Map<String, Object> telemetry = PromptRuntimeTelemetrySupport.extractRuntimeTelemetry(Map.of(
                "providerResponseModel", "gpt-6-luna-2026-09-30",
                "providerReasoningEffort", "low",
                "platformDeterminismTemperature", 0.0d,
                "platformDeterminismSeed", 1,
                "determinismNotApplied", List.of("temperature")));

        assertThat(telemetry)
                .containsEntry("providerResponseModel", "gpt-6-luna-2026-09-30")
                .containsEntry("providerReasoningEffort", "low")
                .containsEntry("platformDeterminismTemperature", 0.0d)
                .containsEntry("platformDeterminismSeed", 1)
                .containsEntry("determinismNotApplied", List.of("temperature"));
        assertThat(PromptRuntimeTelemetrySupport.clearableRuntimeTelemetryKeys())
                .contains("providerReasoningEffort", "platformDeterminismTemperature", "platformDeterminismSeed",
                        "determinismNotApplied")
                .doesNotContain("openAiReasoningEffort");
    }
}
