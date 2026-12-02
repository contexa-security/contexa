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
package io.contexa.contexacore.std.pipeline.step;

import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionCitationCheck;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionContext;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionRequest;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponse;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import io.contexa.contexacore.std.pipeline.PipelineConfiguration;
import io.contexa.contexacore.std.pipeline.PipelineExecutionContext;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionV1OutputInspector;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class PostprocessingStepTest {

    @Test
    @DisplayName("Execute copies prompt runtime telemetry into AI response metadata")
    void executeCopiesPromptRuntimeTelemetryIntoAiResponseMetadata() {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        context.addMetadata("promptVersion", "2026.03.27-e0.2");
        context.addMetadata("promptHash", "sha256:test-prompt");
        context.addMetadata("budgetProfile", "CORTEX_L1_STANDARD");
        context.addMetadata("promptEvidenceCompleteness", "SUFFICIENT");
        context.addMetadata("promptSectionSet", List.of("CURRENT_REQUEST", "SESSION_NARRATIVE"));
        context.addMetadata("omittedSections", List.of("RAG_CONTEXT"));
        context.addMetadata("promptOmissionCount", 1);
        context.addMetadata("promptTokenEstimator", "MODEL_AWARE_TOKEN_COUNTING_V1");
        context.addMetadata("estimatedSystemTokens", 120);
        context.addMetadata("estimatedUserTokens", 330);
        context.addMetadata("estimatedTotalTokens", 451);
        context.addMetadata("promptBudgetRemainingTokens", 1549);
        context.addMetadata("promptBudgetUtilizationRate", 0.2255d);
        context.addMetadata("promptBudgetExceeded", false);
        context.addMetadata("promptBudgetEnforcementMode", "OBSERVE_ONLY");
        context.addMetadata("promptCompressionApplied", false);

        Object result = step.execute(request, context).block();

        assertThat(result).isInstanceOf(SecurityDecisionResponse.class);
        SecurityDecisionResponse response = (SecurityDecisionResponse) result;
        assertThat(response.getMetadata("promptVersion", String.class)).isEqualTo("2026.03.27-e0.2");
        assertThat(response.getMetadata("promptHash", String.class)).isEqualTo("sha256:test-prompt");
        assertThat(response.getMetadata("budgetProfile", String.class)).isEqualTo("CORTEX_L1_STANDARD");
        assertThat(response.getMetadata("promptEvidenceCompleteness", String.class)).isEqualTo("SUFFICIENT");
        assertThat(response.getMetadata("promptOmissionCount", Integer.class)).isEqualTo(1);
        assertThat(response.getMetadata("promptSectionSet", List.class)).contains("CURRENT_REQUEST", "SESSION_NARRATIVE");
        assertThat(response.getMetadata("omittedSections", List.class)).contains("RAG_CONTEXT");
        assertThat(response.getMetadata("promptTokenEstimator", String.class)).isEqualTo("MODEL_AWARE_TOKEN_COUNTING_V1");
        assertThat(response.getMetadata("estimatedTotalTokens", Integer.class)).isEqualTo(451);
        assertThat(response.getMetadata("promptBudgetRemainingTokens", Integer.class)).isEqualTo(1549);
        assertThat(response.getMetadata("promptBudgetUtilizationRate", Double.class)).isEqualTo(0.2255d);
        assertThat(response.getMetadata("promptBudgetExceeded", Boolean.class)).isFalse();
        assertThat(response.getMetadata("promptBudgetEnforcementMode", String.class)).isEqualTo("OBSERVE_ONLY");
        assertThat(response.getMetadata("promptCompressionApplied", Boolean.class)).isFalse();
    }

    /** The raw answers reach the response with the record keys. */
    @Test
    @DisplayName("The raw answers reach the response")
    void theRawAnswersReachTheResponse() {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        context.addMetadata("securityDecisionRawOutput", "{\"action\":\"ALLOW\"}");
        context.addMetadata("securityDecisionOutputRetryReason", "PARSER_MALFORMED_JSON");

        Object result = step.execute(request, context).block();

        SecurityDecisionResponse response = (SecurityDecisionResponse) result;
        assertThat(response.getMetadata("securityDecisionRawOutput", String.class)).isEqualTo("{\"action\":\"ALLOW\"}");
        assertThat(response.getMetadata("securityDecisionOutputRetryReason", String.class)).isEqualTo("PARSER_MALFORMED_JSON");
    }

    /** The run's output retries reach the response in their order. */
    @Test
    @DisplayName("The output retries reach the response")
    void theOutputRetriesReachTheResponse() {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        List<Map<String, Object>> retries = List.of(Map.of("reason", "OUTPUT_TRUNCATED", "succeeded", false),
                Map.of("reason", "PARSER_ACTION_MISSING", "succeeded", true));
        context.addMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, retries);

        Object result = step.execute(request, context).block();

        SecurityDecisionResponse response = (SecurityDecisionResponse) result;
        assertThat(response.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class)).isEqualTo(retries);
    }

    /** The decision rule a v1.0 answer still broke after its retry reaches the response. */
    @Test
    @DisplayName("The rule the answer still broke reaches the response")
    void theRuleTheAnswerStillBrokeReachesTheResponse() {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        context.addMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, "REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH");

        SecurityDecisionResponse response = (SecurityDecisionResponse) step.execute(request, context).block();

        assertThat(response.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class))
                .isEqualTo("REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH");
    }

    /** What the response check found of the kept answer's reason codes reaches the response. */
    @Test
    @DisplayName("The citation check of the kept answer reaches the response")
    void theCitationCheckOfTheKeptAnswerReachesTheResponse() {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        SecurityDecisionCitationCheck check = SecurityDecisionCitationCheck.skipped(List.of());
        context.addMetadata(SecurityDecisionCitationCheck.METADATA_KEY, check);

        SecurityDecisionResponse response = (SecurityDecisionResponse) step.execute(request, context).block();

        assertThat(response.getMetadata(SecurityDecisionCitationCheck.METADATA_KEY, SecurityDecisionCitationCheck.class))
                .isSameAs(check);
    }

    /**
     * The model calls of the run reach the response, and the prompts drawn for the model call reach
     * it only for a request that asks to keep them (a replay): a decision's response carries no prompt text.
     */
    @Test
    @DisplayName("The model calls reach the response and the drawn prompts only when the request asks")
    void theModelCallsReachTheResponseAndTheDrawnPromptsOnlyWhenTheRequestAsks() {
        List<Object> calls = PromptRuntimeTelemetrySupport.withModelCall(null, 7_000L, 120L, 90_000L, false);

        SecurityDecisionResponse replayed = respond(calls, true);
        SecurityDecisionResponse decided = respond(calls, false);

        assertThat(calls).isEqualTo(List.of(Map.of("callMs", 7_000L, "gateWaitMs", 120L, "timeoutMs", 90_000L,
                "failed", false)));
        assertThat(replayed.getMetadata(PromptRuntimeTelemetrySupport.MODEL_CALLS, List.class)).isEqualTo(calls);
        assertThat(replayed.getMetadata(PromptRuntimeTelemetrySupport.DRAWN_SYSTEM_PROMPT, String.class))
                .isEqualTo("SYSTEM AS DRAWN");
        assertThat(replayed.getMetadata(PromptRuntimeTelemetrySupport.DRAWN_USER_PROMPT, String.class))
                .isEqualTo("USER AS DRAWN");
        assertThat(decided.getMetadata(PromptRuntimeTelemetrySupport.MODEL_CALLS, List.class)).isEqualTo(calls);
        assertThat(decided.getAllMetadata()).doesNotContainKeys(PromptRuntimeTelemetrySupport.DRAWN_SYSTEM_PROMPT,
                PromptRuntimeTelemetrySupport.DRAWN_USER_PROMPT);
    }

    private static SecurityDecisionResponse respond(List<Object> calls, boolean keepDrawnPrompts) {
        PostprocessingStep step = new PostprocessingStep(Optional.empty());
        SecurityDecisionRequest request = new SecurityDecisionRequest(
                new SecurityDecisionContext(null, null, null, List.of()));
        if (keepDrawnPrompts) {
            request.withParameter(PromptRuntimeTelemetrySupport.KEEP_DRAWN_PROMPTS, Boolean.TRUE);
        }
        PipelineExecutionContext context = new PipelineExecutionContext(request.getRequestId());
        SecurityDecisionResponse parsedResponse = new SecurityDecisionResponse();
        parsedResponse.setAction("ALLOW");
        context.addStepResult(PipelineConfiguration.PipelineStep.RESPONSE_PARSING, parsedResponse);
        context.addStepResult(PipelineConfiguration.PipelineStep.PROMPT_GENERATION, new PromptGenerationResult(null,
                "SYSTEM AS DRAWN", "USER AS DRAWN", Map.of(), null));
        context.addMetadata("targetResponseType", SecurityDecisionResponse.class);
        context.addMetadata(PromptRuntimeTelemetrySupport.MODEL_CALLS, calls);
        return (SecurityDecisionResponse) step.execute(request, context).block();
    }
}
