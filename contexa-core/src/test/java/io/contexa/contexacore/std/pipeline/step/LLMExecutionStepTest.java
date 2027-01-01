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

import io.contexa.contexacommon.domain.DiagnosisType;
import io.contexa.contexacommon.domain.TemplateType;
import io.contexa.contexacommon.domain.context.DomainContext;
import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacore.std.components.prompt.ObservedPromptTokenUsageRegistry;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponse;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponseLite;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptCompressionLedger;
import io.contexa.contexacore.std.components.prompt.PromptEvidenceCompleteness;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceSupport;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.LLMOperations;
import io.contexa.contexacore.std.llm.config.LLMClient;
import io.contexa.contexacore.std.pipeline.PipelineConfiguration;
import io.contexa.contexacore.std.pipeline.PipelineExecutionContext;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionRawOutputContractInspector;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionV1OutputInspector;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionV21OutputInspector;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.retry.TransientAiException;
import reactor.core.Exceptions;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.messages.Message;
import org.springframework.ai.chat.messages.UserMessage;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.decision.DecisionFact;
import io.contexa.contexacore.autonomous.context.decision.DecisionFacts;
import io.contexa.contexacore.autonomous.context.decision.MinimumActionRules;
import io.contexa.contexacore.autonomous.context.decision.PolicyReason;
import io.contexa.contexacore.autonomous.context.decision.PolicySatisfaction;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionContext;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptSections;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionRequest;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionAnswerChecks;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionFactChecks;
import java.util.LinkedHashMap;
import org.springframework.ai.chat.prompt.Prompt;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;

class LLMExecutionStepTest {

    @Test
    @DisplayName("Execute should build execution context with canonical runtime selection options")
    void executeShouldBuildExecutionContextWithCanonicalRuntimeSelectionOptions() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-runtime-selection");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));

        TestContext domainContext = new TestContext();
        domainContext.setUserId("user-1");
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("requestedModelId", "qwen3:8b");
        request.withParameter("temperature", 0.0d);
        request.withParameter("topP", 0.2d);
        request.withParameter("seed", 7);
        request.withParameter("maxTokens", 96);
        request.withParameter("openAiReasoningEffort", "minimal");
        request.withParameter("openAiVerbosity", "low");
        request.withParameter("disableRetries", true);
        request.withParameter("disableOllamaThinking", true);
        request.withParameter("decisionBoundaryMode", "RUNTIME_MODEL_SELECTION");

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("raw-response");
        assertThat(llmClient.lastExecutionContext).isNotNull();
        assertThat(llmClient.lastExecutionContext.getPreferredModel()).isEqualTo("qwen3:8b");
        assertThat(llmClient.lastExecutionContext.getTemperature()).isEqualTo(0.0d);
        assertThat(llmClient.lastExecutionContext.getTopP()).isEqualTo(0.2d);
        assertThat(llmClient.lastExecutionContext.getSeed()).isEqualTo(7);
        assertThat(llmClient.lastExecutionContext.getMaxTokens()).isEqualTo(96);
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("requestedModelId", "qwen3:8b")
                .containsEntry("preferredModel", "qwen3:8b")
                .containsEntry("runtimeModelId", "qwen3:8b")
                .containsEntry("requestedModelSourceKey", "requestedModelId")
                .containsEntry("temperature", 0.0d)
                .containsEntry("topP", 0.2d)
                .containsEntry("seed", 7)
                .containsEntry("maxTokens", 96)
                .containsEntry("disableRetries", true)
                .containsEntry("disableOllamaThinking", true)
                .containsEntry("decisionBoundaryMode", "RUNTIME_MODEL_SELECTION");
        assertThat(context.getMetadata("requestedModelId", String.class)).isEqualTo("qwen3:8b");
        assertThat(context.getMetadata("temperature", Double.class)).isEqualTo(0.0d);
        assertThat(context.getMetadata("topP", Double.class)).isEqualTo(0.2d);
        assertThat(context.getMetadata("seed", Integer.class)).isEqualTo(7);
        assertThat(context.getMetadata("maxTokens", Integer.class)).isEqualTo(96);
        assertThat(context.getMetadata("disableRetries", Boolean.class)).isTrue();
        assertThat(context.getMetadata("disableOllamaThinking", Boolean.class)).isTrue();
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(llmClient.entityExecutions).isZero();
    }

    @Test
    @DisplayName("Execute should send prompt generation result prompt object to LLM client without rebuilding it")
    void executeShouldSendPromptGenerationResultPromptObjectToLlmClientWithoutRebuildingIt() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-raw-identity-to-llm");
        String rawSystemPrompt = "RAW SYSTEM PROMPT";
        String rawUserPrompt = "=== CURRENT REQUEST AND EVENT ===\nTenantId: demo\nRequestPath: /admin/api/enterprise/verification/runtime/probe/normal/resource-001";
        Prompt finalPrompt = new Prompt(rawSystemPrompt + "\n" + rawUserPrompt);
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(
                        finalPrompt,
                        rawSystemPrompt,
                        rawUserPrompt,
                        rawSystemPrompt,
                        rawUserPrompt,
                        Map.of("promptTransformationMode", "IDENTITY", "promptRawTruthParity", true),
                        null));

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("raw-response");
        assertThat(llmClient.lastExecutionContext).isNotNull();
        assertThat(llmClient.lastExecutionContext.getPrompt()).isSameAs(finalPrompt);
        assertThat(llmClient.lastExecutionContext.getPrompt().getContents()).contains(rawSystemPrompt);
        assertThat(llmClient.lastExecutionContext.getPrompt().getContents()).contains(rawUserPrompt);
    }

    @Test
    @DisplayName("Execute should use raw guarded execution for security decision targets")
    void executeShouldUseRawGuardedExecutionForSecurityDecisionTargets() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Verified identity and scope support the request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-decision-raw");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);

        TestContext domainContext = new TestContext();
        domainContext.setUserId("user-1");
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("requestedModelId", "qwen3:8b");
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(context.getMetadata("structuredOutputComplete", Boolean.class)).isFalse();
        assertThat(context.getMetadata("structuredOutputPolicy", String.class)).isEqualTo(StructuredOutputPolicy.RAW_FORBIDDEN.name());
        assertThat(context.getMetadata("structuredOutputMode", String.class)).isEqualTo("SECURITY_DECISION_RAW_GUARDED");
        assertThat(context.getMetadata("entityExecutionAttempted", Boolean.class)).isFalse();
        assertThat(context.getMetadata("entityExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("rawExecutionAttempted", Boolean.class)).isTrue();
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isTrue();
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(llmClient.entityExecutions).isZero();
        assertThat(llmClient.lastExecutionContext.getAdvisors()).isEmpty();
    }

    @Test
    @DisplayName("Security decision should retry actual raw pipeline when action is missing")
    void securityDecisionShouldRetryActualRawPipelineWhenActionIsMissing() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-parser-retry", USER_PROMPT);
        Object response = step.execute(securityRequest(), context).block();
        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.rawExecutions).isEqualTo(2);
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionInitialParseFailureCategory", String.class))
                .isEqualTo("ACTION_MISSING");
        assertThat(context.getMetadata("securityDecisionInitialFallbackAction", String.class))
                .isEqualTo("CHALLENGE");
    }

    /** A CHALLENGE where the conclusions ask for the low risk boundary's ALLOW is asked again, naming it. */
    @Test
    @DisplayName("Security decision should retry actual raw pipeline on low risk boundary challenge")
    void securityDecisionShouldRetryActualRawPipelineOnLowRiskBoundaryChallenge() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        llmClient.secondRawResponse = answer("ALLOW", "Authorization and the usual read support access.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-semantic-retry", USER_PROMPT);
        Object response = step.execute(requestOn(usualRead("NORMAL")), context).block();
        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.rawExecutions).isEqualTo(2);
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionInitialSemanticViolation", String.class))
                .isEqualTo("REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH");
        assertThat(context.getMetadata("securityDecisionInitialProposedAction", String.class))
                .isEqualTo("CHALLENGE");
    }

    /** A BLOCK the conclusions give no decisive evidence for is asked again, naming the boundary. */
    @Test
    @DisplayName("Security decision should retry block without decisive evidence")
    void securityDecisionShouldRetryBlockWithoutDecisiveEvidence() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("BLOCK", "Weak MFA and provisional baseline justify blocking.");
        llmClient.secondRawResponse = answer("ALLOW", "Authorization and the usual read support access.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-low-risk-boundary-retry", USER_PROMPT);

        Object response = step.execute(requestOn(usualRead("NORMAL")), context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.rawExecutions).isEqualTo(2);
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionInitialSemanticViolation", String.class))
                .isEqualTo("BLOCK_WITHOUT_DECISIVE_EVIDENCE");
        assertThat(context.getMetadata("securityDecisionInitialProposedAction", String.class))
                .isEqualTo("BLOCK");
    }

    /**
     * A version without the decision rules leaves a BLOCK that rests on an adverse fact to the model: it is kept at once
     * with the finding for a person's review. A version that draws the rules asks again as it told the model of them.
     */
    @Test
    @DisplayName("Security decision should keep a block that rests on an unmet policy without asking again")
    void securityDecisionShouldKeepABlockThatRestsOnAnUnmetPolicyWithoutAskingAgain() {
        CanonicalSecurityContext unmet = statedContext("SENSITIVE", "READ", policy(false));
        RecordingLlmClient llmClient = blockThenAllow();
        PipelineExecutionContext context = securityDecisionContext("exec-security-block-unmet-policy", POLICY_USER_PROMPT);

        Object response = new LLMExecutionStep(llmClient).execute(requestOn(unmet), context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isNull();
        assertThat(context.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class))
                .isEqualTo("BLOCK_WITHOUT_DECISIVE_EVIDENCE");
        assertThat(context.getMetadata(SecurityDecisionV21OutputInspector.UNRESOLVED_FINDINGS, String.class))
                .isEqualTo("BLOCK_WITHOUT_DECISIVE_EVIDENCE");

        RecordingLlmClient rulesClient = blockThenAllow();
        PipelineExecutionContext rulesContext = securityDecisionContext("exec-security-block-unmet-policy-rules",
                POLICY_USER_PROMPT);
        new LLMExecutionStep(rulesClient).execute(withDecisionRules(requestOn(unmet)), rulesContext).block();
        assertThat(rulesClient.rawExecutions).isEqualTo(2);
        assertThat(rulesContext.getMetadata("securityDecisionOutputRetryReason", String.class))
                .isEqualTo("BLOCK_WITHOUT_DECISIVE_EVIDENCE");
    }

    /** Work the conclusions find covered: a CHALLENGE is kept with the finding, a BLOCK is asked again first. */
    @Test
    @DisplayName("Security decision should record covered work the model stops")
    void securityDecisionShouldRecordCoveredWorkTheModelStops() {
        CanonicalSecurityContext covered = statedContext("SENSITIVE", "READ", policy(true));
        RecordingLlmClient challenge = new RecordingLlmClient();
        challenge.rawResponse = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        PipelineExecutionContext challenged = securityDecisionContext("exec-security-covered-challenge", POLICY_USER_PROMPT);
        new LLMExecutionStep(challenge).execute(requestOn(covered), challenged).block();
        assertThat(challenge.rawExecutions).isEqualTo(1);
        assertThat(challenged.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class))
                .isEqualTo("REQUIRED_COVERED_WORK_BOUNDARY_ACTION_MISMATCH");

        RecordingLlmClient corrected = blockThenAllow();
        PipelineExecutionContext allowed = securityDecisionContext("exec-security-covered-block", POLICY_USER_PROMPT);
        Object response = new LLMExecutionStep(corrected).execute(requestOn(covered), allowed).block();
        assertThat(response).isEqualTo(corrected.secondRawResponse);
        assertThat(corrected.rawExecutions).isEqualTo(2);
        assertThat(allowed.getMetadata("securityDecisionOutputRetryReason", String.class))
                .isEqualTo("BLOCK_WITHOUT_DECISIVE_EVIDENCE");
        assertThat(allowed.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class)).isNull();

        RecordingLlmClient persistent = blockThenAllow();
        persistent.secondRawResponse = persistent.rawResponse;
        PipelineExecutionContext blocked = securityDecisionContext("exec-security-covered-block-kept", POLICY_USER_PROMPT);
        new LLMExecutionStep(persistent).execute(requestOn(covered), blocked).block();
        assertThat(blocked.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class))
                .isEqualTo("REQUIRED_COVERED_WORK_BOUNDARY_ACTION_MISMATCH");
    }

    private static RecordingLlmClient blockThenAllow() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("BLOCK", "No record covers this sensitive document.");
        llmClient.secondRawResponse = answer("ALLOW", "Authorization and the usual read support access.");
        return llmClient;
    }

    private static PolicySatisfaction policy(boolean satisfied) {
        return new PolicySatisfaction(satisfied, null, List.of(), null, List.of("DOC_APPROVAL"));
    }

    /** A CHALLENGE no boundary of the conclusions turns (a SENSITIVE resource is no low risk) is kept at once. */
    @Test
    @DisplayName("Security decision should not retry legitimate verification challenge")
    void securityDecisionShouldNotRetryLegitimateVerificationChallenge() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        llmClient.secondRawResponse = answer("ALLOW", "Unexpected second response.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-legitimate-challenge",
                SENSITIVE_USER_PROMPT);
        Object response = step.execute(requestOn(usualRead("SENSITIVE")), context).block();
        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isNull();
    }

    /**
     * In a version with the decision rules a boundary the answer still breaks after the retry fails the
     * retry and replaces the answer, recorded as a validation failure of the response contract.
     */
    @Test
    @DisplayName("Security decision should fail the retry audit when contradiction persists")
    void securityDecisionShouldFailTheRetryAuditWhenContradictionPersists() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        llmClient.secondRawResponse = answer("CHALLENGE", "Fresh verification required for this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-persistent-contradiction",
                USER_PROMPT);
        Object response = step.execute(withDecisionRules(requestOn(usualRead("NORMAL"))), context).block();
        assertThat(response).isEqualTo("");
        assertThat(llmClient.rawExecutions).isEqualTo(2);
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionOutputRetryFailureReason", String.class))
                .isEqualTo("REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH");
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("VALIDATION_FAILED");
        assertThat(context.getMetadata("structuredOutputFailureCategory", String.class)).isEqualTo("VALIDATION_FAILED");
    }

    /**
     * Carried over from v19: a reason that rests on past records of the same target while the prompt draws none is asked
     * again with its name. Left after the retry it is no decision rule, so the answer stays as the model gave it and the
     * finding is recorded, also in a version with the decision rules.
     */
    @Test
    @DisplayName("A past record claim left after the retry is kept with its finding")
    void aPastRecordClaimLeftAfterTheRetryIsKeptWithItsFinding() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        String ragClaim = answer("ALLOW", "Authorization allows access, and authorized RAG is relevant to the same resource.");
        llmClient.rawResponse = ragClaim;
        llmClient.secondRawResponse = ragClaim;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-security-rag-claim-persists", USER_PROMPT);

        Object response = step.execute(withDecisionRules(requestOn(usualRead("NORMAL"))), context).block();

        assertThat(response).isEqualTo(ragClaim);
        assertThat(llmClient.rawExecutions).isEqualTo(2);
        assertThat(llmClient.executionContexts.get(1).getPrompt().getInstructions()).last()
                .satisfies(message -> assertThat(message.getText()).contains(SecurityDecisionFactChecks.FALSE_PAST_RECORD_CLAIM));
        assertThat(context.getMetadata("securityDecisionOutputRetryFailureReason", String.class))
                .isEqualTo(SecurityDecisionFactChecks.FALSE_PAST_RECORD_CLAIM);
        assertThat(context.getMetadata(SecurityDecisionV21OutputInspector.UNRESOLVED_FINDINGS, String.class))
                .isEqualTo(SecurityDecisionFactChecks.FALSE_PAST_RECORD_CLAIM);
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isTrue();
        assertThat(context.getMetadata(SecurityDecisionRawOutputContractInspector.CONTRACT_FALLBACK_ACTION, String.class))
                .isNull();
        assertThat(context.getMetadata(SecurityDecisionV1OutputInspector.V1_RULE_BREACH, String.class)).isNull();
    }

    /** A retry tells the model what was wrong: its previous answer and the violation follow the same prompt. */
    @Test
    @DisplayName("A retry tells the model what was wrong")
    void aRetryTellsTheModelWhatWasWrong() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w45-feedback",
                USER_PROMPT);

        Object response = step.execute(securityRequest(), context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        List<Message> first = llmClient.executionContexts.get(0).getPrompt().getInstructions();
        List<Message> retry = llmClient.executionContexts.get(1).getPrompt().getInstructions();
        assertThat(retry).hasSize(first.size() + 2);
        assertThat(retry.subList(0, first.size())).isEqualTo(first);
        assertThat(retry.get(first.size())).isInstanceOf(AssistantMessage.class);
        assertThat(retry.get(first.size()).getText()).isEqualTo(llmClient.rawResponse);
        assertThat(retry.get(first.size() + 1)).isInstanceOf(UserMessage.class);
        assertThat(retry.get(first.size() + 1).getText()).contains("PARSER_ACTION_MISSING");
    }

    /** An answer cut at the output limit is asked again once, with the same prompt and twice the limit. */
    @Test
    @DisplayName("A truncated answer is asked again with twice the output limit")
    void aTruncatedAnswerIsAskedAgainWithTwiceTheOutputLimit() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = "{\"action\":\"AL";
        llmClient.firstFinishReason = "length";
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w45-length", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.executionContexts.get(0).getMaxTokens()).isEqualTo(256);
        assertThat(llmClient.executionContexts.get(1).getMaxTokens()).isEqualTo(512);
        assertThat(llmClient.executionContexts.get(1).getPrompt().getInstructions())
                .isEqualTo(llmClient.executionContexts.get(0).getPrompt().getInstructions());
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class)).isEqualTo("OUTPUT_TRUNCATED");
    }

    /**
     * A reasoning model can spend the whole output limit reasoning; the provider then ends at the limit
     * with no text, which the orchestrator fails as an empty answer. That answer is cut too: it is asked again once,
     * with the same prompt and twice the limit.
     */
    @Test
    @DisplayName("An answer cut at the output limit before any text is asked again with twice the output limit")
    void anAnswerCutAtTheOutputLimitBeforeAnyTextIsAskedAgainWithTwiceTheOutputLimit() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.firstFinishReason = "length";
        llmClient.firstRawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-nout2");
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout2-length", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.executionContexts).hasSize(2);
        assertThat(llmClient.executionContexts.get(0).getMaxTokens()).isEqualTo(256);
        assertThat(llmClient.executionContexts.get(1).getMaxTokens()).isEqualTo(512);
        assertThat(llmClient.executionContexts.get(1).getPrompt().getInstructions())
                .isEqualTo(llmClient.executionContexts.get(0).getPrompt().getInstructions());
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class)).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isTrue();
    }

    /** The call again is the one retry; cut before any text again, it fails as an empty answer does. */
    @Test
    @DisplayName("An answer cut before any text twice is asked again once")
    void anAnswerCutBeforeAnyTextTwiceIsAskedAgainOnce() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.firstFinishReason = "length";
        llmClient.rawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-nout2-twice");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout2-twice", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(llmClient.executionContexts).hasSize(2);
        assertThat(llmClient.executionContexts.get(1).getMaxTokens()).isEqualTo(512);
        assertThat(response).isEqualTo("");
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isFalse();
    }

    /** As before: an empty answer the provider did not cut at the output limit fails at once, not asked again. */
    @Test
    @DisplayName("An empty answer not cut at the output limit is not asked again")
    void anEmptyAnswerNotCutAtTheOutputLimitIsNotAskedAgain() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.firstFinishReason = "stop";
        llmClient.firstRawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-stop");
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout2-stop", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(llmClient.executionContexts).hasSize(1);
        assertThat(response).isEqualTo("");
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isNull();
    }

    /**
     * Every output retry is kept in the order it was asked, with why it was asked and whether its answer kept
     * the contract; the single retry fields keep the last one. An answer cut before any text is asked again with twice
     * the limit, and an answer that then breaks a rule is that retry failed on the rule, here a
     * boundary a version with the decision rules replaces.
     */
    @Test
    @DisplayName("A truncated retry whose answer breaks a rule is kept with its reason and the rule")
    void aTruncatedRetryWhoseAnswerBreaksARuleIsKeptWithItsReasonAndTheRule() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.firstFinishReason = "length";
        llmClient.firstRawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-nout3");
        llmClient.secondRawResponse = answer("CHALLENGE", "Fresh verification required for this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout3-truncated", USER_PROMPT);
        SecurityDecisionRequest request = withDecisionRules(requestOn(usualRead("NORMAL")));
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("");
        assertThat(llmClient.executionContexts).hasSize(2);
        assertThat(context.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class)).isEqualTo(List.of(
                Map.of("reason", "OUTPUT_TRUNCATED", "succeeded", false,
                        "failureReason", "REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH")));
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class)).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionOutputRetryFailureReason", String.class))
                .isEqualTo("REQUIRED_LOW_RISK_BOUNDARY_ACTION_MISMATCH");
    }

    /** A corrective retry whose answer keeps the contract is kept as succeeded, naming no rule. */
    @Test
    @DisplayName("A corrective retry that succeeds is kept with its reason")
    void aCorrectiveRetryThatSucceedsIsKeptWithItsReason() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        llmClient.secondRawResponse = ALLOW_ANSWER;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout3-corrective", USER_PROMPT);

        Object response = step.execute(securityRequest(), context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(context.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class))
                .isEqualTo(List.of(Map.of("reason", "PARSER_ACTION_MISSING", "succeeded", true)));
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class))
                .isEqualTo("PARSER_ACTION_MISSING");
    }

    /** A retry whose call fails is kept once, as failed and naming no rule. */
    @Test
    @DisplayName("A retry whose call fails is kept once as failed")
    void aRetryWhoseCallFailsIsKeptOnceAsFailed() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.firstFinishReason = "length";
        llmClient.rawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-nout3-twice");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-nout3-twice", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("");
        assertThat(llmClient.executionContexts).hasSize(2);
        assertThat(context.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class))
                .isEqualTo(List.of(Map.of("reason", "OUTPUT_TRUNCATED", "succeeded", false)));
        assertThat(context.getMetadata("securityDecisionOutputRetrySucceeded", Boolean.class)).isFalse();
    }

    /** An answer the check asks again: it gives no reason code. */
    private static final String REJECTED = "{\"action\":\"CHALLENGE\",\"riskScore\":0.4,\"hypothesis\":\"H1\","
            + "\"reasonCodes\":[],\"reason\":\"MFA is not verified.\"}";
    /** The answer after the retry, which the decision keeps as the model gave it, its findings recorded. */
    private static final String KEPT = "{\"action\":\"ALLOW\",\"riskScore\":0.1,\"hypothesis\":\"H1\","
            + "\"reasonCodes\":[],\"reason\":\"The read is as usual.\"}";

    /**
     * A corrective retry goes out with the first call's output limit and a longer prompt (the first
     * answer and what was wrong follow it), so the model can spend the whole limit thinking and the provider ends at the
     * limit before any text. That retry is asked again once with twice the limit, as a cut first answer is, and the
     * decision is read from that answer. Through the orchestrator, so the thinking-only answer fails as
     * it does in production.
     */
    @Test
    @DisplayName("A corrective retry cut before any text is asked again with twice the output limit")
    void aCorrectiveRetryCutBeforeAnyTextIsAskedAgainWithTwiceTheOutputLimit() {
        ScriptedChatModel model = new ScriptedChatModel(ScriptedChatModel.answer(REJECTED, "end_turn"),
                ScriptedChatModel.thinkingOnly("max_tokens"), ScriptedChatModel.answer(KEPT, "end_turn"));
        PipelineExecutionContext context = v1Context("exec-qf50-v1", USER_PROMPT);
        SecurityDecisionRequest request = v1Request();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);

        Object response = new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(model.maxTokens()).as("output limits of the model calls; failure category %s",
                context.getMetadata("structuredOutputFailureCategory", String.class)).containsExactly(2048, 2048, 4096);
        List<Integer> messages = model.messageCounts();
        assertThat(messages.get(1)).as("the corrective prompt").isEqualTo(messages.get(0) + 2);
        assertThat(messages.get(2)).as("the corrective prompt again").isEqualTo(messages.get(1));
        assertThat(response).isEqualTo(KEPT);
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class))
                .isEqualTo(SecurityDecisionAnswerChecks.REASON_CODES_MISSING);
        assertThat(context.getMetadata("securityDecisionOutputRetryFailureReason", String.class))
                .isEqualTo(SecurityDecisionAnswerChecks.REASON_CODES_MISSING);
        assertThat(context.getMetadata(SecurityDecisionV21OutputInspector.UNRESOLVED_FINDINGS, String.class))
                .isEqualTo(SecurityDecisionAnswerChecks.REASON_CODES_MISSING);
        assertThat(context.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class))
                .as("one retry, as the seal's integrity check reads a model call stage")
                .isEqualTo(List.of(Map.of("reason", SecurityDecisionAnswerChecks.REASON_CODES_MISSING,
                        "succeeded", false, "failureReason", SecurityDecisionAnswerChecks.REASON_CODES_MISSING)));
    }

    /**
     * The corrective retry asked again with twice the limit is the last call. Cut before any text
     * again, it fails as the doubled retry does, without a fourth call, and the failure is named by why the provider
     * ended, as the orchestrator names it, not as an unavailable model.
     */
    @Test
    @DisplayName("A corrective retry cut before any text twice fails as output truncated")
    void aCorrectiveRetryCutBeforeAnyTextTwiceFailsAsOutputTruncated() {
        ScriptedChatModel model = new ScriptedChatModel(ScriptedChatModel.answer(REJECTED, "end_turn"),
                ScriptedChatModel.thinkingOnly("max_tokens"), ScriptedChatModel.thinkingOnly("max_tokens"));
        PipelineExecutionContext context = v1Context("exec-qf50-v1-twice", USER_PROMPT);
        SecurityDecisionRequest request = v1Request();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);

        Object response = new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(model.maxTokens()).as("output limits of the model calls; failure category %s",
                context.getMetadata("structuredOutputFailureCategory", String.class)).containsExactly(2048, 2048, 4096);
        assertThat(response).isEqualTo("");
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("structuredOutputFailureCategory", String.class)).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class))
                .isEqualTo("OUTPUT_TRUNCATED");
        assertThat(context.getMetadata("securityDecisionRawExecutionFailureMessage", String.class))
                .startsWith("LLM response is null or empty");
        assertThat(context.getMetadata(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES, List.class))
                .isEqualTo(List.of(Map.of("reason", SecurityDecisionAnswerChecks.REASON_CODES_MISSING,
                        "succeeded", false)));
    }

    /**
     * The corrective retry asked again is the same corrective prompt with twice the limit, under the
     * model call limit every call of the decision has.
     */
    @Test
    @DisplayName("A corrective retry asked again keeps its prompt and the call limit")
    void aCorrectiveRetryAskedAgainKeepsItsPromptAndTheCallLimit() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        llmClient.finishReasons.put(2, "max_tokens");
        llmClient.rawErrors.put(2, new IllegalStateException("LLM response is null or empty - RequestId: exec-qf50"));
        llmClient.secondRawResponse = ALLOW_ANSWER;
        PipelineExecutionContext context = securityDecisionContext("exec-qf50-call-limit",
                USER_PROMPT);
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 256);
        request.withParameter("platformSecurityDecisionCallTimeoutMs", 1500L);

        Object response = new LLMExecutionStep(llmClient).execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.executionContexts).extracting(ExecutionContext::getMaxTokens).containsExactly(256, 256, 512);
        assertThat(llmClient.executionContexts.get(2).getPrompt().getInstructions())
                .isEqualTo(llmClient.executionContexts.get(1).getPrompt().getInstructions());
        assertThat(llmClient.executionContexts).allSatisfy(call ->
                assertThat(call.getMetadata()).containsEntry(ExecutionContext.CALL_TIMEOUT_MS, 1500L));
    }

    /**
     * Every other retry stays as it was: an empty corrective answer the provider did not end at the output limit
     * is not asked again, and a corrective answer cut with text is read as the retry's answer (here it breaks the
     * contract, which its structured category names ahead of the output limit).
     */
    @Test
    @DisplayName("A corrective retry is asked again only when cut before any text")
    void aCorrectiveRetryIsAskedAgainOnlyWhenCutBeforeAnyText() {
        RecordingLlmClient empty = new RecordingLlmClient();
        empty.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        empty.finishReasons.put(2, "end_turn");
        empty.rawErrors.put(2, new IllegalStateException("LLM response is null or empty - RequestId: exec-qf50-empty"));
        PipelineExecutionContext emptyContext = securityDecisionContext("exec-qf50-empty",
                USER_PROMPT);
        RecordingLlmClient cutWithText = new RecordingLlmClient();
        cutWithText.rawResponse = "{\"reasoning\":\"Authorization allows this request.\"}";
        cutWithText.finishReasons.put(2, "max_tokens");
        cutWithText.rawResponses.put(2, "{\"action\":\"AL");
        PipelineExecutionContext cutContext = securityDecisionContext("exec-qf50-cut-with-text",
                USER_PROMPT);

        Object emptyResponse = new LLMExecutionStep(empty).execute(securityRequest(), emptyContext).block();
        Object cutResponse = new LLMExecutionStep(cutWithText).execute(securityRequest(), cutContext).block();

        assertThat(empty.executionContexts).hasSize(2);
        assertThat(emptyResponse).isEqualTo("");
        assertThat(emptyContext.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("MODEL_UNAVAILABLE");
        assertThat(cutWithText.executionContexts).hasSize(2);
        assertThat(cutResponse).isEqualTo("");
        assertThat(cutContext.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("VALIDATION_FAILED");
    }

    /**
     * A raw execution failure is named by the model call it belongs to. A doubled retry the provider
     * ended at the output limit before any text again is OUTPUT_TRUNCATED, as the orchestrator names it; a provider
     * outage on the retry of an answer cut at the limit is a model outage (the first call's finish reason does not name
     * it); a timeout stays a timeout whatever the call's finish reason.
     */
    @Test
    @DisplayName("A raw execution failure is named by the call it belongs to")
    void aRawExecutionFailureIsNamedByTheCallItBelongsTo() {
        RecordingLlmClient truncated = new RecordingLlmClient();
        truncated.finishReasons.put(1, "max_tokens");
        truncated.finishReasons.put(2, "max_tokens");
        truncated.rawError = new IllegalStateException("LLM response is null or empty - RequestId: exec-qf50-c");
        PipelineExecutionContext truncatedContext = securityDecisionContext("exec-qf50-c", "AuthorizationEffect: ALLOW");
        RecordingLlmClient outage = new RecordingLlmClient();
        outage.rawResponse = "{\"action\":\"AL";
        outage.firstFinishReason = "length";
        outage.rawErrors.put(2, new IllegalStateException("connection refused"));
        PipelineExecutionContext outageContext = securityDecisionContext("exec-qf50-outage", "AuthorizationEffect: ALLOW");
        RecordingLlmClient timeout = new RecordingLlmClient();
        timeout.rawResponse = "{\"action\":\"AL";
        timeout.firstFinishReason = "length";
        timeout.finishReasons.put(2, "max_tokens");
        timeout.rawErrors.put(2, new RuntimeException(new TimeoutException("provider timeout")));
        PipelineExecutionContext timeoutContext = securityDecisionContext("exec-qf50-timeout", "AuthorizationEffect: ALLOW");

        new LLMExecutionStep(truncated).execute(securityRequest(), truncatedContext).block();
        new LLMExecutionStep(outage).execute(securityRequest(), outageContext).block();
        new LLMExecutionStep(timeout).execute(securityRequest(), timeoutContext).block();

        assertThat(truncated.executionContexts).hasSize(2);
        assertThat(truncatedContext.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("OUTPUT_TRUNCATED");
        assertThat(truncatedContext.getMetadata("securityDecisionParseFailureCategory", String.class))
                .isEqualTo("OUTPUT_TRUNCATED");
        assertThat(outageContext.getMetadata("providerFinishReason", String.class)).as("the first call's")
                .isEqualTo("length");
        assertThat(outageContext.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("MODEL_UNAVAILABLE");
        assertThat(timeoutContext.getMetadata("structuredOutputFailureCategory", String.class)).isEqualTo("TIMEOUT");
    }

    /**
     * An answer the provider ended in its thinking at the output limit is asked again with twice the
     * answer limit plus the same thinking allowance (the allowance is not doubled), as Claude Haiku 5.5 thinks by default.
     */
    @Test
    @DisplayName("An answer cut in its thinking is asked again with twice the answer limit and the same allowance")
    void anAnswerCutInItsThinkingIsAskedAgainWithTwiceTheAnswerLimitAndTheSameAllowance() {
        ScriptedChatModel model = ScriptedChatModel.claude("claude-haiku-5-5", ScriptedChatModel.thinkingOnly("max_tokens"),
                ScriptedChatModel.answer(ALLOW_ANSWER, "end_turn"));
        PipelineExecutionContext context = securityDecisionContext("exec-t6-allowance", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);
        request.withParameter("platformAnthropicThinking", "PROVIDER_DEFAULT");
        request.withParameter("platformAnthropicThinkingAllowanceTokens", 512);

        Object response = new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(model.maxTokens()).containsExactly(2560, 4608);
        assertThat(response).isEqualTo(ALLOW_ANSWER);
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class)).isEqualTo("OUTPUT_TRUNCATED");
        assertThat(context.getMetadata("providerMaxTokensSent", Integer.class)).isEqualTo(4608);
        assertThat(context.getMetadata("providerThinking", String.class)).isEqualTo("ABSENT");
    }

    /** With a thinking budget the doubled retry is twice the answer limit plus the budget, not twice both. */
    @Test
    @DisplayName("An answer cut in its budgeted thinking is asked again with the budget once")
    void anAnswerCutInItsBudgetedThinkingIsAskedAgainWithTheBudgetOnce() {
        ScriptedChatModel model = ScriptedChatModel.claude("claude-sonnet-4-6", ScriptedChatModel.thinkingOnly("max_tokens"),
                ScriptedChatModel.answer(ALLOW_ANSWER, "end_turn"));
        PipelineExecutionContext context = securityDecisionContext("exec-t6-budget", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);
        request.withParameter("platformAnthropicThinking", "BUDGET");
        request.withParameter("platformAnthropicThinkingBudgetTokens", 2048);

        new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(model.maxTokens()).containsExactly(4096, 6144);
        assertThat(model.thinking()).containsExactly("ENABLED", "ENABLED");
    }

    /**
     * A call the model ended at its context window is its own failure category, not a cut answer, and is
     * not asked again with twice the limit (a larger output limit does not make the window larger).
     */
    @Test
    @DisplayName("An answer ended at the context window is its own category and not asked again")
    void anAnswerEndedAtTheContextWindowIsItsOwnCategoryAndNotAskedAgain() {
        ScriptedChatModel model = ScriptedChatModel.claude("claude-haiku-5-5",
                ScriptedChatModel.thinkingOnly("model_context_window_exceeded"));
        PipelineExecutionContext context = securityDecisionContext("exec-t7-window", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);

        Object response = new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(response).isEqualTo("");
        assertThat(model.maxTokens()).containsExactly(2048);
        assertThat(context.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("MODEL_CONTEXT_WINDOW_EXCEEDED");
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class))
                .isEqualTo("MODEL_CONTEXT_WINDOW_EXCEEDED");
        assertThat(context.getMetadata("securityDecisionOutputRetryAttempted", Boolean.class)).isNull();
    }

    /** An answer with text ended at the context window keeps today's corrective retry, at the same limit. */
    @Test
    @DisplayName("An answer with text ended at the context window is not asked with twice the limit")
    void anAnswerWithTextEndedAtTheContextWindowIsNotAskedWithTwiceTheLimit() {
        ScriptedChatModel model = ScriptedChatModel.claude("claude-haiku-5-5",
                ScriptedChatModel.answer("{\"action\":\"AL", "model_context_window_exceeded"),
                ScriptedChatModel.answer(ALLOW_ANSWER, "end_turn"));
        PipelineExecutionContext context = securityDecisionContext("exec-t7-window-text", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformSecurityDecisionMaxTokens", 2048);

        new LLMExecutionStep(model.orchestrator()).execute(request, context).block();

        assertThat(model.maxTokens()).containsExactly(2048, 2048);
        assertThat(context.getMetadata("securityDecisionOutputRetryReason", String.class)).isNotEqualTo("OUTPUT_TRUNCATED");
    }

    /**
     * A security decision takes its Anthropic thinking settings from the strategy's platform parameters only: the
     * call's own keys sent as request parameters and platform keys in the pipeline's metadata are ignored, and a
     * request that is no security decision takes none.
     */
    @Test
    @DisplayName("A security decision takes its Anthropic thinking from the platform parameters only")
    void aSecurityDecisionTakesItsAnthropicThinkingFromThePlatformParametersOnly() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = ALLOW_ANSWER;
        PipelineExecutionContext context = securityDecisionContext("exec-t9", "AuthorizationEffect: ALLOW");
        context.addMetadata("platformAnthropicThinkingBudgetTokens", 4096);
        context.addMetadata("platformAnthropicEffort", "MAX");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformAnthropicThinking", "OFF");
        request.withParameter("platformAnthropicThinkingAllowanceTokens", 256);
        request.withParameter("anthropicThinking", "ADAPTIVE");
        request.withParameter("anthropicEffort", "MAX");
        RecordingLlmClient plainClient = new RecordingLlmClient();
        PipelineExecutionContext plainContext = new PipelineExecutionContext("exec-t9-plain");
        plainContext.addStepResult(PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("plain prompt"), "system", "user", Map.of(), null));
        AIRequest<TestContext> plainRequest = securityRequest();
        plainRequest.withParameter("platformAnthropicThinking", "OFF");

        new LLMExecutionStep(llmClient).execute(request, context).block();
        new LLMExecutionStep(plainClient).execute(plainRequest, plainContext).block();

        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("anthropicThinking", "OFF")
                .containsEntry("anthropicThinkingAllowanceTokens", 256)
                .doesNotContainKeys("anthropicThinkingBudgetTokens", "anthropicEffort");
        assertThat(plainClient.lastExecutionContext.getMetadata()).doesNotContainKey("anthropicThinking");
    }

    /** What the call sent for thinking reaches the pipeline's record, from where the event and the seal take it. */
    @Test
    @DisplayName("The thinking the call sent reaches the call record")
    void theThinkingTheCallSentReachesTheCallRecord() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = ALLOW_ANSWER;
        llmClient.callRecords.put("providerThinkingRequested", "OFF");
        llmClient.callRecords.put("providerThinking", "DISABLED");
        llmClient.callRecords.put("providerThinkingSource", "LAYER_SETTING");
        llmClient.callRecords.put("providerThinkingBudgetTokens", 2048);
        llmClient.callRecords.put("providerEffortRequested", "LOW");
        llmClient.callRecords.put("providerThinkingAdjustment", List.of("NOT_EXPRESSIBLE_SPRING_AI_1_1"));
        llmClient.callRecords.put("providerRejectedFields", List.of("thinking"));
        llmClient.callRecords.put("providerMaxTokensSent", 2560);
        PipelineExecutionContext context = securityDecisionContext("exec-t10", "AuthorizationEffect: ALLOW");

        new LLMExecutionStep(llmClient).execute(securityRequest(), context).block();

        llmClient.callRecords.forEach((key, value) ->
                assertThat(context.getMetadata(key, Object.class)).as(key).isEqualTo(value));
    }

    /** A security decision runs with the platform's determinism settings, never the request's. */
    @Test
    @DisplayName("A security decision runs with the platform determinism settings")
    void aSecurityDecisionRunsWithThePlatformDeterminismSettings() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w46-determinism", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("temperature", 0.7d);
        request.withParameter("seed", 99);
        request.withParameter("platformDeterminismTemperature", 0.0d);
        request.withParameter("platformDeterminismSeed", 1);

        step.execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getTemperature()).isEqualTo(0.0d);
        assertThat(llmClient.lastExecutionContext.getSeed()).isEqualTo(1);
        assertThat(llmClient.lastExecutionContext.getMetadata()).doesNotContainEntry("decisionBoundaryMode",
                "RUNTIME_MODEL_SELECTION");
    }

    /** A security decision runs on the tier its layer put on the request. */
    @Test
    @DisplayName("A security decision runs on the tier of its layer")
    void aSecurityDecisionRunsOnTheTierOfItsLayer() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        PipelineExecutionContext context = securityDecisionContext("exec-n-out-1-tier", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformAnalysisTier", 2);

        new LLMExecutionStep(llmClient).execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getTier()).isEqualTo(2);
        assertThat(llmClient.lastExecutionContext.getMetadata()).doesNotContainEntry("decisionBoundaryMode",
                "RUNTIME_MODEL_SELECTION");
    }

    /**
     * The call carries whose request it judges, from the strategy's platform parameter alone: a mark among the
     * pipeline's metadata or under the call's own name does not count.
     */
    @Test
    @DisplayName("A security decision carries whose request it judges, from the platform alone")
    void aSecurityDecisionCarriesWhoseRequestItJudges() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        AIRequest<TestContext> agents = securityRequest();
        agents.withParameter("platformDelegatedAgentRequest", true);
        new LLMExecutionStep(llmClient).execute(agents,
                securityDecisionContext("exec-agent-model", "AuthorizationEffect: ALLOW")).block();
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE)
                .doesNotContainEntry("decisionBoundaryMode", "RUNTIME_MODEL_SELECTION");

        AIRequest<TestContext> people = securityRequest();
        people.withParameter("platformDelegatedAgentRequest", false);
        people.withParameter(ExecutionContext.DELEGATED_AGENT_REQUEST, true);
        PipelineExecutionContext marked = securityDecisionContext("exec-people-model", "AuthorizationEffect: ALLOW");
        marked.addMetadata("platformDelegatedAgentRequest", true);
        marked.addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, true);
        new LLMExecutionStep(llmClient).execute(people, marked).block();
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .doesNotContainKey(ExecutionContext.DELEGATED_AGENT_REQUEST);
    }

    /** A re-call keeps the first answer, the retry answer and its action on the call record. */
    @Test
    @DisplayName("A re call keeps both answers on the call record")
    void aReCallKeepsBothAnswersOnTheCallRecord() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        String first = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        String second = answer("CHALLENGE", "Fresh verification required for this request.");
        llmClient.rawResponse = first;
        llmClient.secondRawResponse = second;
        PipelineExecutionContext context = securityDecisionContext("exec-n-out-1-recall", USER_PROMPT);

        new LLMExecutionStep(llmClient).execute(requestOn(usualRead("NORMAL")), context).block();

        assertThat(context.getMetadata("securityDecisionInitialRawOutput", String.class)).isEqualTo(first);
        assertThat(context.getMetadata("securityDecisionRetryRawOutput", String.class)).isEqualTo(second);
        assertThat(context.getMetadata("securityDecisionRetryAction", String.class)).isEqualTo("CHALLENGE");
    }

    /** The provider's finish reason reaches the call record. */
    @Test
    @DisplayName("The providers finish reason reaches the call record")
    void theProvidersFinishReasonReachesTheCallRecord() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        llmClient.firstFinishReason = "stop";
        PipelineExecutionContext context = securityDecisionContext("exec-n-out-1-finish", "AuthorizationEffect: ALLOW");

        new LLMExecutionStep(llmClient).execute(securityRequest(), context).block();

        assertThat(context.getMetadata("providerFinishReason", String.class)).isEqualTo("stop");
    }

    /**
     * A rule left broken after the retry records the fallback the rule asks for: the low risk boundary
     * of a version with the decision rules its ALLOW, a minimum action floor the host enforces (in every version) the
     * review ESCALATE gives.
     */
    @Test
    @DisplayName("A violation left after the retry records the fallback the rule asks")
    void aViolationLeftAfterTheRetryRecordsTheFallbackTheRuleAsks() {
        RecordingLlmClient lowRisk = new RecordingLlmClient();
        lowRisk.rawResponse = answer("CHALLENGE", "Fresh verification is required before allowing access.");
        lowRisk.secondRawResponse = answer("CHALLENGE", "Fresh verification required for this request.");
        PipelineExecutionContext lowRiskContext = securityDecisionContext("exec-n-out-1-low-risk", USER_PROMPT);
        RecordingLlmClient floor = new RecordingLlmClient();
        floor.rawResponse = answer("ALLOW", "The export looks routine.");
        floor.secondRawResponse = answer("ALLOW", "The export still looks routine.");
        PipelineExecutionContext floorContext = securityDecisionContext("exec-n-out-1-floor", CRITICAL_USER_PROMPT);

        Object lowRiskResponse = new LLMExecutionStep(lowRisk)
                .execute(withDecisionRules(requestOn(usualRead("NORMAL"))), lowRiskContext).block();
        Object floorResponse = new LLMExecutionStep(floor).execute(ruledRequest("ENFORCE"), floorContext).block();

        assertThat(lowRiskResponse).isEqualTo("");
        assertThat(lowRiskContext.getMetadata(SecurityDecisionRawOutputContractInspector.CONTRACT_FALLBACK_ACTION,
                String.class)).isEqualTo("ALLOW");
        assertThat(floorResponse).isEqualTo("");
        assertThat(floor.executionContexts).hasSize(2);
        assertThat(floorContext.getMetadata("securityDecisionOutputRetryFailureReason", String.class))
                .startsWith(SecurityDecisionV1OutputInspector.MINIMUM_ACTION_VIOLATION);
        assertThat(floorContext.getMetadata(SecurityDecisionRawOutputContractInspector.CONTRACT_FALLBACK_ACTION,
                String.class)).isEqualTo("ESCALATE");
    }

    /** The call record carries the platform's determinism settings and the ones the provider did not take. */
    @Test
    @DisplayName("The call record carries the determinism the provider did not take")
    void theCallRecordCarriesTheDeterminismTheProviderDidNotTake() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        llmClient.determinismNotApplied = List.of("temperature");
        llmClient.providerReasoningEffort = "low";
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w46-record", "AuthorizationEffect: ALLOW");
        AIRequest<TestContext> request = securityRequest();
        request.withParameter("platformDeterminismTemperature", 0.0d);
        request.withParameter("platformDeterminismSeed", 1);

        step.execute(request, context).block();

        assertThat(context.getMetadata("platformDeterminismTemperature", Double.class)).isEqualTo(0.0d);
        assertThat(context.getMetadata("platformDeterminismSeed", Integer.class)).isEqualTo(1);
        assertThat(context.getMetadata(ExecutionContext.DETERMINISM_NOT_APPLIED, List.class))
                .isEqualTo(List.of("temperature"));
        assertThat(context.getMetadata(ExecutionContext.PROVIDER_REASONING_EFFORT, String.class)).isEqualTo("low");
    }

    /**
     * In enforce mode an answer weaker than a minimum action floor of the conclusions is retried
     * with the rule it broke.
     */
    @Test
    @DisplayName("An enforced minimum action rule is retried with the rule it broke")
    void anEnforcedMinimumActionRuleIsRetriedWithTheRuleItBroke() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "The export looks routine.");
        // P3 asks for a review, so the corrected answer escalates.
        llmClient.secondRawResponse = answer("ESCALATE", "No approval covers the export.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w45-enforce", CRITICAL_USER_PROMPT);

        Object response = step.execute(ruledRequest("ENFORCE"), context).block();

        assertThat(response).isEqualTo(llmClient.secondRawResponse);
        assertThat(llmClient.executionContexts).hasSize(2);
        List<Message> retry = llmClient.executionContexts.get(1).getPrompt().getInstructions();
        assertThat(retry.get(retry.size() - 1).getText()).contains("MIN_P3_POLICY_NOT_SATISFIED", "requires ESCALATE");
    }

    /** In observe mode the rules are only recorded, so the answer is kept without a retry. */
    @Test
    @DisplayName("An observed minimum action rule is not retried")
    void anObservedMinimumActionRuleIsNotRetried() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "The export looks routine.");
        llmClient.secondRawResponse = answer("CHALLENGE", "No approval covers the export.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = securityDecisionContext("exec-w45-observe", CRITICAL_USER_PROMPT);

        Object response = step.execute(ruledRequest("OBSERVE"), context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(llmClient.executionContexts).hasSize(1);
    }

    private static final String USER_PROMPT = """
            === SESSION (host) ===
            LoginMethod: PASSWORD, MFA not verified

            === REQUEST (host) ===
            ResourceClass: NORMAL

            === DECISION FACTS (computed) ===
            [F1] AuthorizationEffect: ALLOW
            [F2] SameAsBaseline: time, network as usual
            """;
    /** The prompt of {@link #usualRead} on a SENSITIVE resource, which no low risk boundary covers. */
    private static final String SENSITIVE_USER_PROMPT = USER_PROMPT.replace("ResourceClass: NORMAL",
            "ResourceClass: SENSITIVE");
    /** The prompt of a SENSITIVE read the company has a policy for; it states no conclusion on the policy. */
    private static final String POLICY_USER_PROMPT = SENSITIVE_USER_PROMPT
            + "[F3] Policy: DOC_APPROVAL requires a covering approval\n";
    /** The prompt of the CRITICAL export {@link #ruledRequest} decides. */
    private static final String CRITICAL_USER_PROMPT = USER_PROMPT.replace("ResourceClass: NORMAL",
            "ResourceClass: CRITICAL");

    /**
     * An answer of the output contract v5 that keeps the form: one explanation and a reason code that cites the
     * baseline line {@code F2} of the prompts here, which the facts of {@link #usualRead} state.
     */
    private static String answer(String action, String reason) {
        return "{\"action\":\"" + action + "\",\"riskScore\":0.2,\"hypothesis\":\"H1\",\"reasonCodes\":[{\"code\":"
                + "\"BASELINE_MATCH\",\"fact\":\"F2\"}],\"reason\":\"" + reason + "\"}";
    }

    /**
     * The canonical context of a usual read the prompts here state: authorization allows it, the session's MFA is not
     * verified and the baseline line holds; the conclusions are kept beside the records, as a v1.0 render keeps them.
     */
    private static CanonicalSecurityContext usualRead(String resourceClass) {
        return statedContext(resourceClass, "READ", PolicySatisfaction.UNKNOWN);
    }

    private static CanonicalSecurityContext statedContext(String resourceClass, String actionFamily,
                                                          PolicySatisfaction policy) {
        DecisionFact sameAsBaseline = new DecisionFact(null, "SameAsBaseline", "time, network as usual",
                List.of("BASELINE_MATCH"), List.of(), DecisionFact.COMPUTED);
        return CanonicalSecurityContext.builder()
                .session(CanonicalSecurityContext.Session.builder().mfaVerified(false).build())
                .resource(CanonicalSecurityContext.Resource.builder().resourceClass(resourceClass)
                        .actionFamily(actionFamily).build())
                .authorization(CanonicalSecurityContext.Authorization.builder().authorizationEffect("ALLOW").build())
                .decisionFacts(new DecisionFacts(List.of(sameAsBaseline), List.of(), PolicySatisfaction.UNKNOWN,
                        List.of()))
                .conclusionFacts(new DecisionFacts(List.of(sameAsBaseline), List.of(), policy, List.of()))
                .build();
    }

    /** A security decision request whose event carries the canonical context its prompt was drawn from. */
    private static SecurityDecisionRequest requestOn(CanonicalSecurityContext canonical) {
        SecurityEvent event = SecurityEvent.builder().eventId("event-v1-facts").metadata(new LinkedHashMap<>()).build();
        event.addMetadata("sealedEvidence.canonicalContext", canonical);
        return new SecurityDecisionRequest(new SecurityDecisionContext(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(), null, List.of()));
    }

    /** The request of a version with the decision rules, as the strategy names it. */
    private static SecurityDecisionRequest withDecisionRules(SecurityDecisionRequest request) {
        request.withParameter(SecurityDecisionV1OutputInspector.FALLBACK_PARAMETER, true);
        return request;
    }

    /** A security decision request without the canonical context: the form of its answer is checked, not its facts. */
    private static SecurityDecisionRequest v1Request() {
        SecurityEvent event = SecurityEvent.builder().eventId("event-qf50").metadata(new LinkedHashMap<>()).build();
        return new SecurityDecisionRequest(new SecurityDecisionContext(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(), null, List.of()));
    }

    private PipelineExecutionContext v1Context(String requestId, String userPrompt) {
        PipelineExecutionContext context = new PipelineExecutionContext(requestId);
        PromptExecutionMetadata metadata = PromptGovernanceSupport.buildExecutionMetadata(
                SecurityDecisionStandardPromptTemplate.SECURITY_DECISION_PROMPT_GOVERNANCE,
                PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, List.of(), List.of(), List.of(), List.of(),
                PromptEvidenceCompleteness.SUFFICIENT, null, "system", userPrompt, "system", userPrompt,
                PromptCompressionLedger.identity("system", userPrompt),
                Map.of(PromptExecutionMetadata.USER_PROMPT_LAYOUT_VERSION, SecurityDecisionPromptSections.USER_PROMPT_LAYOUT_V1));
        context.addStepResult(PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt(userPrompt), "system", userPrompt, Map.of(), metadata));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);
        return context;
    }

    /** A CRITICAL export no approval covers, whose conclusions meet the floor P3 (the floors read them). */
    private static SecurityDecisionRequest ruledRequest(String mode) {
        SecurityDecisionRequest request = requestOn(statedContext("CRITICAL", "EXPORT", new PolicySatisfaction(false,
                PolicyReason.NO_RECORD, List.of(), "no approval for GB-500", List.of("EXPORT_APPROVAL"))));
        request.withParameter("minimumActionMode", mode);
        request.withParameter("minimumActionSettings", MinimumActionRules.Settings.DEFAULTS);
        return request;
    }

    private PipelineExecutionContext securityDecisionContext(String requestId, String promptText) {
        PipelineExecutionContext context = new PipelineExecutionContext(requestId);
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt(promptText), "system", promptText, Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);
        return context;
    }

    private static final String ALLOW_ANSWER = answer("ALLOW", "Authorization allows this request.");

    private AIRequest<TestContext> securityRequest() {
        return new AIRequest<>(new TestContext(), new TemplateType("security"), new DiagnosisType("decision"));
    }
    /** The platform's model call limit of a security decision reaches the execution context. */
    @Test
    @DisplayName("Security decision carries the platform call limit to the provider call")
    void securityDecisionCarriesThePlatformCallLimitToTheProviderCall() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-call-limit");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("call limit prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponse.class);
        AIRequest<TestContext> request = new AIRequest<>(new TestContext(), new TemplateType("security"),
                new DiagnosisType("decision"));
        request.withParameter("responseType", SecurityDecisionResponse.class);
        request.withParameter("platformSecurityDecisionCallTimeoutMs", 1500L);

        step.execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry(ExecutionContext.CALL_TIMEOUT_MS, 1500L);
    }

    @Test
    @DisplayName("Security decision should ignore runtime options and apply platform output limit")
    void securityDecisionShouldIgnoreRuntimeOptionsAndApplyPlatformOutputLimit() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-runtime-override-blocked");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponse.class);

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("responseType", SecurityDecisionResponse.class);
        request.withParameter("requestedModelId", "client-selected-model");
        request.withParameter("temperature", 0.0d);
        request.withParameter("topP", 0.2d);
        request.withParameter("seed", 7);
        request.withParameter("maxTokens", 96);
        request.withParameter("platformSecurityDecisionMaxTokens", 256);
        request.withParameter("openAiReasoningEffort", "minimal");
        request.withParameter("openAiVerbosity", "low");
        request.withParameter("disableRetries", true);
        request.withParameter("disableOllamaThinking", true);
        request.withParameter("decisionBoundaryMode", "RUNTIME_MODEL_SELECTION");

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(llmClient.lastExecutionContext).isNotNull();
        assertThat(llmClient.lastExecutionContext.getPreferredModel()).isNull();
        assertThat(llmClient.lastExecutionContext.getTemperature()).isNull();
        assertThat(llmClient.lastExecutionContext.getTopP()).isNull();
        assertThat(llmClient.lastExecutionContext.getSeed()).isNull();
        assertThat(llmClient.lastExecutionContext.getMaxTokens()).isEqualTo(256);
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("openAiReasoningEffort", "minimal")
                .containsEntry("openAiVerbosity", "low");
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("maxTokens", 256)
                .doesNotContainKeys("requestedModelId", "preferredModel", "runtimeModelId", "temperature", "topP", "seed");
        assertThat(context.getMetadata("securityDecisionRuntimeOverrideIgnored", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionRuntimeOverrideIgnored.preferredModel", String.class)).isEqualTo("requestedModelId");
        assertThat(context.getMetadata("securityDecisionRuntimeOverrideIgnored.temperature", String.class)).isEqualTo("temperature");
        assertThat(context.getMetadata("securityDecisionRuntimeOverrideIgnored.maxTokens", String.class)).isEqualTo("maxTokens");
        assertThat(context.getMetadata("securityDecisionRuntimeOverrideIgnored.decisionBoundaryMode", String.class)).isEqualTo("decisionBoundaryMode");
    }

    /**
     * A security decision takes no model and no output limit from the request; the former verification pin is
     * an ignored override like any other, and the model call uses the configured model and the platform limit.
     */
    @Test
    @DisplayName("A security decision takes no pinned model or output limit from the request")
    void aSecurityDecisionTakesNoPinnedModelOrOutputLimitFromTheRequest() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-no-pinned-model");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);
        AIRequest<TestContext> request = new AIRequest<>(new TestContext(), new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("officialVerificationPinnedModelId", "gpt-5-nano");
        request.withParameter("officialVerificationMaxTokens", 128);

        step.execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getPreferredModel()).isNull();
        assertThat(llmClient.lastExecutionContext.getMaxTokens()).isNull();
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .doesNotContainEntry("requestedModelSourceKey", "officialVerificationPinnedModelId");
    }

    /** The output schema the strategy asked for reaches the model call, and whether it went out comes back. */
    @Test
    @DisplayName("Security decision should pass the output schema to the model call")
    void securityDecisionShouldPassTheOutputSchemaToTheModelCall() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        llmClient.outputSchemaApplied = true;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-output-schema");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponse.class);
        AIRequest<TestContext> request = new AIRequest<>(new TestContext(), new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("responseType", SecurityDecisionResponse.class);
        request.withParameter(ExecutionContext.OUTPUT_SCHEMA, "{\"type\":\"object\"}");

        step.execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry(ExecutionContext.OUTPUT_SCHEMA, "{\"type\":\"object\"}");
        assertThat(context.getMetadata(ExecutionContext.OUTPUT_SCHEMA_APPLIED, Boolean.class)).isTrue();
    }

    /** The prompt cache key the prompt step recorded reaches the model call, and whether it was sent comes back. */
    @Test
    @DisplayName("Security decision should pass the prompt cache key to the model call")
    void securityDecisionShouldPassThePromptCacheKeyToTheModelCall() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        llmClient.promptCacheKeyApplied = true;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-prompt-cache-key");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponse.class);
        context.addMetadata("promptCacheKey", "contexa-0123456789abcdef");
        AIRequest<TestContext> request = new AIRequest<>(new TestContext(), new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("responseType", SecurityDecisionResponse.class);

        step.execute(request, context).block();

        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("promptCacheKey", "contexa-0123456789abcdef");
        assertThat(context.getMetadata("promptCacheKeyApplied", Boolean.class)).isTrue();
    }

    @Test
    @DisplayName("Execute should derive actual prompt budget telemetry from provider usage")
    void executeShouldDeriveActualPromptBudgetTelemetryFromProviderUsage() {
        ObservedPromptTokenUsageRegistry.clear();
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Verified runtime evidence remained consistent.");
        llmClient.actualPromptTokens = 930;
        llmClient.actualCompletionTokens = 42;
        llmClient.actualTotalTokens = 972;
        llmClient.actualTokenUsageAvailable = true;

        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-actual-token-usage");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);
        context.addMetadata("budgetMaxInputTokens", 1500);
        context.addMetadata("llmTotalPromptLength", 1860);
        // The calibration is kept under the model the provider answered with; no request pins it.
        context.addMetadata("providerResponseModel", "gpt-4o-mini");

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        try {
            Object response = step.execute(request, context).block();

            assertThat(response).isEqualTo(llmClient.rawResponse);
            assertThat(context.getMetadata("actualPromptTokens", Number.class)).isEqualTo(930);
            assertThat(context.getMetadata("actualPromptBudgetRemainingTokens", Number.class)).isEqualTo(570);
            assertThat(context.getMetadata("actualPromptBudgetExceeded", Boolean.class)).isFalse();
            assertThat(context.getMetadata("actualPromptUsageSource", String.class)).isEqualTo("PROVIDER_USAGE");
            assertThat(context.getMetadata("actualPromptBudgetUtilizationRate", Double.class)).isEqualTo(0.62d);
            assertThat(ObservedPromptTokenUsageRegistry.hasCalibration("gpt-4o-mini")).isTrue();
        } finally {
            ObservedPromptTokenUsageRegistry.clear();
        }
    }

    @Test
    @DisplayName("Execute should bypass security decision entity failure with raw guarded execution")
    void executeShouldBypassSecurityDecisionEntityFailureWithRawGuardedExecution() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.entityError = new IllegalStateException("schema mismatch");
        llmClient.rawResponse = answer("CHALLENGE", "Additional verification is required.");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-decision-failure");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("requestedModelId", "qwen3:8b");
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(context.getMetadata("entityExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("rawExecutionAttempted", Boolean.class)).isTrue();
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isTrue();
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(llmClient.entityExecutions).isZero();
    }

    @Test
    @DisplayName("Execute should return empty raw result for security decision raw execution failure")
    void executeShouldReturnEmptyRawResultForSecurityDecisionRawExecutionFailure() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawError = new IllegalStateException("connection refused");
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-decision-raw-failure");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("");
        assertThat(context.getMetadata("rawExecutionSucceeded", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("MODEL_UNAVAILABLE");
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class)).isEqualTo("LLM_EXECUTION_FAILED");
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(llmClient.entityExecutions).isZero();
    }

    /** The provider's 429 after the retries ran out is the rate limit, as the orchestrator names it. */
    @Test
    @DisplayName("A decision failure whose retries ended on the provider's 429 is recorded as the rate limit, not as an unavailable model")
    void aRateLimitedProviderIsNamedAsTheRateLimitAfterTheRetries() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawError = Exceptions.retryExhausted("Retries exhausted: 4/4",
                new TransientAiException("HTTP 429 - {\"type\":\"rate_limit_error\"}"));
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-security-decision-rate-limited");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);
        AIRequest<TestContext> request = new AIRequest<>(new TestContext(), new TemplateType("security"),
                new DiagnosisType("decision"));
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("");
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class))
                .isEqualTo("PROVIDER_RATE_LIMITED");
        assertThat(context.getMetadata("structuredOutputFailureCategory", String.class))
                .isEqualTo("PROVIDER_RATE_LIMITED");
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class)).isEqualTo("LLM_EXECUTION_FAILED");
    }

    @Test
    @DisplayName("Execute should use validated converter when native structured output is disabled")
    void executeShouldUseValidatedConverterWhenNativeStructuredOutputIsDisabled() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        llmClient.rawResponse = answer("ALLOW", "Canonical facts support this request.");
        SecurityDecisionResponseLite lite = new SecurityDecisionResponseLite();
        lite.setAction("ALLOW");
        lite.setConfidence(0.77d);
        lite.setRiskScore(0.14d);
        lite.setReasoning("Validated converter path preserved the structured security decision.");
        lite.setMitre("UNKNOWN");
        llmClient.entityResponse = lite;
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-native-disabled");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("aiGenerationType", SecurityDecisionResponseLite.class);

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));
        request.withParameter("nativeStructuredOutputEnabled", false);
        request.withParameter("structuredOutputPolicy", StructuredOutputPolicy.RAW_FORBIDDEN.name());

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo(llmClient.rawResponse);
        assertThat(context.getMetadata("structuredOutputMode", String.class))
                .isEqualTo("SECURITY_DECISION_RAW_GUARDED");
        assertThat(llmClient.lastExecutionContext.getAdvisors()).isEmpty();
        assertThat(llmClient.rawExecutions).isEqualTo(1);
        assertThat(llmClient.entityExecutions).isZero();
    }

    @Test
    @DisplayName("Execute should resolve runtime model ID alias from context metadata")
    void executeShouldResolveRuntimeModelIdAliasFromContextMetadata() {
        RecordingLlmClient llmClient = new RecordingLlmClient();
        LLMExecutionStep step = new LLMExecutionStep(llmClient);
        PipelineExecutionContext context = new PipelineExecutionContext("exec-runtime-model-id-alias");
        context.addStepResult(
                PipelineConfiguration.PipelineStep.PROMPT_GENERATION,
                new PromptGenerationResult(new Prompt("runtime selection prompt"), "system", "user", Map.of(), null));
        context.addMetadata("runtimeModelId", "qwen2.5:7b");

        TestContext domainContext = new TestContext();
        AIRequest<TestContext> request = new AIRequest<>(domainContext, new TemplateType("security"), new DiagnosisType("decision"));

        Object response = step.execute(request, context).block();

        assertThat(response).isEqualTo("raw-response");
        assertThat(llmClient.lastExecutionContext).isNotNull();
        assertThat(llmClient.lastExecutionContext.getPreferredModel()).isEqualTo("qwen2.5:7b");
        assertThat(llmClient.lastExecutionContext.getMetadata())
                .containsEntry("requestedModelId", "qwen2.5:7b")
                .containsEntry("runtimeModelId", "qwen2.5:7b")
                .containsEntry("requestedModelSourceKey", "runtimeModelId");
    }

    private static class RecordingLlmClient implements LLMClient, LLMOperations {

        private ExecutionContext lastExecutionContext;
        private final List<ExecutionContext> executionContexts = new ArrayList<>();
        private String firstFinishReason;
        private List<String> determinismNotApplied;
        private String providerReasoningEffort;
        private int rawExecutions;
        private int entityExecutions;
        private String rawResponse = "raw-response";
        private String secondRawResponse;
        private Throwable rawError;
        /** The error of the first call only; the calls after it answer as usual. */
        private Throwable firstRawError;
        /** The finish reason, error or answer of one call (the first is 1), ahead of the fields above. */
        private final Map<Integer, String> finishReasons = new HashMap<>();
        private final Map<Integer, Throwable> rawErrors = new HashMap<>();
        private final Map<Integer, String> rawResponses = new HashMap<>();
        private SecurityDecisionResponseLite entityResponse;
        private Throwable entityError;
        private Integer actualPromptTokens;
        private Integer actualCompletionTokens;
        private Integer actualTotalTokens;
        private Boolean actualTokenUsageAvailable;
        private Boolean promptCacheKeyApplied;
        private Boolean outputSchemaApplied;
        /** What the provider call records, put on every call. */
        private final Map<String, Object> callRecords = new LinkedHashMap<>();

        @Override
        public Mono<String> execute(ExecutionContext context) {
            this.lastExecutionContext = context;
            this.executionContexts.add(context);
            this.rawExecutions++;
            applyUsageMetadata(context);
            callRecords.forEach(context::addMetadata);
            if (rawExecutions == 1 && firstFinishReason != null) {
                context.addMetadata("providerFinishReason", firstFinishReason);
            }
            if (finishReasons.containsKey(rawExecutions)) {
                context.addMetadata("providerFinishReason", finishReasons.get(rawExecutions));
            }
            if (determinismNotApplied != null) {
                context.addMetadata(ExecutionContext.DETERMINISM_NOT_APPLIED, determinismNotApplied);
            }
            if (providerReasoningEffort != null) {
                context.addMetadata(ExecutionContext.PROVIDER_REASONING_EFFORT, providerReasoningEffort);
            }
            if (rawExecutions == 1 && firstRawError != null) {
                return Mono.error(firstRawError);
            }
            if (rawErrors.containsKey(rawExecutions)) {
                return Mono.error(rawErrors.get(rawExecutions));
            }
            if (rawError != null) {
                return Mono.error(rawError);
            }
            if (rawResponses.containsKey(rawExecutions)) {
                return Mono.just(rawResponses.get(rawExecutions));
            }
            String response = rawExecutions > 1 && secondRawResponse != null ? secondRawResponse : rawResponse;
            return Mono.just(response);
        }

        @Override
        public Flux<String> stream(ExecutionContext context) {
            this.lastExecutionContext = context;
            return Flux.just("stream-response");
        }

        @Override
        public <T> Mono<T> executeEntity(ExecutionContext context, Class<T> targetType) {
            this.lastExecutionContext = context;
            this.entityExecutions++;
            applyUsageMetadata(context);
            if (entityError != null) {
                return Mono.error(entityError);
            }
            return Mono.just(targetType.cast(entityResponse));
        }

        @Override
        public Mono<String> call(Prompt prompt) {
            return Mono.just("legacy-response");
        }

        @Override
        public <T> Mono<T> entity(Prompt prompt, Class<T> targetType) {
            this.entityExecutions++;
            if (entityError != null) {
                return Mono.error(entityError);
            }
            return Mono.just(targetType.cast(entityResponse));
        }

        @Override
        public Flux<String> stream(Prompt prompt) {
            return Flux.just("legacy-stream-response");
        }

        private void applyUsageMetadata(ExecutionContext context) {
            if (context == null) {
                return;
            }
            if (actualPromptTokens != null) {
                context.addMetadata("actualPromptTokens", actualPromptTokens);
            }
            if (actualCompletionTokens != null) {
                context.addMetadata("actualCompletionTokens", actualCompletionTokens);
            }
            if (actualTotalTokens != null) {
                context.addMetadata("actualTotalTokens", actualTotalTokens);
            }
            if (actualTokenUsageAvailable != null) {
                context.addMetadata("actualTokenUsageAvailable", actualTokenUsageAvailable);
            }
            if (outputSchemaApplied != null) {
                context.addMetadata(ExecutionContext.OUTPUT_SCHEMA_APPLIED, outputSchemaApplied);
            }
            if (promptCacheKeyApplied != null) {
                context.addMetadata("promptCacheKeyApplied", promptCacheKeyApplied);
            }
        }
    }

    private static class TestContext extends DomainContext {
        @Override
        public String getDomainType() {
            return "test";
        }
    }
}
