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
package io.contexa.contexacore.autonomous.processor;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.ThreatAssessment;
import io.contexa.contexacore.autonomous.event.LlmAnalysisEventListener;
import io.contexa.contexacore.autonomous.tiered.routing.ProcessingMode;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer1ContextualStrategy;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer2ExpertStrategy;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import io.contexa.contexacore.autonomous.tiered.prompt.PromptFactLines;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionContext;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionRequest;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.monitoring.ai.DecisionConsoleColumns;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.std.components.prompt.PromptGenerator;
import io.contexa.contexacore.std.pipeline.PipelineExecutionContext;
import io.contexa.contexacore.std.pipeline.step.PromptEvidenceComposer;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ColdPathEventProcessorTest {

    @Mock
    private Layer1ContextualStrategy contextualStrategy;

    @Mock
    private Layer2ExpertStrategy expertStrategy;

    @Mock
    private LlmAnalysisEventListener llmAnalysisEventListener;

    private ColdPathEventProcessor processor;

    @BeforeEach
    void setUp() {
        processor = new ColdPathEventProcessor(contextualStrategy, expertStrategy, llmAnalysisEventListener);
    }

    @Test
    @DisplayName("Layer1 ALLOW decision should not invoke Layer2")
    void layer1AllowDecision_shouldNotInvokeLayer2() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-1")
                .sourceIp("10.0.0.1")
                .build();
        event.addMetadata("requestPath", "/api/test");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.1)
                .confidence(0.95)
                .action(ZeroTrustAction.ALLOW.name())
                .reasoning("Normal traffic")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);

        // when
        ProcessingResult result = processor.processEvent(event, 0.2);

        // then
        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getProcessingPath()).isEqualTo(ProcessingResult.ProcessingPath.COLD_PATH);
        verify(expertStrategy, never()).evaluate(any(SecurityEvent.class));
    }

    /** The reason codes of the deciding layer reach the processing result (Layer1 decides, then Layer2). */
    @Test
    void theDecidingLayersReasonCodesReachTheResult() {
        SecurityEvent event = SecurityEvent.builder().userId("user-w43").sourceIp("10.0.0.9").build();
        event.addMetadata("requestPath", "/api/test");
        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .action(ZeroTrustAction.ALLOW.name())
                .reasoning("Usual work")
                .reasonCodes(List.of(new SecurityDecisionOutputContract.Citation("BASELINE_MATCH", "F2")))
                .shouldEscalate(false)
                .build();
        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);

        ProcessingResult layer1 = processor.processEvent(event, 0.2);

        assertThat(layer1.getReasonCodes())
                .containsExactly(new SecurityDecisionOutputContract.Citation("BASELINE_MATCH", "F2"));

        ThreatAssessment escalating = ThreatAssessment.builder()
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Escalating")
                .reasonCodes(List.of(new SecurityDecisionOutputContract.Citation("MATERIAL_CONTRADICTION", "F7")))
                .shouldEscalate(true)
                .build();
        ThreatAssessment expert = ThreatAssessment.builder()
                .action(ZeroTrustAction.CHALLENGE.name())
                .reasoning("Verify")
                .reasonCodes(List.of(new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1")))
                .shouldEscalate(false)
                .build();
        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(escalating);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(expert);

        ProcessingResult layer2 = processor.processEvent(event, 0.5);

        assertThat(layer2.getReasonCodes()).containsExactly(new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1"));
    }

    /**
     * What the reasons cite is named from the prompt the pipeline drew for the event, by the real composer: the last
     * one when the second analysis gives reasons of its own, the first one when it keeps the first reasons. No prompt
     * stays on the event.
     */
    @Test
    @DisplayName("The facts the reasons cite are named from the drawn prompt, and no prompt stays on the event")
    void theCitedFactsAreNamedFromTheDrawnPromptAndNoPromptStays() {
        SecurityDecisionOutputContract.Citation first = new SecurityDecisionOutputContract.Citation("BASELINE_MATCH", "B1");
        SecurityDecisionOutputContract.Citation second = new SecurityDecisionOutputContract.Citation("BASELINE_MATCH", "B2");
        String firstPrompt = "=== USER BASELINE (learned) ===\n[B1] BaselineStatus: ESTABLISHED\n";
        String secondPrompt = firstPrompt + "[B2] UsualDevices: Chrome/143 on WINDOWS\n";

        SecurityEvent decidedFirst = decided(firstPrompt, null, List.of(first), null);
        ProcessingResult one = processor.processEvent(decidedFirst, 0.2);
        assertThat(one.getPromptFacts().find("B1")).get().extracting(PromptFactLines.Line::name).isEqualTo("BaselineStatus");
        assertThat(names(one)).containsExactly("BaselineStatus");
        assertThat(decidedFirst.getMetadata()).doesNotContainKeys("firstPassUserPrompt", "lastUserPrompt");
        assertThat(decidedFirst.getMetadata().toString()).doesNotContain("USER BASELINE");

        SecurityEvent decidedAgain = decided(firstPrompt, secondPrompt, List.of(first), List.of(second));
        assertThat(names(processor.processEvent(decidedAgain, 0.5))).containsExactly("UsualDevices");
        assertThat(decidedAgain.getMetadata().toString()).doesNotContain("USER BASELINE");
    }

    @Test
    @DisplayName("An analysis that failed leaves no prompt on the event either")
    void aFailedAnalysisLeavesNoPromptOnTheEvent() {
        SecurityEvent event = SecurityEvent.builder().eventId("failed-1").userId("user-1").metadata(new HashMap<>()).build();
        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenAnswer(call -> {
            compose(call.getArgument(0), "=== USER BASELINE (learned) ===\n[B1] BaselineStatus: ESTABLISHED\n");
            throw new IllegalStateException("model unavailable");
        });

        ProcessingResult result = processor.processEvent(event, 0.2);

        assertThat(result.getPromptFacts()).isNull();
        assertThat(event.getMetadata()).doesNotContainKeys("firstPassUserPrompt", "lastUserPrompt");
    }

    private SecurityEvent decided(String firstPrompt, String secondPrompt,
                                  List<SecurityDecisionOutputContract.Citation> firstReasons,
                                  List<SecurityDecisionOutputContract.Citation> secondReasons) {
        SecurityEvent event = SecurityEvent.builder().eventId("facts-1").userId("user-1").metadata(new HashMap<>()).build();
        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenAnswer(call -> {
            compose(call.getArgument(0), firstPrompt);
            return ThreatAssessment.builder().action(secondPrompt == null ? "ALLOW" : "ESCALATE").reasoning("Usual work")
                    .reasonCodes(firstReasons).shouldEscalate(secondPrompt != null).build();
        });
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenAnswer(call -> {
            compose(call.getArgument(0), secondPrompt);
            return ThreatAssessment.builder().action("ALLOW").reasoning("Usual work").reasonCodes(secondReasons)
                    .shouldEscalate(false).build();
        });
        return event;
    }

    /** Draws a prompt as the pipeline does: the composer keeps it on the event for the analysis. */
    private static void compose(SecurityEvent event, String prompt) {
        PromptGenerator generator = mock(PromptGenerator.class);
        when(generator.generatePrompt(any(), any(), any())).thenReturn(new PromptGenerationResult(null, "SYSTEM", prompt,
                Map.of(), null));
        new PromptEvidenceComposer(generator).compose(new SecurityDecisionRequest(new SecurityDecisionContext(event,
                new SecurityDecisionStandardPromptTemplate.SessionContext(), null, List.of())),
                new PipelineExecutionContext(event.getEventId()));
    }

    /** The names the decision's record keeps for the facts its reasons cite. */
    private static List<String> names(ProcessingResult result) {
        return DecisionConsoleColumns.of(Map.of(), result, ZeroTrustAction.ALLOW, Instant.now()).reasons().stream()
                .map(DecisionConsoleColumns.Reason::factName).toList();
    }

    @Test
    @DisplayName("Layer1 ESCALATE should invoke Layer2")
    void layer1Escalate_shouldInvokeLayer2() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-2")
                .sourceIp("10.0.0.2")
                .build();
        event.addMetadata("requestPath", "/api/admin");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.6)
                .confidence(0.4)
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Low confidence, escalating")
                .shouldEscalate(true)
                .build();

        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .riskScore(0.8)
                .confidence(0.9)
                .action(ZeroTrustAction.BLOCK.name())
                .reasoning("Confirmed threat")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);

        // when
        ProcessingResult result = processor.processEvent(event, 0.5);

        // then
        assertThat(result.isSuccess()).isTrue();
        verify(expertStrategy).evaluate(any(SecurityEvent.class));
        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.BLOCK.name());
        assertThat(result.getProposedAction()).isEqualTo(ZeroTrustAction.BLOCK.name());
    }

    @Test
    @DisplayName("Layer2 terminal fallback should keep the proposal and expose policy metadata")
    void layer2TerminalFallback_shouldPreserveProposalAndPolicyMetadata() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-layer2-terminal")
                .sourceIp("10.0.0.22")
                .build();
        event.addMetadata("requestPath", "/api/sensitive");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Layer2 analysis required")
                .shouldEscalate(true)
                .build();
        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .action(ZeroTrustAction.ESCALATE.name())
                .autonomousAction(ZeroTrustAction.CHALLENGE.name())
                .llmAuditRiskScore(0.7)
                .llmAuditConfidence(0.8)
                .reasoning("Human verification is required")
                .autonomyConstraintApplied(true)
                .autonomyConstraintReasons(List.of("LAYER2_ESCALATE_TERMINALIZED"))
                .autonomyConstraintSummary("Layer2 ESCALATE was terminalized to CHALLENGE.")
                .autonomyConstraintPolicy("LAYER2_ESCALATE_TERMINAL_POLICY")
                .autonomyConstraintSource("contexa.ai.tiered.layer2.escalate-fallback-action")
                .autonomyConstraintVersion("1")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);

        ProcessingResult result = processor.processEvent(event, 0.5);

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getProposedAction()).isEqualTo(ZeroTrustAction.ESCALATE.name());
        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.CHALLENGE.name());
        assertThat(result.getAutonomyConstraintPolicy())
                .isEqualTo("LAYER2_ESCALATE_TERMINAL_POLICY");
        assertThat(result.getAutonomyConstraintSource())
                .isEqualTo("contexa.ai.tiered.layer2.escalate-fallback-action");
        assertThat(result.getAutonomyConstraintVersion()).isEqualTo("1");
        assertThat(result.getAnalysisData())
                .containsEntry("llmProposedAction", ZeroTrustAction.ESCALATE.name())
                .containsEntry("autonomousEnforcementAction", ZeroTrustAction.CHALLENGE.name())
                .containsEntry("autonomyConstraintPolicy", "LAYER2_ESCALATE_TERMINAL_POLICY")
                .containsEntry("autonomyConstraintVersion", "1");
        verify(llmAnalysisEventListener).onLayer2Complete(
                eq("user-layer2-terminal"),
                eq(ZeroTrustAction.CHALLENGE.name()),
                any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("Layer2 response action fallback should remain distinct from technical fallback")
    void layer2ResponseActionFallback_shouldRemainDistinctFromTechnicalFallback() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-layer2-missing-action")
                .sourceIp("10.0.0.23")
                .build();
        event.addMetadata("requestPath", "/api/sensitive");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .action(ZeroTrustAction.ESCALATE.name())
                .shouldEscalate(true)
                .build();
        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .action(ZeroTrustAction.CHALLENGE.name())
                .autonomousAction(ZeroTrustAction.CHALLENGE.name())
                .technicalFallbackApplied(false)
                .responseActionFallbackApplied(true)
                .responseActionFallbackCategory("ACTION_MISSING")
                .responseActionFallbackReason("Layer2 LLM response action was missing; CHALLENGE was applied.")
                .responseActionFallbackAction(ZeroTrustAction.CHALLENGE.name())
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);

        ProcessingResult result = processor.processEvent(event, 0.5);

        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.CHALLENGE.name());
        assertThat(result.getTechnicalFallbackApplied()).isFalse();
        assertThat(result.getResponseActionFallbackApplied()).isTrue();
        assertThat(result.getResponseActionFallbackCategory()).isEqualTo("ACTION_MISSING");
        assertThat(result.getResponseActionFallbackAction()).isEqualTo("CHALLENGE");
        assertThat(result.getAnalysisData())
                .containsEntry("responseActionFallbackApplied", true)
                .containsEntry("responseActionFallbackCategory", "ACTION_MISSING");
    }

    @Test
    @DisplayName("Layer2 failure should use fallback result")
    void layer2Failure_shouldUseFallback() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-3")
                .sourceIp("10.0.0.3")
                .build();
        event.addMetadata("requestPath", "/api/resource");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.6)
                .confidence(0.3)
                .shouldEscalate(true)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class)))
                .thenThrow(new RuntimeException("Layer2 service unavailable"));

        // when
        ProcessingResult result = processor.processEvent(event, 0.5);

        // then
        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.CHALLENGE.name());
        assertThat(result.getConfidence()).isEqualTo(0.3);
    }

    @Test
    @DisplayName("Layer1 autonomy constraint should preserve LLM proposed action")
    void layer1AutonomyConstraint_shouldPreserveProposedAction() {
        SecurityEvent event = SecurityEvent.builder()
                .userId("user-4")
                .sourceIp("10.0.0.5")
                .build();
        event.addMetadata("requestPath", "/api/export");

        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.2)
                .confidence(0.54)
                .llmAuditConfidence(0.91)
                .action(ZeroTrustAction.ALLOW.name())
                .autonomousAction(ZeroTrustAction.CHALLENGE.name())
                .reasoning("Semantically legitimate, but approval lineage is unresolved.")
                .autonomyConstraintApplied(true)
                .autonomyConstraintSummary("Autonomous allow is not permitted until approval lineage is explicit.")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);

        ProcessingResult result = processor.processEvent(event, 0.2);

        assertThat(result.isSuccess()).isTrue();
        assertThat(result.getProposedAction()).isEqualTo(ZeroTrustAction.ALLOW.name());
        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.CHALLENGE.name());
        assertThat(result.getConfidence()).isEqualTo(0.54);
        assertThat(result.resolveAuditConfidence()).isEqualTo(0.91);
        assertThat(result.getAutonomyConstraintApplied()).isTrue();
    }

    /**
     * The former verification markers (a probe path, an OFFICIAL_VERIFICATION scenario, the verification
     * boundary mode) are event text like any other, so such runs get the escalate overload protection too.
     */
    @Test
    void runsNamingTheFormerVerificationMarkersGetTheEscalateProtection() {
        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.6)
                .confidence(0.4)
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Escalation")
                .shouldEscalate(true)
                .build();
        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .riskScore(0.7)
                .confidence(0.8)
                .action(ZeroTrustAction.CHALLENGE.name())
                .reasoning("Thin evidence requires challenge")
                .shouldEscalate(false)
                .build();
        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);

        ProcessingResult result = null;
        for (int index = 0; index < 11; index++) {
            // One user, so the runs share one protection window (the window is per tenant or user and scenario).
            SecurityEvent event = SecurityEvent.builder()
                    .userId("user-marker")
                    .sourceIp("10.0.2.1")
                    .build();
            event.addMetadata("requestPath", "/api/enterprise/verification/runtime/probe/sensitive/resource-001");
            event.addMetadata("scenario", "OFFICIAL_VERIFICATION_CDC_RESOURCE_SURGE");
            event.addMetadata("officialVerificationDecisionBoundaryMode", "OFFICIAL_VERIFICATION_RUNTIME");
            result = processor.processEvent(event, 0.5);
        }

        assertThat(result).isNotNull();
        assertThat(result.getAnalysisData()).doesNotContainEntry("decisionAppliedStage", "LAYER2");
        verify(expertStrategy, times(10)).evaluate(any(SecurityEvent.class));
    }

    @Test
    @DisplayName("escalate rate denominator should include every Layer1 analysis")
    void escalateProtection_shouldUseAllLayer1AnalysesAsDenominator() {
        ThreatAssessment nonEscalatingAssessment = ThreatAssessment.builder()
                .riskScore(0.1)
                .confidence(0.9)
                .action(ZeroTrustAction.ALLOW.name())
                .reasoning("Normal traffic")
                .shouldEscalate(false)
                .build();
        ThreatAssessment escalatingAssessment = ThreatAssessment.builder()
                .riskScore(0.6)
                .confidence(0.4)
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Escalate")
                .shouldEscalate(true)
                .build();
        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .riskScore(0.8)
                .confidence(0.9)
                .action(ZeroTrustAction.BLOCK.name())
                .reasoning("Confirmed threat")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(nonEscalatingAssessment);
        for (int index = 0; index < 20; index++) {
            SecurityEvent event = SecurityEvent.builder()
                    .userId("ratio-user")
                    .sourceIp("10.0.4.1")
                    .build();
            event.addMetadata("requestPath", "/api/ratio");
            processor.processEvent(event, 0.1);
        }

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(escalatingAssessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);
        ProcessingResult result = null;
        for (int index = 0; index < 11; index++) {
            SecurityEvent event = SecurityEvent.builder()
                    .userId("ratio-user")
                    .sourceIp("10.0.4.1")
                    .build();
            event.addMetadata("requestPath", "/api/ratio");
            result = processor.processEvent(event, 0.6);
        }

        assertThat(result).isNotNull();
        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.BLOCK.name());
        verify(expertStrategy, times(11)).evaluate(any(SecurityEvent.class));
    }

    @Test
    @DisplayName("escalate overload protection should be isolated by tenant and scenario")
    void escalateProtection_shouldBeIsolatedByTenantAndScenario() {
        ThreatAssessment layer1Assessment = ThreatAssessment.builder()
                .riskScore(0.6)
                .confidence(0.4)
                .action(ZeroTrustAction.ESCALATE.name())
                .reasoning("Escalate")
                .shouldEscalate(true)
                .build();

        ThreatAssessment layer2Assessment = ThreatAssessment.builder()
                .riskScore(0.8)
                .confidence(0.9)
                .action(ZeroTrustAction.BLOCK.name())
                .reasoning("Confirmed tenant-scoped threat")
                .shouldEscalate(false)
                .build();

        when(contextualStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer1Assessment);
        when(expertStrategy.evaluate(any(SecurityEvent.class))).thenReturn(layer2Assessment);

        for (int index = 0; index < 11; index++) {
            SecurityEvent event = SecurityEvent.builder()
                    .userId("tenant-a-user-" + index)
                    .sourceIp("10.0.2." + index)
                    .build();
            event.addMetadata("tenantId", "tenant-a");
            event.addMetadata("scenario", "EXPORT_SURGE");
            event.addMetadata("requestPath", "/api/export");
            processor.processEvent(event, 0.5);
        }

        SecurityEvent tenantBEvent = SecurityEvent.builder()
                .userId("tenant-b-user")
                .sourceIp("10.0.3.1")
                .build();
        tenantBEvent.addMetadata("tenantId", "tenant-b");
        tenantBEvent.addMetadata("scenario", "EXPORT_SURGE");
        tenantBEvent.addMetadata("requestPath", "/api/export");

        ProcessingResult result = processor.processEvent(tenantBEvent, 0.5);

        assertThat(result.getAction()).isEqualTo(ZeroTrustAction.BLOCK.name());
        verify(expertStrategy, times(11)).evaluate(any(SecurityEvent.class));
    }

    @Test
    @DisplayName("Missing userId should return failure result")
    void missingUserId_shouldReturnFailure() {
        // given
        SecurityEvent event = SecurityEvent.builder()
                .userId(null)
                .sourceIp("10.0.0.4")
                .build();

        // when
        ProcessingResult result = processor.processEvent(event, 0.5);

        // then
        assertThat(result.isSuccess()).isFalse();
        assertThat(result.getProcessingPath()).isEqualTo(ProcessingResult.ProcessingPath.COLD_PATH);
    }

    @Test
    @DisplayName("getProcessingMode should return AI_ANALYSIS")
    void getProcessingMode_shouldReturnAiAnalysis() {
        // when
        ProcessingMode mode = processor.getProcessingMode();

        // then
        assertThat(mode).isEqualTo(ProcessingMode.AI_ANALYSIS);
    }
}
