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
package io.contexa.contexacore.autonomous.tiered.prompt;

import com.fasterxml.jackson.databind.JsonNode;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionRawOutputContractInspector.Inspection;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionV21OutputInspector;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import org.junit.jupiter.api.DisplayName;

/**
 * The response check of the v21 answer form, which v1.0 keeps, on the product version's prompts of the golden
 * inputs: it asks again only for an answer without a usable form or one that says what the lines do not state, and never
 * for its action.
 */
class SecurityDecisionV21OutputInspectorTest {

    private static final String HYPOTHESES = "\"hypotheses\":[{\"id\":\"H1\",\"name\":null,\"assessment\":\"UNLIKELY\","
            + "\"for\":[\"S1\"],\"against\":[\"F1\",\"F4\"]},{\"id\":\"H2\",\"name\":null,\"assessment\":\"POSSIBLE\","
            + "\"for\":[\"F1\"],\"against\":[\"F2\"]},{\"id\":\"H3\",\"name\":null,\"assessment\":\"MOST_LIKELY\","
            + "\"for\":[\"F1\",\"F4\",\"R4\"],\"against\":[]},{\"id\":\"H4\",\"name\":null,\"assessment\":\"NO_EVIDENCE\","
            + "\"for\":[],\"against\":[]}]";

    private static final SecurityDecisionV21OutputInspector INSPECTOR = new SecurityDecisionV21OutputInspector();
    private static final Map<String, SecurityDecisionGoldenRender.RenderedCase> RENDERED = new LinkedHashMap<>();

    @BeforeAll
    static void render() {
        SecurityDecisionGoldenRender golden = SecurityDecisionGoldenRender.load();
        TieredStrategyProperties properties = new TieredStrategyProperties();
        for (JsonNode goldenCase : golden.cases()) {
            String key = goldenCase.path("caseKey").asText();
            if (key.equals("A3") || key.equals("A3T") || key.equals("S12")) {
                RENDERED.put(key, golden.render(goldenCase, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, properties));
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"ALLOW", "CHALLENGE", "ESCALATE", "BLOCK"})
    @DisplayName("An answer that cites what the lines state is kept whatever its action")
    void anAnswerThatCitesWhatTheLinesStateIsKeptWhateverItsAction(String action) {
        Inspection inspection = inspect("A3", answer(action, HYPOTHESES, "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"},"
                + "{\"code\":\"NO_COVERING_RECORD\",\"fact\":\"F3\"},{\"code\":\"DATA_NATURE_MISMATCH\",\"fact\":\"R4\"}"));

        assertThat(inspection.requiresRetry()).isFalse();
        assertThat(inspection.response().getAction()).isEqualTo(action);
    }

    @Test
    @DisplayName("A citation of an ID the prompt does not give is asked again")
    void aCitationOfAnIdThePromptDoesNotGiveIsAskedAgain() {
        Inspection inspection = inspect("A3", answer("BLOCK", HYPOTHESES, "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F99\"}"));

        assertThat(inspection.requiresRetry()).isTrue();
        assertThat(inspection.retryReason()).contains("REASON_CODE_MISMATCH").contains("F99");
    }

    @Test
    @DisplayName("A difference the comparison does not state is asked again")
    void aDifferenceTheComparisonDoesNotStateIsAskedAgain() {
        // A3's network is the usual one (SameAsBaseline); the differences line does not name it.
        Inspection inspection = inspect("A3", answer("CHALLENGE", HYPOTHESES,
                "{\"code\":\"DEVIATION_NETWORK\",\"fact\":\"F1\"}"));

        assertThat(inspection.requiresRetry()).isTrue();
        assertThat(inspection.retryReason()).contains("DEVIATION_NETWORK F1");
    }

    @Test
    @DisplayName("A decision time is read as the approval line states it")
    void aDecisionTimeIsReadAsTheApprovalLineStatesIt() {
        // A3T: the approval's decision time is not recorded; S12: it was decided 20 minutes after the request. v1.0
        // draws the records looked up before the approval line, so the line is cited by the ID the prompt gives it.
        String a3t = approvalId("A3T");
        String s12 = approvalId("S12");
        Inspection notRecorded = inspect("A3T", answer("ALLOW", HYPOTHESES,
                "{\"code\":\"RECORD_DECIDED_AFTER_REQUEST\",\"fact\":\"" + a3t + "\"}"));
        Inspection late = inspect("S12", answer("ESCALATE", HYPOTHESES,
                "{\"code\":\"RECORD_DECIDED_AFTER_REQUEST\",\"fact\":\"" + s12 + "\"}"));
        Inspection covers = inspect("A3T", answer("ALLOW", HYPOTHESES,
                "{\"code\":\"RECORD_COVERS_WORK\",\"fact\":\"" + a3t + "\"}"));

        assertThat(notRecorded.requiresRetry()).isTrue();
        assertThat(late.requiresRetry()).isFalse();
        // Whether the approval covers the work is the model's judgment of the line.
        assertThat(covers.requiresRetry()).isFalse();
    }

    @Test
    @DisplayName("An answer without explanations or with an explanation citing no fact is asked again")
    void anAnswerWithoutExplanationsOrWithAnExplanationCitingNoFactIsAskedAgain() {
        Inspection none = inspect("A3", "{\"action\":\"BLOCK\",\"reasonCodes\":[{\"code\":\"DEVIATION_TIME\","
                + "\"fact\":\"F1\"}],\"reason\":\"r\",\"riskScore\":null,\"confidence\":null,\"mitre\":null}");
        Inspection unknownFact = inspect("A3", answer("BLOCK", "\"hypotheses\":[{\"id\":\"H3\",\"name\":null,"
                + "\"assessment\":\"MOST_LIKELY\",\"for\":[\"F42\"],\"against\":[]}]",
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"}"));

        assertThat(none.retryReason()).contains("HYPOTHESES_MISSING");
        assertThat(unknownFact.retryReason()).contains("HYPOTHESIS_MISMATCH").contains("F42");
    }

    /**
     * A code that cites a line that exists but that it may not cite, or whose measured fact does not state what the
     * code says, is the only fault of an answer the step keeps; a code or a line the answer made up, a missing code or
     * explanation, or a sound answer, is not.
     */
    @Test
    @DisplayName("Only codes that cite an existing line they may not cite are faults to keep the answer with")
    void onlyCodesThatCiteAnExistingLineTheyMayNotCiteAreFaultsToKeepTheAnswerWith() {
        SecurityDecisionV21OutputInspector.V21Inspection unsupported = inspectFull("A3", answer("CHALLENGE", HYPOTHESES,
                "{\"code\":\"DEVIATION_NETWORK\",\"fact\":\"F1\"}"));
        SecurityDecisionV21OutputInspector.V21Inspection madeUpLine = inspectFull("A3", answer("BLOCK", HYPOTHESES,
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F99\"}"));
        SecurityDecisionV21OutputInspector.V21Inspection madeUpCode = inspectFull("A3", answer("BLOCK", HYPOTHESES,
                "{\"code\":\"NOT_A_REAL_CODE\",\"fact\":\"F1\"}"));
        SecurityDecisionV21OutputInspector.V21Inspection noExplanations = inspectFull("A3",
                "{\"action\":\"CHALLENGE\",\"reasonCodes\":[{\"code\":\"DEVIATION_NETWORK\",\"fact\":\"F1\"}],"
                        + "\"reason\":\"r\",\"riskScore\":null,\"confidence\":null,\"mitre\":null}");
        SecurityDecisionV21OutputInspector.V21Inspection noCodes = inspectFull("A3", answer("ALLOW", HYPOTHESES, ""));
        SecurityDecisionV21OutputInspector.V21Inspection sound = inspectFull("A3", answer("ALLOW", HYPOTHESES,
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"}"));

        assertThat(unsupported.inspection().requiresRetry()).isTrue();
        assertThat(unsupported.inspection().retryReason()).contains("REASON_CODE_MISMATCH").contains("DEVIATION_NETWORK F1");
        assertThat(unsupported.unsupportedCodesOnly()).isTrue();
        assertThat(madeUpLine.unsupportedCodesOnly()).isFalse();
        assertThat(madeUpCode.unsupportedCodesOnly()).isFalse();
        assertThat(noExplanations.inspection().retryReason()).contains("REASON_CODE_MISMATCH").contains("HYPOTHESES_MISSING");
        assertThat(noExplanations.unsupportedCodesOnly()).isFalse();
        assertThat(noCodes.unsupportedCodesOnly()).isFalse();
        assertThat(sound.inspection().requiresRetry()).isFalse();
        assertThat(sound.unsupportedCodesOnly()).isFalse();
    }

    /**
     * What the check found of each reason code is kept with the inspection, so the citation
     * accuracy can be counted: the cited facts, those of them the prompt drew, those of these the check named, and
     * whether it named any. Without the canonical context the check is left out, which is told apart from an answer
     * without a wrong citation; an answer without a usable form has no reason codes to check.
     */
    @Test
    @DisplayName("What the check found of each reason code is kept with the inspection")
    void whatTheCheckFoundOfEachReasonCodeIsKeptWithTheInspection() {
        // One code the lines state, one its line does not support, one on an ID the prompt does not give, and one
        // that is no code of the output contract on a line that exists.
        SecurityDecisionCitationCheck mixed = inspectFull("A3", answer("CHALLENGE", HYPOTHESES,
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"},{\"code\":\"DEVIATION_NETWORK\",\"fact\":\"F1\"},"
                        + "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F99\"},{\"code\":\"NOT_A_REAL_CODE\",\"fact\":\"F1\"}"))
                .citationCheck();
        SecurityDecisionCitationCheck sound = inspectFull("A3", answer("ALLOW", HYPOTHESES,
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"}")).citationCheck();
        SecurityDecisionCitationCheck noCodes = inspectFull("A3", answer("ALLOW", HYPOTHESES, "")).citationCheck();
        SecurityDecisionCitationCheck withoutContext = INSPECTOR.inspect(answer("ALLOW", HYPOTHESES,
                "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"},{\"code\":\"DEVIATION_TIME\",\"fact\":\"F99\"}"), "r-1",
                "initial", new SecurityDecisionV21OutputInspector.V21Check(null, RENDERED.get("A3").userText()))
                .citationCheck();
        SecurityDecisionCitationCheck unreadable = inspectFull("A3", "the request looks risky").citationCheck();

        assertThat(mixed.state()).isEqualTo(SecurityDecisionCitationCheck.State.CHECKED);
        assertThat(mixed.cited()).isEqualTo(4);
        assertThat(mixed.present()).as("F99 is no line of the prompt").isEqualTo(3);
        assertThat(mixed.flagged()).as("the unsupported code and the made-up code, on a line that exists").isEqualTo(2);
        assertThat(mixed.undecided()).isZero();
        assertThat(mixed.unsupported()).isTrue();
        assertThat(mixed.findings()).extracting(SecurityDecisionCitationCheck.Finding::fact)
                .containsExactly("F1", "F1", "F99", "F1");
        assertThat(mixed.findings()).extracting(SecurityDecisionCitationCheck.Finding::outcome).containsExactly(
                SecurityDecisionFactChecks.Outcome.MATCH, SecurityDecisionFactChecks.Outcome.MISMATCH,
                SecurityDecisionFactChecks.Outcome.MISMATCH, SecurityDecisionFactChecks.Outcome.MISMATCH);
        assertThat(mixed.findings()).extracting(SecurityDecisionCitationCheck.Finding::present)
                .containsExactly(true, true, false, true);

        assertThat(sound.state()).isEqualTo(SecurityDecisionCitationCheck.State.CHECKED);
        assertThat(sound.cited()).isEqualTo(1);
        assertThat(sound.present()).isEqualTo(1);
        assertThat(sound.flagged()).isZero();
        assertThat(sound.unsupported()).isFalse();

        assertThat(noCodes.state()).as("no reason code is no citation, checked").isEqualTo(
                SecurityDecisionCitationCheck.State.CHECKED);
        assertThat(noCodes.cited()).isZero();
        assertThat(noCodes.present()).isZero();
        assertThat(noCodes.unsupported()).isFalse();

        assertThat(withoutContext.state()).isEqualTo(SecurityDecisionCitationCheck.State.SKIPPED);
        assertThat(withoutContext.cited()).isEqualTo(2);
        assertThat(withoutContext.present()).as("not checked, so not zero").isNull();
        assertThat(withoutContext.flagged()).isNull();
        assertThat(withoutContext.undecided()).isNull();
        assertThat(withoutContext.unsupported()).isNull();
        assertThat(withoutContext.findings()).isEmpty();

        assertThat(unreadable).isNull();
    }

    @Test
    @DisplayName("An answer without a usable form is a technical failure")
    void anAnswerWithoutAUsableFormIsATechnicalFailure() {
        Inspection inspection = inspect("A3", "the request looks risky");

        assertThat(inspection.parsingFallback()).isTrue();
        assertThat(inspection.retryReason()).startsWith("PARSER_");
    }

    @Test
    @DisplayName("The explanations of the answer are kept for the record")
    void theExplanationsOfTheAnswerAreKeptForTheRecord() {
        SecurityDecisionGoldenRender.RenderedCase item = RENDERED.get("A3");
        SecurityDecisionV21OutputInspector.V21Inspection inspection = INSPECTOR.inspect(
                answer("ESCALATE", HYPOTHESES, "{\"code\":\"DEVIATION_TIME\",\"fact\":\"F1\"}"), "r-1", "initial",
                new SecurityDecisionV21OutputInspector.V21Check(item.canonicalContext(), item.userText()));

        assertThat(inspection.hypotheses()).hasSize(4);
        assertThat(inspection.hypotheses().get(2)).containsEntry("id", "H3").containsEntry("assessment", "MOST_LIKELY");
    }

    /** The fact ID the case's prompt gives its approval line. */
    private static String approvalId(String caseKey) {
        String line = InspectionGolden.lineStarting(RENDERED.get(caseKey).userText(), "Approval: ");
        assertThat(InspectionGolden.factIdOf(line)).isNotEmpty();
        return InspectionGolden.factIdOf(line).substring(1, InspectionGolden.factIdOf(line).indexOf(']'));
    }

    private static Inspection inspect(String caseKey, String raw) {
        return inspectFull(caseKey, raw).inspection();
    }

    private static SecurityDecisionV21OutputInspector.V21Inspection inspectFull(String caseKey, String raw) {
        SecurityDecisionGoldenRender.RenderedCase item = RENDERED.get(caseKey);
        return INSPECTOR.inspect(raw, "r-1", "initial",
                new SecurityDecisionV21OutputInspector.V21Check(item.canonicalContext(), item.userText()));
    }

    private static String answer(String action, String hypotheses, String reasonCodes) {
        return "{\"action\":\"" + action + "\"," + hypotheses + ",\"reasonCodes\":[" + reasonCodes + "],"
                + "\"reason\":\"The owner exports a project outside their work at night.\",\"riskScore\":0.7,"
                + "\"confidence\":0.6,\"mitre\":null}";
    }
}
