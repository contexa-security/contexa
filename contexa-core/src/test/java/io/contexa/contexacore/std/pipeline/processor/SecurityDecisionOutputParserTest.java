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
package io.contexa.contexacore.std.pipeline.processor;

import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponseLite;
import io.contexa.contexacore.std.pipeline.PipelineExecutionContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityDecisionOutputParserTest {

    private final SecurityDecisionOutputParser parser = new SecurityDecisionOutputParser();

    /** The output contract v3 response: action, reason codes with fact IDs, reason, nullable audit fields. */
    @Test
    @DisplayName("Parse should read the output contract v3 response")
    void parseShouldReadTheOutputContractV3Response() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-v3");

        SecurityDecisionResponseLite result = parser.parse("""
                {"action":"CHALLENGE","reasonCodes":[{"code":"deviation_time","fact":"f1"},\
                {"code":"MIN_P3_POLICY_NOT_SATISFIED","fact":"F4"},{"fact":"F2"}],\
                "reason":"The 03:00 export differs from usual and no record covers it.",\
                "riskScore":null,"confidence":0.8,"mitre":["T1567","T1078"]}
                """, context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(result.getReasonCodes()).containsExactly(
                new SecurityDecisionOutputContract.Citation("DEVIATION_TIME", "F1"),
                new SecurityDecisionOutputContract.Citation("MIN_P3_POLICY_NOT_SATISFIED", "F4"));
        assertThat(result.getReasoning()).isEqualTo("The 03:00 export differs from usual and no record covers it.");
        assertThat(result.getRiskScore()).isNull();
        assertThat(result.getConfidence()).isEqualTo(0.8d);
        assertThat(result.getMitre()).isEqualTo("T1567, T1078");
        assertThat(context.getMetadata("securityDecisionReasonCodeCount", Integer.class)).isEqualTo(2);
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("NONE");
    }

    /** A v19 response has no reason codes. */
    @Test
    @DisplayName("Parse should leave the reason codes of a v19 response empty")
    void parseShouldLeaveTheReasonCodesOfAV19ResponseEmpty() {
        SecurityDecisionResponseLite result = parser.parse(
                "{\"action\":\"ALLOW\",\"reasoning\":\"Known session context supports the read request.\"}",
                new PipelineExecutionContext("parse-v19"));

        assertThat(result.getReasonCodes()).isEmpty();
        assertThat(result.getReasoning()).isEqualTo("Known session context supports the read request.");
    }

    @Test
    @DisplayName("Parse should use valid JSON values")
    void parseShouldUseValidJsonValues() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-valid");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "ALLOW",
                  "confidence": 0.82,
                  "riskScore": 0.18,
                  "reasoning": "Known session context supports the read request.",
                  "mitre": "UNKNOWN",
                  "evidenceRefs": ["session"]
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(result.getConfidence()).isEqualTo(0.82d);
        assertThat(result.getRiskScore()).isEqualTo(0.18d);
        assertThat(result.getReasoning()).isEqualTo("Known session context supports the read request.");
        assertThat(context.getMetadata("securityDecisionOutputRepairApplied", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("NONE");
        assertThat(context.getMetadata("securityDecisionSyntheticDefaultFields", List.class)).isEmpty();
    }

    @Test
    @DisplayName("Parse should preserve blank optional scores and metadata")
    void parseShouldPreserveBlankOptionalScoresAndMetadata() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-score-string");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "ALLOW",
                  "confidence": "0.9",
                  "mitre": "",
                  "reasoning": "The request matches the currently observed read context.",
                  "riskScore": ""
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(result.getConfidence()).isEqualTo(0.9d);
        assertThat(result.getRiskScore()).isNull();
        assertThat(result.getMitre()).isNull();
        assertThat(context.getMetadata("securityDecisionOutputRepairApplied", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionSyntheticDefaultFields", List.class)).isEmpty();
    }

    @Test
    @DisplayName("Parse should recover core fields from truncated JSON")
    void parseShouldRecoverCoreFieldsFromTruncatedJson() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-truncated");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "ALLOW",
                  "confidence": 0.9,
                  "mitre": "",
                  "reasoning": "The current request has known identity and low privilege scope.",
                  "riskScore":
                """, context);

        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(result.getReasoning()).isEqualTo("The current request has known identity and low privilege scope.");
        assertThat(result.getRiskScore()).isNull();
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("TRUNCATED_JSON");
        assertThat(context.getMetadata("securityDecisionParsingFallbackApplied", Boolean.class)).isFalse();
    }

    @Test
    @DisplayName("Parse should fail closed when action is missing")
    void parseShouldFailClosedWhenActionIsMissing() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-missing-action");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "reasoning": "The model omitted the required action field.",
                  "riskScore": 0.2
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(result.getReasoning()).isEqualTo("The model omitted the required action field.");
        assertThat(result.getRiskScore()).isEqualTo(0.2d);
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isFalse();
        assertThat(context.getMetadata("syntheticSecurityDecisionApplied", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionFallbackAction", String.class)).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class))
                .isEqualTo("ACTION_MISSING");
        assertThat(context.getMetadata("securityDecisionSyntheticDefaultFields", List.class))
                .isEmpty();
    }

    @Test
    @DisplayName("Parse should distinguish invalid action from missing action")
    void parseShouldDistinguishInvalidActionFromMissingAction() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-invalid-action");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "RETRY_LATER",
                  "reasoning": "The model returned an unsupported action.",
                  "riskScore": 0.4,
                  "confidence": 0.5,
                  "mitre": "UNKNOWN",
                  "evidenceRefs": ["session"]
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class))
                .isEqualTo("ACTION_FORMAT_INVALID");
    }

    @Test
    @DisplayName("Parse should normalize one decorated canonical action")
    void parseShouldNormalizeOneDecoratedCanonicalAction() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-decorated-action");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "ALLOW_WITH_ADDITIONAL_CONTEXT",
                  "reasoning": "Current authorization and resource facts support access."
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("ALLOW");
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionParsingFallbackApplied", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionOutputRepairApplied", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionActionCandidate", String.class))
                .isEqualTo("ALLOW_WITH_ADDITIONAL_CONTEXT");
    }

    @Test
    @DisplayName("Parse should fail closed for ambiguous decorated actions")
    void parseShouldFailClosedForAmbiguousDecoratedActions() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-ambiguous-action");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "ALLOW_OR_CHALLENGE",
                  "reasoning": "The model returned more than one action."
                }
                """, context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class))
                .isEqualTo("ACTION_FORMAT_INVALID");
    }

    @ParameterizedTest
    @DisplayName("Parse should fail closed for negated decorated actions")
    @ValueSource(strings = {"NOT ALLOW", "DO_NOT_ALLOW", "don't allow", "DON\u2019T ALLOW", "Never allow", "NO ALLOW", "do not block"})
    void parseShouldFailClosedForNegatedDecoratedActions(String negatedAction) {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-negated-action");

        SecurityDecisionResponseLite result = parser.parse(
                "{\"action\": \"" + negatedAction + "\", \"reasoning\": \"The model negated the action token.\"}",
                context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionParsingFallbackApplied", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionFallbackAction", String.class)).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("securityDecisionFallbackReason", String.class))
                .isEqualTo("ACTION_FORMAT_INVALID");
    }

    @ParameterizedTest
    @DisplayName("Parse should keep normalizing plain decorated actions")
    @CsvSource(delimiter = '|', value = {"ALLOW.|ALLOW", "Action: BLOCK|BLOCK", "**ESCALATE**|ESCALATE"})
    void parseShouldKeepNormalizingPlainDecoratedActions(String decoratedAction, String expectedAction) {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-plain-decorated-action");

        SecurityDecisionResponseLite result = parser.parse(
                "{\"action\": \"" + decoratedAction + "\", \"reasoning\": \"The model decorated the action token.\"}",
                context);

        assertThat(result.getAction()).isEqualTo(expectedAction);
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isTrue();
        assertThat(context.getMetadata("securityDecisionParsingFallbackApplied", Boolean.class)).isFalse();
    }

    @Test
    @DisplayName("Parse should fail closed for empty response")
    void parseShouldFailClosedForEmptyResponse() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-empty");

        SecurityDecisionResponseLite result = parser.parse("", context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(result.getReasoning()).isNull();
        assertThat(result.getRiskScore()).isNull();
        assertThat(result.getConfidence()).isNull();
        assertThat(result.getMitre()).isNull();
        assertThat(result.getEvidenceRefs()).isEmpty();
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("EMPTY_RESPONSE");
        assertThat(context.getMetadata("llmDecisionPresent", Boolean.class)).isFalse();
        assertThat(context.getMetadata("securityDecisionSyntheticDefaultFields", List.class))
                .isEmpty();
    }

    @Test
    @DisplayName("Parse should preserve model unavailable failure for empty raw result")
    void parseShouldPreserveModelUnavailableFailureForEmptyRawResult() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-model-unavailable");
        context.addMetadata("securityDecisionParseFailureCategory", "MODEL_UNAVAILABLE");

        SecurityDecisionResponseLite result = parser.parse("", context);

        assertThat(result.getAction()).isEqualTo("CHALLENGE");
        assertThat(context.getMetadata("securityDecisionParseFailureCategory", String.class)).isEqualTo("MODEL_UNAVAILABLE");
        assertThat(context.getMetadata("securityDecisionFallbackAction", String.class)).isEqualTo("CHALLENGE");
    }
    @Test
    @DisplayName("Parse should preserve detailed official evidence refs")
    void parseShouldPreserveDetailedOfficialEvidenceRefs() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-detailed-refs");

        SecurityDecisionResponseLite result = parser.parse("""
                {
                  "action": "CHALLENGE",
                  "confidence": 0.64,
                  "riskScore": 0.62,
                  "reasoning": "fresh verification is required before allowing access; challenge is safer than allow with limited baseline",
                  "mitre": "UNKNOWN",
                  "evidenceRefs": ["verification.required", "mfa.freshness.stale", "authorization.policy.allow_after_verification", "baseline.status.insufficient", "baseline.confidence.low"]
                }
                """, context);

        assertThat(result.getEvidenceRefs()).contains(
                "verification.required",
                "mfa.freshness.stale",
                "authorization.policy.allow_after_verification",
                "baseline.status.insufficient",
                "baseline.confidence.low");
        assertThat(result.getEvidenceRefs()).doesNotContain("baseline");
        assertThat(context.getMetadata("securityDecisionEvidenceRefsPresent", Boolean.class)).isTrue();
    }

    /** The empty answer of a contract violation left after the retry takes the fallback the step chose. */
    @Test
    @DisplayName("An empty answer after a contract violation takes the fallback the step chose")
    void anEmptyAnswerAfterAContractViolationTakesTheFallbackTheStepChose() {
        PipelineExecutionContext violation = new PipelineExecutionContext("parse-contract-fallback");
        violation.addMetadata(SecurityDecisionRawOutputContractInspector.CONTRACT_FALLBACK_ACTION, "ESCALATE");
        PipelineExecutionContext outage = new PipelineExecutionContext("parse-outage");

        SecurityDecisionResponseLite escalated = parser.parse("", violation);
        SecurityDecisionResponseLite challenged = parser.parse("", outage);

        assertThat(escalated.getAction()).isEqualTo("ESCALATE");
        assertThat(violation.getMetadata("securityDecisionFallbackAction", String.class)).isEqualTo("ESCALATE");
        assertThat(challenged.getAction()).isEqualTo("CHALLENGE");
    }

    /** The answer the decision was read from is kept as it came. */
    @Test
    @DisplayName("The answer the decision was read from is kept")
    void theAnswerTheDecisionWasReadFromIsKept() {
        PipelineExecutionContext context = new PipelineExecutionContext("parse-raw-output");
        String raw = "{\"action\":\"ALLOW\",\"reason\":\"Approved transfer within the usual scope.\"}";

        parser.parse(raw, context);

        assertThat(context.getMetadata("securityDecisionRawOutput", String.class)).isEqualTo(raw);
    }
}
