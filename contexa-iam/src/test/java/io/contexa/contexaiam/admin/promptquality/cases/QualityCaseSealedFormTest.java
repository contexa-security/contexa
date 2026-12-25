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
package io.contexa.contexaiam.admin.promptquality.cases;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordCounts;
import io.contexa.contexacore.std.components.prompt.quality.QualityCase;
import io.contexa.contexacore.std.components.prompt.quality.QualityCaseInput;
import io.contexa.contexacore.verification.evidence.CanonicalSecurityContextSerializer;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackage;
import io.contexa.contexacore.verification.replay.SealedDecisionReplayInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A labelled case made of a sealed decision is the input that decision had: the counted past records and the decisions
 * that did not allow come with it, from the place the package keeps them in, and its replay reads both.
 */
class QualityCaseSealedFormTest {

    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();
    private static final String COUNTS = """
            {"action":"WRITE","entryPoint":"POST /api/work-orders/{key}/update","sameTarget":2,
             "sameTargetLast":"2026-11-16T11:56","otherTargets":5,"otherTargetsLast":"2026-11-18T09:30",
             "targetNotKnown":0,"entryPointRecords":7}""";
    private static final String DENIED = """
            [{"at":"2026-11-16T11:56:37","actionFamily":"WRITE","target":"key=WO1","decidedAction":"CHALLENGE",
              "outcome":"not verified, as no check was asked for it"}]""";

    @Test
    @DisplayName("A case of a sealed decision keeps its past record counts and denied decisions, and so does its replay")
    void aCaseOfASealedDecisionKeepsItsPastRecordCountsAndDeniedDecisions() {
        SealedEvidencePackage sealed = decision("{\"promptPastRecordCounts\":" + COUNTS
                + ",\"promptPastDeniedDecisions\":" + DENIED + "}");

        QualityCaseInput input = QualityCaseSealedForm.input(sealed, null, null, JSON);
        QualityCase item = mock(QualityCase.class);
        when(item.key()).thenReturn("operation-1");
        when(item.input()).thenReturn(input);
        SealedEvidencePackage form = QualityCaseSealedForm.sealed(item);
        Map<String, Object> replayed = SealedDecisionReplayInputs.of(form, "replay-1", JSON,
                new CanonicalSecurityContextSerializer(JSON)).event().getMetadata();

        assertThat(input.pastDeniedDecisions()).isEqualTo(JSON.readTree(DENIED));
        assertThat(input.ragResults().path("ragRetrievalState").asText()).isEqualTo("ZERO_RESULTS");
        assertThat(PastRecordCounts.fromMetadata(replayed.get(PastRecordCounts.EVENT_METADATA_KEY)))
                .isEqualTo(PastRecordCounts.fromMetadata(JSON.convertValue(JSON.readTree(COUNTS), Map.class))).isNotNull();
        assertThat(PastDeniedDecisions.fromMetadata(replayed.get(PastDeniedDecisions.EVENT_METADATA_KEY)).entries())
                .singleElement().satisfies(entry -> assertThat(entry.target()).isEqualTo("key=WO1"));
        assertThat(QualityCaseSealedForm.input(form, null, null, JSON)).as("the form of the case is the case again")
                .isEqualTo(input);
    }

    @Test
    @DisplayName("A decision sealed without them makes a case without them")
    void aDecisionSealedWithoutThemMakesACaseWithoutThem() {
        QualityCaseInput input = QualityCaseSealedForm.input(decision("{\"promptVersion\":\"v1.2.0\"}"), null, null, JSON);

        assertThat(input.pastDeniedDecisions()).isNull();
        assertThat(input.ragResults().has(PastRecordCounts.EVENT_METADATA_KEY)).isFalse();
    }

    private static SealedEvidencePackage decision(String executionMetadata) {
        SealedEvidencePackage sealed = new SealedEvidencePackage();
        sealed.setPackageId("package-1");
        sealed.setCorrelationId("request-1");
        sealed.setCanonicalContextJson("{}");
        sealed.setRequestFactsJson("{\"userId\":\"alice\",\"requestId\":\"request-1\"}");
        sealed.setRagResultsJson("{\"ragRetrievalState\":\"ZERO_RESULTS\"}");
        sealed.setPromptExecutionMetadataJson(executionMetadata);
        return sealed;
    }
}
