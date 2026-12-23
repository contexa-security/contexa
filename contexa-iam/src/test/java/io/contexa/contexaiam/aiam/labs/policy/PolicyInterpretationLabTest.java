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
package io.contexa.contexaiam.aiam.labs.policy;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.pipeline.PipelineConfiguration;
import io.contexa.contexacore.std.pipeline.PipelineOrchestrator;
import io.contexa.contexaiam.aiam.components.prompt.PolicyInterpretationTemplate;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.protocol.request.PolicyInterpretationRequest;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PolicyInterpretationLabTest {

    private final PipelineOrchestrator orchestrator = mock(PipelineOrchestrator.class);
    private final PolicyInterpretationLab lab = new PolicyInterpretationLab(orchestrator);
    private final PolicyInterpretationRequest request =
            new PolicyInterpretationRequest(new PolicyContext.Builder().build(), "Only the finance team may view this");

    /** What the pipeline hands back is only cast to the type asked for, as it is at run time. */
    @SuppressWarnings({"unchecked", "rawtypes"})
    private PolicyInterpretationResponse answered(Object answer) {
        when(orchestrator.execute(any(), any(PipelineConfiguration.class), eq(PolicyInterpretationResponse.class)))
                .thenReturn((Mono) Mono.just(answer));
        return lab.processAsync(request).block();
    }

    @Test
    @DisplayName("the request is read the same way each time, in the shape of a reading, with nothing looked up for it")
    void theCall() throws Exception {
        PolicyReading.Clause clause = new PolicyReading.Clause(List.of("the finance team"), List.of(), "view this", "allow");

        assertThat(answered(new PolicyInterpretationResponse(List.of(clause))).reading().clauses()).containsExactly(clause);

        assertThat(request.getParameters()).containsEntry("temperature", 0.0).containsEntry("maxTokens", 600)
                .containsEntry("disableOllamaThinking", true)
                .containsEntry(ExecutionContext.OUTPUT_SCHEMA, PolicyInterpretationTemplate.OUTPUT_SCHEMA);
        ArgumentCaptor<PipelineConfiguration> configuration = ArgumentCaptor.forClass(PipelineConfiguration.class);
        verify(orchestrator).execute(any(), configuration.capture(), eq(PolicyInterpretationResponse.class));
        assertThat(configuration.getValue().getSteps()).doesNotContain(PipelineConfiguration.PipelineStep.CONTEXT_RETRIEVAL);
        JsonNode schema = ContexaJsonMappers.mapper().readTree(PolicyInterpretationTemplate.OUTPUT_SCHEMA);
        assertThat(schema.at("/properties/clauses/items/properties/mode/enum/1").asString()).isEqualTo("block");
    }

    @Test
    @DisplayName("an answer that is no reading is told from a reading that says nothing")
    void noReading() {
        assertThat(answered(Map.of("error", "cut off")).getClauses()).isNull();
        assertThat(answered("cut off").getClauses()).isNull();
        assertThat(answered(new PolicyInterpretationResponse(List.of())).getClauses()).isEmpty();
    }
}
