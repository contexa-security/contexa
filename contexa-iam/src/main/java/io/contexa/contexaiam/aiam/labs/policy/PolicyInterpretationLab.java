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

import io.contexa.contexacommon.domain.LabSpecialization;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.StructuredOutputMode;
import io.contexa.contexacore.std.pipeline.PipelineConfiguration;
import io.contexa.contexacore.std.pipeline.PipelineOrchestrator;
import io.contexa.contexaiam.aiam.components.prompt.PolicyInterpretationTemplate;
import io.contexa.contexaiam.aiam.labs.AbstractIAMLab;
import io.contexa.contexaiam.aiam.protocol.request.PolicyInterpretationRequest;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

/**
 * Has the model read a policy request. Nothing is looked up for the prompt: documents or policies beside the request
 * would only give the model words the administrator did not write.
 */
@Slf4j
public class PolicyInterpretationLab extends AbstractIAMLab<PolicyInterpretationRequest, PolicyInterpretationResponse> {

    private static final int MAX_ANSWER_TOKENS = 600;

    private final PipelineOrchestrator orchestrator;

    public PolicyInterpretationLab(PipelineOrchestrator orchestrator) {
        super("PolicyInterpretation", "1.0", LabSpecialization.POLICY_GENERATION);
        this.orchestrator = orchestrator;
    }

    @Override
    protected PolicyInterpretationResponse doProcess(PolicyInterpretationRequest request) {
        return read(request).block();
    }

    @Override
    protected Mono<PolicyInterpretationResponse> doProcessAsync(PolicyInterpretationRequest request) {
        return read(request);
    }

    private Mono<PolicyInterpretationResponse> read(PolicyInterpretationRequest request) {
        // The same request has to be read the same way each time.
        request.withParameter("temperature", 0.0);
        request.withParameter("seed", 1);
        request.withParameter("maxTokens", MAX_ANSWER_TOKENS);
        request.withParameter("disableOllamaThinking", true);
        request.withParameter("structuredOutputMode", StructuredOutputMode.LEGACY_RAW.name());
        request.withParameter(ExecutionContext.OUTPUT_SCHEMA, PolicyInterpretationTemplate.OUTPUT_SCHEMA);
        PipelineConfiguration configuration = PipelineConfiguration.builder()
                .addStep(PipelineConfiguration.PipelineStep.PREPROCESSING)
                .addStep(PipelineConfiguration.PipelineStep.PROMPT_GENERATION)
                .addStep(PipelineConfiguration.PipelineStep.LLM_EXECUTION)
                .addStep(PipelineConfiguration.PipelineStep.RESPONSE_PARSING)
                .addStep(PipelineConfiguration.PipelineStep.POSTPROCESSING)
                .build();
        // An answer that is no reading comes back as a map or a text. It is told from an empty reading, which would look
        // like a request that says nothing.
        return orchestrator.execute(request, configuration, PolicyInterpretationResponse.class)
                .cast(Object.class)
                .map(answer -> answer instanceof PolicyInterpretationResponse response ? response : new PolicyInterpretationResponse(null))
                .doOnError(error -> log.error("Reading a policy request failed", error));
    }
}
