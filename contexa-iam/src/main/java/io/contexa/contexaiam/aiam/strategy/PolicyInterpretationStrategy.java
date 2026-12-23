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
package io.contexa.contexaiam.aiam.strategy;

import io.contexa.contexacommon.domain.DiagnosisType;
import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacore.std.labs.AILabFactory;
import io.contexa.contexacore.std.strategy.AbstractAIStrategy;
import io.contexa.contexacore.std.strategy.DiagnosisException;
import io.contexa.contexaiam.aiam.components.prompt.PolicyInterpretationTemplate;
import io.contexa.contexaiam.aiam.labs.policy.PolicyInterpretationLab;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.protocol.request.PolicyInterpretationRequest;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;
import reactor.core.publisher.Mono;

/** Sends a policy request to the lab that reads it. */
public class PolicyInterpretationStrategy extends AbstractAIStrategy<PolicyContext, PolicyInterpretationResponse> {

    public PolicyInterpretationStrategy(AILabFactory labFactory) {
        super(labFactory);
    }

    @Override
    public DiagnosisType getSupportedType() {
        return new DiagnosisType(PolicyInterpretationTemplate.PROMPT);
    }

    @Override
    public int getPriority() {
        return 10;
    }

    @Override
    protected void validateRequest(AIRequest<PolicyContext> request) throws DiagnosisException {
        if (!(request instanceof PolicyInterpretationRequest reading) || reading.getNaturalLanguageQuery() == null
                || reading.getNaturalLanguageQuery().isBlank()) {
            throw new DiagnosisException("POLICY_INTERPRETATION", "MISSING_REQUIREMENT", "A policy request to read is required");
        }
    }

    @Override
    protected Class<?> getLabType() {
        return PolicyInterpretationLab.class;
    }

    @Override
    protected Object convertLabRequest(AIRequest<PolicyContext> request) {
        return request;
    }

    @Override
    protected PolicyInterpretationResponse processLabExecution(Object lab, Object labRequest, AIRequest<PolicyContext> request) {
        return ((PolicyInterpretationLab) lab).process((PolicyInterpretationRequest) labRequest);
    }

    @Override
    protected Mono<PolicyInterpretationResponse> processLabExecutionAsync(Object lab, Object labRequest, AIRequest<PolicyContext> request) {
        return ((PolicyInterpretationLab) lab).processAsync((PolicyInterpretationRequest) labRequest);
    }
}
