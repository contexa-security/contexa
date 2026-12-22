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
package io.contexa.contexaiam.aiam.labs.resource;

import io.contexa.contexacommon.domain.DiagnosisType;
import io.contexa.contexacommon.domain.TemplateType;
import io.contexa.contexacore.std.llm.gate.ModelServerBusyException;
import io.contexa.contexacore.std.pipeline.PipelineConfiguration;
import io.contexa.contexacore.std.pipeline.PipelineOrchestrator;
import io.contexa.contexaiam.aiam.protocol.context.ResourceNamingContext;
import io.contexa.contexaiam.aiam.protocol.request.ResourceNamingSuggestionRequest;
import io.contexa.contexaiam.aiam.protocol.response.ResourceNamingSuggestionResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Who asks for the failure itself is told it; every other caller still gets an answer without names. */
class ResourceNamingLabTest {

    private final PipelineOrchestrator pipeline = mock(PipelineOrchestrator.class);
    private final ResourceNamingLab lab = new ResourceNamingLab(pipeline);

    @BeforeEach
    void aPipelineWithoutASlot() {
        when(pipeline.execute(any(), any(PipelineConfiguration.class), eq(ResourceNamingSuggestionResponse.class)))
                .thenReturn(Mono.error(new ModelServerBusyException("ollama", "No free slot")));
    }

    @Test
    @DisplayName("a failure asked for reaches the caller")
    void aFailureAskedForReachesTheCaller() {
        ResourceNamingSuggestionRequest request = request();
        request.withParameter("pipelineFailurePolicy", "PROPAGATE_ERROR");

        assertThatThrownBy(() -> lab.processAsync(request).block()).hasStackTraceContaining("No free slot");
    }

    @Test
    @DisplayName("without that wish the answer names every resource as failed, as before")
    void withoutThatWishTheAnswerHasNoNames() {
        ResourceNamingSuggestionResponse answer = lab.processAsync(request()).block();

        assertThat(answer).isNotNull();
        assertThat(answer.getSuggestions()).isEmpty();
        assertThat(answer.getFailedIdentifiers()).containsExactly("/api/users");
    }

    private static ResourceNamingSuggestionRequest request() {
        Map<String, String> resource = Map.of("identifier", "/api/users");
        ResourceNamingSuggestionRequest request = new ResourceNamingSuggestionRequest(
                new ResourceNamingContext.Builder().withResourceBatch(List.of(resource)).build(),
                new TemplateType("ResourceNaming"), new DiagnosisType("ResourceNaming"));
        request.setResources(List.of(ResourceNamingSuggestionRequest.ResourceItem.fromMap(resource)));
        return request;
    }
}
