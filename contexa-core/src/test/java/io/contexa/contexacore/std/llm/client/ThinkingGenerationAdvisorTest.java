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
package io.contexa.contexacore.std.llm.client;

import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.messages.part.OpaquePayload;
import org.springframework.ai.chat.messages.part.ReasoningPart;
import org.springframework.ai.chat.messages.part.StreamingParts;
import org.springframework.ai.chat.metadata.ChatGenerationMetadata;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.Prompt;
import reactor.core.publisher.Flux;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Claude Haiku 5.5 answers with its thinking first. In Spring AI 2.1 a call returns the thinking and the answer in one
 * generation (the thinking is a ReasoningPart that carries its signature) and a stream sends the thinking as chunks of
 * their own: thinking text, then the signature (a ReasoningPart with a signature payload), or a redacted block (a
 * ReasoningPart with a redacted payload). Spring AI's entity conversion, output validation and streamed content read
 * the answer text; next to the model call the advisor leaves out the chunks and generations that are thinking alone.
 * The shapes here are the ones Spring AI 2.1's AnthropicChatModel builds (partChunk, thinkingReasoningPart,
 * redactedReasoningPart); the earlier shape, thinking as a generation of its own marked by a "signature" metadata
 * key, is not sent by Spring AI 2.1.
 */
class ThinkingGenerationAdvisorTest {

    record Verdict(String action) {
    }

    @Test
    @DisplayName("The entity is converted from the answer of a generation that also holds the thinking")
    void theEntityIsConvertedFromTheAnswerNotFromTheThinking() {
        ChatModel model = model(response(thinkingAndAnswer("The user exports at night; check the approval.",
                "{\"action\":\"ALLOW\"}", "end_turn")));

        Verdict verdict = ChatClient.builder(model).defaultAdvisors(ThinkingGenerationAdvisor.INSTANCE).build()
                .prompt("decide").call().entity(Verdict.class);

        assertThat(verdict).isEqualTo(new Verdict("ALLOW"));
    }

    @Test
    @DisplayName("Thinking alone leaves one empty answer that keeps the thinking's finish reason")
    void thinkingAloneLeavesAnEmptyAnswerWithItsFinishReason() {
        ChatModel model = model(response(thinkingOnly("The user exports at night; check")));

        ChatResponse response = ChatClient.builder(model).defaultAdvisors(ThinkingGenerationAdvisor.INSTANCE).build()
                .prompt("decide").call().chatResponse();

        assertThat(response.getResults()).hasSize(1);
        assertThat(response.getResult().getOutput().getText()).isEmpty();
        assertThat(response.getResult().getOutput().getReasoning()).isEmpty();
        assertThat(response.getResult().getMetadata().getFinishReason()).isEqualTo("max_tokens");
    }

    @Test
    @DisplayName("Streamed content carries no thinking: text, signature and redacted chunks stay out")
    void streamedContentCarriesNoThinking() {
        ChatModel model = streamingModel(Flux.just(
                response(thinkingTextChunk("Checking the approval first.")),
                response(signatureChunk("sig-1")),
                response(redactedChunk("opaque-1")),
                response(answer("{\"action\":", null)),
                response(answer("\"ALLOW\"}", "end_turn"))));

        List<String> parts = ChatClient.builder(model).defaultAdvisors(ThinkingGenerationAdvisor.INSTANCE).build()
                .prompt("decide").stream().content().collectList().block();

        assertThat(String.join("", parts)).isEqualTo("{\"action\":\"ALLOW\"}");
    }

    @Test
    @DisplayName("The orchestrator converts an entity from the answer of a generation that also holds the thinking")
    void theOrchestratorConvertsAnEntityFromTheAnswer() {
        ChatModel model = model(response(thinkingAndAnswer("Approval present.", "{\"action\":\"ALLOW\"}", "end_turn")));
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(selecting(model), null,
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());

        Verdict verdict = orchestrator.executeEntity(ExecutionContext.from(new Prompt("decide")), Verdict.class).block();

        assertThat(verdict).isEqualTo(new Verdict("ALLOW"));
    }

    @Test
    @DisplayName("A signature chunk is thinking by its payload alone, without the deprecated metadata key")
    void aSignatureChunkIsThinkingByItsPayload() {
        AssistantMessage chunk = AssistantMessage.builder()
                .part(StreamingParts.partial(signed("", "sig-1"), 0)).build();

        assertThat(ThinkingGenerationAdvisor.isThinking(chunk)).isTrue();
    }

    @Test
    @DisplayName("A redacted thinking chunk is thinking by its payload alone, without the deprecated metadata key")
    void aRedactedChunkIsThinkingByItsPayload() {
        AssistantMessage chunk = AssistantMessage.builder()
                .part(StreamingParts.complete(redacted("opaque-1"), 0)).build();

        assertThat(ThinkingGenerationAdvisor.isThinking(chunk)).isTrue();
    }

    @Test
    @DisplayName("The deprecated metadata key alone, with no thinking part, no longer marks a message as thinking")
    void theDeprecatedKeyAloneIsNotThinking() {
        AssistantMessage message = AssistantMessage.builder().content("").properties(Map.of("signature", "sig")).build();

        assertThat(ThinkingGenerationAdvisor.isThinking(message)).isFalse();
    }

    @Test
    @DisplayName("A message with an answer is not thinking even when it holds a signed thinking part")
    void aMessageWithAnAnswerIsNotThinking() {
        assertThat(ThinkingGenerationAdvisor.isThinking(
                thinkingAndAnswer("Approval present.", "{\"action\":\"ALLOW\"}", "end_turn").getOutput())).isFalse();
    }

    @Test
    @DisplayName("Reasoning without a payload, as OpenAI and Ollama send it, is not taken for thinking")
    void reasoningWithoutAPayloadIsNotThinking() {
        AssistantMessage message = AssistantMessage.builder().part(ReasoningPart.of("Weighing the request.")).build();

        assertThat(ThinkingGenerationAdvisor.isThinking(message)).isFalse();
    }

    @Test
    @DisplayName("A signature payload of another provider is not taken for Anthropic thinking")
    void aSignaturePayloadOfAnotherProviderIsNotThinking() {
        AssistantMessage message = AssistantMessage.builder()
                .part(new ReasoningPart("", null, new OpaquePayload("another", "signature", "sig"), Map.of())).build();

        assertThat(ThinkingGenerationAdvisor.isThinking(message)).isFalse();
    }

    private static ReasoningPart signed(String thinking, String signature) {
        return new ReasoningPart(thinking, null, new OpaquePayload("anthropic", "signature", signature), Map.of());
    }

    private static ReasoningPart redacted(String data) {
        return new ReasoningPart(null, null, new OpaquePayload("anthropic", "redacted_thinking", data), Map.of());
    }

    private static Generation thinkingAndAnswer(String thinking, String answer, String finishReason) {
        return new Generation(AssistantMessage.builder().part(signed(thinking, "sig")).content(answer).build(),
                ChatGenerationMetadata.builder().finishReason(finishReason).build());
    }

    private static Generation thinkingOnly(String thinking) {
        return new Generation(AssistantMessage.builder().part(signed(thinking, "sig")).build(),
                ChatGenerationMetadata.builder().finishReason("max_tokens").build());
    }

    private static Generation thinkingTextChunk(String text) {
        return new Generation(AssistantMessage.builder().part(StreamingParts.partial(ReasoningPart.of(text), 0))
                .properties(Map.of("thinking", Boolean.TRUE, "thinkingText", text)).build());
    }

    private static Generation signatureChunk(String signature) {
        return new Generation(AssistantMessage.builder().part(StreamingParts.partial(signed("", signature), 0))
                .properties(Map.of("signature", signature)).build());
    }

    private static Generation redactedChunk(String data) {
        return new Generation(AssistantMessage.builder().part(StreamingParts.complete(redacted(data), 1))
                .properties(Map.of("data", data)).build());
    }

    private static Generation answer(String text, String finishReason) {
        return new Generation(new AssistantMessage(text),
                ChatGenerationMetadata.builder().finishReason(finishReason).build());
    }

    private static ChatResponse response(Generation... generations) {
        return new ChatResponse(List.of(generations));
    }

    private static ChatModel model(ChatResponse response) {
        return new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return response;
            }
        };
    }

    private static ChatModel streamingModel(Flux<ChatResponse> chunks) {
        return new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                throw new UnsupportedOperationException("streamed only");
            }

            @Override
            public Flux<ChatResponse> stream(Prompt prompt) {
                return chunks;
            }
        };
    }

    private static ModelSelectionStrategy selecting(ChatModel model) {
        return new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                return model;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return true;
            }
        };
    }
}
