package io.contexa.contexacore.std.llm.client;

import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.handler.StreamingHandler;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import com.openai.models.completions.CompletionUsage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.metadata.ChatGenerationMetadata;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.messages.part.OpaquePayload;
import org.springframework.ai.chat.messages.part.ReasoningPart;
import org.springframework.ai.chat.metadata.ChatResponseMetadata;
import org.springframework.ai.chat.metadata.DefaultUsage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.test.util.ReflectionTestUtils;
import reactor.core.publisher.Flux;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** What the orchestrator records from a provider response. */
class UnifiedLLMOrchestratorResponseMetadataTest {

    /**
     * A provider that reports no cached token count leaves the cache hit unknown, so the orchestrator records
     * no hit value instead of a miss.
     */
    @Test
    void aProviderThatReportsNoCachedTokensLeavesTheCacheHitUnknown() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.addMetadata("promptCacheEligible", true);
        ChatResponse response = new ChatResponse(List.of(new Generation(new AssistantMessage("{}"))),
                ChatResponseMetadata.builder().usage(new DefaultUsage(100, 10)).build());

        ReflectionTestUtils.invokeMethod(orchestrator, "captureResponseMetadata", context, null, response);

        assertThat(context.getMetadata())
                .containsEntry("actualPromptTokens", 100)
                .doesNotContainKey("cachedPromptTokens")
                .doesNotContainKey("promptCacheHit");
    }

    /**
     * A provider that returns its thinking as generations before the answer (Anthropic's thinking blocks, with their
     * signature, or redacted with their data) gives the answer as the text of its other generations.
     */
    @Test
    void theThinkingGenerationsBeforeTheAnswerAreNotTheAnswer() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ChatResponse response = new ChatResponse(List.of(
                new Generation(AssistantMessage.builder().part(signed("The export is at night, so the user is checked."))
                        .build()),
                new Generation(AssistantMessage.builder().part(new ReasoningPart(null, null,
                        new OpaquePayload("anthropic", "redacted_thinking", "redacted-thinking"), Map.of())).build()),
                new Generation(new AssistantMessage("{\"action\":\"ALLOW\"}"))));

        String answer = ReflectionTestUtils.invokeMethod(orchestrator, "extractResponseText", response);

        assertThat(answer).isEqualTo("{\"action\":\"ALLOW\"}");
    }

    /** Claude Haiku 5.5: when the output limit stops it after its thinking, no answer came back. */
    @Test
    void thinkingAloneIsNoAnswer() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ChatResponse response = new ChatResponse(List.of(new Generation(AssistantMessage.builder()
                .part(signed("The export is at night.")).build())));

        String answer = ReflectionTestUtils.invokeMethod(orchestrator, "extractResponseText", response);

        assertThat(answer).isNull();
    }

    /**
     * Claude Haiku 5.5: the prompt tokens are every input token (Spring AI 2's Anthropic usage counts the prompt cache
     * reads and writes in them, as OpenAI counts its cached tokens), the cache reads are the cached tokens and the writes
     * are kept. The usage is built as Spring AI 2's Anthropic model builds it.
     */
    @Test
    @DisplayName("An Anthropic usage counts every input token and its cache reads")
    void anAnthropicUsageCountsEveryInputTokenAndItsCacheReads() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        ChatResponse response = new ChatResponse(List.of(new Generation(new AssistantMessage("{}"))),
                ChatResponseMetadata.builder().usage(new DefaultUsage(7713, 838, 8551, null, 4372L, 12L)).build());

        ReflectionTestUtils.invokeMethod(orchestrator, "captureResponseMetadata", context, null, response);

        assertThat(context.getMetadata())
                .containsEntry("actualPromptTokens", 7713)
                .containsEntry("actualCompletionTokens", 838)
                .containsEntry("actualTotalTokens", 8551)
                .containsEntry("cachedPromptTokens", 4372)
                .containsEntry("cacheWritePromptTokens", 12)
                .containsEntry("promptCacheHit", true);
    }

    /**
     * The finish reason of the answer is kept (a cut at the output limit or a refusal is told apart later), and the
     * reasoning tokens OpenAI reports inside its output tokens.
     */
    @Test
    @DisplayName("The finish reason of the answer and the reasoning tokens are recorded")
    void theFinishReasonOfTheAnswerAndTheReasoningTokensAreRecorded() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ExecutionContext anthropic = ExecutionContext.from(new Prompt("security prompt"));
        ChatResponse thought = new ChatResponse(List.of(
                new Generation(AssistantMessage.builder().part(signed("")).build(),
                        ChatGenerationMetadata.builder().finishReason("end_turn").build()),
                new Generation(new AssistantMessage("{}"), ChatGenerationMetadata.builder().finishReason("end_turn").build())),
                ChatResponseMetadata.builder().usage(new DefaultUsage(3329, 838)).build());
        ReflectionTestUtils.invokeMethod(orchestrator, "captureResponseMetadata", anthropic, null, thought);
        assertThat(anthropic.getMetadata()).containsEntry("providerFinishReason", "end_turn");

        ExecutionContext openAi = ExecutionContext.from(new Prompt("security prompt"));
        CompletionUsage usage = CompletionUsage.builder().completionTokens(212).promptTokens(4337).totalTokens(4549)
                .completionTokensDetails(CompletionUsage.CompletionTokensDetails.builder().reasoningTokens(157).build())
                .build();
        ChatResponse reasoned = new ChatResponse(List.of(new Generation(new AssistantMessage("{}"),
                ChatGenerationMetadata.builder().finishReason("STOP").build())),
                ChatResponseMetadata.builder().usage(new DefaultUsage(4337, 212, 4549, usage, null, null)).build());
        ReflectionTestUtils.invokeMethod(orchestrator, "captureResponseMetadata", openAi, null, reasoned);
        assertThat(openAi.getMetadata()).containsEntry("providerFinishReason", "STOP").containsEntry("reasoningTokens", 157);
    }

    /** A number the response metadata keeps under another name (a creation time, an evaluation count) is no cache count. */
    @Test
    void aNumberUnderAnotherNameIsNoCachedTokenCount() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        ChatResponse response = new ChatResponse(List.of(new Generation(new AssistantMessage("{}"))),
                ChatResponseMetadata.builder().usage(new DefaultUsage(100, 10))
                        .keyValue("created", 1760000000L).keyValue("eval-count", 10).build());

        ReflectionTestUtils.invokeMethod(orchestrator, "captureResponseMetadata", context, null, response);

        assertThat(context.getMetadata()).doesNotContainKey("cachedPromptTokens").doesNotContainKey("promptCacheHit");
    }

    @Test
    void aSingleGenerationIsTheAnswerAsItIs() {
        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(noModelSelection(), noStreaming(),
                new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());
        ChatResponse response = new ChatResponse(List.of(new Generation(new AssistantMessage("{\"action\":\"BLOCK\"}"))));

        String answer = ReflectionTestUtils.invokeMethod(orchestrator, "extractResponseText", response);

        assertThat(answer).isEqualTo("{\"action\":\"BLOCK\"}");
    }

    private ModelSelectionStrategy noModelSelection() {
        return new ModelSelectionStrategy() {
            @Override
            public ChatModel selectModel(ExecutionContext context) {
                return null;
            }

            @Override
            public Set<String> getSupportedModels() {
                return Set.of();
            }

            @Override
            public boolean isModelAvailable(String modelName) {
                return false;
            }
        };
    }

    private StreamingHandler noStreaming() {
        return new StreamingHandler() {
            @Override
            public Flux<String> handleStreaming(ChatClient chatClient, ExecutionContext context, ChatModel selectedModel) {
                return Flux.empty();
            }

            @Override
            public Flux<String> handleStreamingWithTools(ChatClient chatClient, ExecutionContext context,
                                                         ChatModel selectedModel) {
                return Flux.empty();
            }
        };
    }

    /** Spring AI 2.1's shape of signed Anthropic thinking: a reasoning part with a signature payload, no answer text. */
    private static ReasoningPart signed(String thinking) {
        return new ReasoningPart(thinking, null, new OpaquePayload("anthropic", "signature", "thinking-signature"), Map.of());
    }
}
