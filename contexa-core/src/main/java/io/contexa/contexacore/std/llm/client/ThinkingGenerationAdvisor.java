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

import org.springframework.ai.chat.client.ChatClientRequest;
import org.springframework.ai.chat.client.ChatClientResponse;
import org.springframework.ai.chat.client.advisor.api.CallAdvisor;
import org.springframework.ai.chat.client.advisor.api.CallAdvisorChain;
import org.springframework.ai.chat.client.advisor.api.StreamAdvisor;
import org.springframework.ai.chat.client.advisor.api.StreamAdvisorChain;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.messages.part.OpaquePayload;
import org.springframework.ai.chat.messages.part.ReasoningPart;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.core.Ordered;
import reactor.core.publisher.Flux;

import java.util.ArrayList;
import java.util.List;

/**
 * Leaves out the thinking a provider returns before its answer (Spring AI's Anthropic thinking: a streamed signature
 * or redacted chunk, or a call's generation that the output limit stopped before the answer), so what reads the first
 * generation of a response (entity conversion, output validation, streamed content) reads the answer. It sits next to
 * the model call, inside every other advisor. A response of thinking alone becomes one empty answer that keeps the
 * thinking's finish reason.
 */
public final class ThinkingGenerationAdvisor implements CallAdvisor, StreamAdvisor {

    /**
     * The provider and the kinds of the payload Spring AI puts on Anthropic thinking: a thinking block's signature and
     * a redacted block's data (AnthropicChatModel.ANTHROPIC_PROVIDER, PAYLOAD_SIGNATURE and PAYLOAD_REDACTED_THINKING,
     * since Spring AI 2.1.0). The Anthropic module is optional, so its constants are not referenced here.
     */
    private static final String ANTHROPIC_PROVIDER = "anthropic";
    private static final String SIGNATURE_PAYLOAD = "signature";
    private static final String REDACTED_THINKING_PAYLOAD = "redacted_thinking";

    public static final ThinkingGenerationAdvisor INSTANCE = new ThinkingGenerationAdvisor();

    private ThinkingGenerationAdvisor() {
    }

    @Override
    public ChatClientResponse adviseCall(ChatClientRequest request, CallAdvisorChain chain) {
        return withoutThinking(chain.nextCall(request));
    }

    @Override
    public Flux<ChatClientResponse> adviseStream(ChatClientRequest request, StreamAdvisorChain chain) {
        return chain.nextStream(request).map(ThinkingGenerationAdvisor::withoutThinking);
    }

    /**
     * Whether a generation's message is a provider's thinking alone: it has no answer text and holds an Anthropic
     * thinking part, signed or redacted. Reasoning without a payload (a streamed thinking text chunk, OpenAI's and
     * Ollama's reasoning) is not.
     */
    public static boolean isThinking(AssistantMessage message) {
        String text = message.getText();
        if (text != null && !text.isEmpty()) {
            return false;
        }
        for (ReasoningPart part : message.getReasoning()) {
            OpaquePayload payload = part.payload();
            if (payload != null && ANTHROPIC_PROVIDER.equals(payload.provider())
                    && (SIGNATURE_PAYLOAD.equals(payload.kind()) || REDACTED_THINKING_PAYLOAD.equals(payload.kind()))) {
                return true;
            }
        }
        return false;
    }

    static ChatClientResponse withoutThinking(ChatClientResponse response) {
        if (response == null || response.chatResponse() == null) {
            return response;
        }
        List<Generation> generations = response.chatResponse().getResults();
        List<Generation> answers = new ArrayList<>();
        Generation firstThinking = null;
        for (Generation generation : generations) {
            if (generation != null && generation.getOutput() != null && isThinking(generation.getOutput())) {
                firstThinking = firstThinking == null ? generation : firstThinking;
                continue;
            }
            answers.add(generation);
        }
        if (firstThinking == null) {
            return response;
        }
        if (answers.isEmpty()) {
            answers.add(new Generation(new AssistantMessage(""), firstThinking.getMetadata()));
        }
        ChatResponse chatResponse = ChatResponse.builder().from(response.chatResponse()).generations(answers).build();
        return response.mutate().chatResponse(chatResponse).build();
    }

    @Override
    public String getName() {
        return "ThinkingGenerationAdvisor";
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE - 1;
    }
}
