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

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.client.ChatClientRequest;
import org.springframework.ai.chat.client.advisor.ToolCallingAdvisor;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.core.Ordered;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Spring AI 2's ChatClient merges a model's default options with the request's before the
 * first advisor, and a request cannot take a default out, so the fields Contexa leaves out of its own instances'
 * defaults for a call are taken out of the merged options by the advisor next to the model call.
 * <p>
 * The sampling values the tests set stand for an application that still sets them through Spring AI's deprecated
 * option methods.
 */
@SuppressWarnings("removal")
class ContexaRequestOptionsAdvisorTest {

    @Test
    @DisplayName("The fields named in the advisor parameter are taken out of the merged options and the others stay")
    void theNamedFieldsAreTakenOutOfTheMergedOptions() {
        AnthropicChatOptions merged = AnthropicChatOptions.builder().model("claude-sonnet-4-6").temperature(0.8d)
                .topP(0.9d).topK(5).maxTokens(500).thinkingEnabled(2048L).build();
        ChatClientRequest request = ChatClientRequest.builder().prompt(new Prompt("decide", merged))
                .context(Map.of(ContexaRequestOptionsAdvisor.LEAVE_OUT, List.of("temperature", "top_k", "thinking")))
                .build();

        AnthropicChatOptions sent = (AnthropicChatOptions) ContexaRequestOptionsAdvisor.withoutLeftOut(request)
                .prompt().getOptions();

        assertThat(sent.getTemperature()).isNull();
        assertThat(sent.getTopK()).isNull();
        assertThat(sent.getThinking()).isNull();
        assertThat(sent.getTopP()).isEqualTo(0.9d);
        assertThat(sent.getMaxTokens()).isEqualTo(500);
        assertThat(sent.getModel()).isEqualTo("claude-sonnet-4-6");
        assertThat(merged.getTemperature()).as("the request's own options stay as they are").isEqualTo(0.8d);
        assertThat(merged.getThinking()).isNotNull();
    }

    @Test
    @DisplayName("An OpenAI request loses the sampling and max_tokens named and keeps its completion token limit")
    void anOpenAiRequestLosesTheNamedFields() {
        OpenAiChatOptions merged = OpenAiChatOptions.builder().model("gpt-5-nano").temperature(0.7d).topP(0.9d)
                .maxTokens(100).maxCompletionTokens(300).build();
        ChatClientRequest request = ChatClientRequest.builder().prompt(new Prompt("decide", merged))
                .context(Map.of(ContexaRequestOptionsAdvisor.LEAVE_OUT, List.of("temperature", "top_p", "max_tokens")))
                .build();

        OpenAiChatOptions sent = (OpenAiChatOptions) ContexaRequestOptionsAdvisor.withoutLeftOut(request)
                .prompt().getOptions();

        assertThat(sent.getTemperature()).isNull();
        assertThat(sent.getTopP()).isNull();
        assertThat(sent.getMaxTokens()).isNull();
        assertThat(sent.getMaxCompletionTokens()).isEqualTo(300);
    }

    @Test
    @DisplayName("A request without the advisor parameter goes on as it is")
    void aRequestWithoutTheParameterGoesOnAsItIs() {
        ChatClientRequest request = ChatClientRequest.builder()
                .prompt(new Prompt("decide", AnthropicChatOptions.builder().model("claude-haiku-4-5").temperature(0.8d)
                        .build()))
                .build();
        ChatClientRequest empty = ChatClientRequest.builder()
                .prompt(new Prompt("decide", AnthropicChatOptions.builder().temperature(0.8d).build()))
                .context(Map.of(ContexaRequestOptionsAdvisor.LEAVE_OUT, List.of()))
                .build();

        assertThat(ContexaRequestOptionsAdvisor.withoutLeftOut(request)).isSameAs(request);
        assertThat(ContexaRequestOptionsAdvisor.withoutLeftOut(empty)).isSameAs(empty);
    }

    /**
     * The advisor runs after Spring AI's tool calling advisor, so every round of a tool call loop is taken care of, and
     * before the thinking advisor and the model call advisor.
     */
    @Test
    @DisplayName("The advisor runs on every tool call round, before the thinking advisor and the model call")
    void theAdvisorRunsOnEveryToolCallRoundBeforeTheModelCall() {
        int order = ContexaRequestOptionsAdvisor.INSTANCE.getOrder();

        assertThat(order).isGreaterThan(ToolCallingAdvisor.DEFAULT_ORDER);
        assertThat(order).isLessThan(ThinkingGenerationAdvisor.INSTANCE.getOrder());
        assertThat(order).isLessThan(Ordered.LOWEST_PRECEDENCE);
    }
}
