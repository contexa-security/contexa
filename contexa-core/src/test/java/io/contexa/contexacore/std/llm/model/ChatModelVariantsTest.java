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
package io.contexa.contexacore.std.llm.model;

import com.anthropic.client.AnthropicClient;
import com.openai.client.OpenAIClient;
import com.openai.client.OpenAIClientAsync;
import io.contexa.contexacore.std.llm.client.ContexaChatModelInstances;
import io.micrometer.observation.ObservationRegistry;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.anthropic.AnthropicSetup;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.ai.openai.setup.OpenAiSetup;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A chat model of another model id made from a configured one: the same provider, connection and options, only the
 * model differs; a chat model that cannot be rebuilt has none.
 */
class ChatModelVariantsTest {

    private static OpenAiChatModel openAi(String model) {
        return OpenAiChatModel.builder()
                .options(OpenAiChatOptions.builder().apiKey("test").model(model).temperature(0.2).build())
                .build();
    }

    /**
     * An OpenAI model of the application whose options carry its credentials gives a
     * variant on clients of Contexa's own built from its connection settings, as Spring AI 1.1's Contexa calls ran on a
     * connection of Contexa's own; the application's model keeps its options and clients.
     */
    @Test
    @DisplayName("An OpenAI chat model gives one of another model id with its options on clients of its own")
    void anOpenAiModelGivesAVariant() {
        OpenAiChatModel layer1 = openAi("gpt-6-luna");

        ChatModel layer2 = ChatModelVariants.withModel(layer1, "gpt-6.1-sol").orElseThrow();

        assertThat(layer2).isInstanceOf(OpenAiChatModel.class).isNotSameAs(layer1);
        assertThat(ReflectionTestUtils.getField(layer2, "openAiClient"))
                .isNotSameAs(ReflectionTestUtils.getField(layer1, "openAiClient"));
        assertThat(ReflectionTestUtils.getField(layer2, "openAiClientAsync"))
                .isNotSameAs(ReflectionTestUtils.getField(layer1, "openAiClientAsync"));
        OpenAiChatOptions options = (OpenAiChatOptions) layer2.getOptions();
        assertThat(options.getModel()).isEqualTo("gpt-6.1-sol");
        assertThat(options.getTemperature()).isEqualTo(0.2);
        assertThat(options.getApiKey()).isEqualTo("test");
        assertThat(((OpenAiChatOptions) layer1.getOptions()).getModel()).isEqualTo("gpt-6-luna");
    }

    /** A layer model made from Contexa's OpenAI instance runs on Contexa's clients, not on other ones. */
    @Test
    @DisplayName("A variant of a Contexa OpenAI instance shares the instance's clients")
    void aVariantOfAContexaOpenAiInstanceSharesItsClients() {
        OpenAiChatModel application = openAi("gpt-6-luna");
        ChatModel contexas = ChatModelVariants.copyOf(application).orElseThrow();

        ChatModel layer2 = ChatModelVariants.withModel(contexas, "gpt-6.1-sol").orElseThrow();

        assertThat(ReflectionTestUtils.getField(layer2, "openAiClient"))
                .isSameAs(ReflectionTestUtils.getField(contexas, "openAiClient"));
        assertThat(ReflectionTestUtils.getField(layer2, "openAiClientAsync"))
                .isSameAs(ReflectionTestUtils.getField(contexas, "openAiClientAsync"));
        assertThat(ReflectionTestUtils.getField(contexas, "openAiClient"))
                .isNotSameAs(ReflectionTestUtils.getField(application, "openAiClient"));
    }

    /**
     * An OpenAI model the application built on clients of its own, with no credentials in its options and none of
     * Spring AI's auto-configuration known for it, gives a variant on those clients (as Spring AI 1.1's model built
     * without the application's RestClient builder shared the application's connection).
     */
    @Test
    @DisplayName("A variant of an OpenAI model built on the application's own clients shares those clients")
    void aVariantOfAnOpenAiModelOnTheApplicationsOwnClientsSharesThem() {
        OpenAIClient client = OpenAiSetup.setupSyncClient(null, "test", null, null, null, null, false, false, null,
                Duration.ofSeconds(60), 0, null, Map.of(), ObservationRegistry.NOOP, null, List.of());
        OpenAIClientAsync async = OpenAiSetup.setupAsyncClient(null, "test", null, null, null, null, false, false, null,
                Duration.ofSeconds(60), 0, null, Map.of(), ObservationRegistry.NOOP, null, List.of());
        OpenAiChatModel layer1 = OpenAiChatModel.builder().openAiClient(client).openAiClientAsync(async)
                .options(OpenAiChatOptions.builder().model("gpt-6-luna").build())
                .build();

        ChatModel layer2 = ChatModelVariants.withModel(layer1, "gpt-6.1-sol").orElseThrow();

        assertThat(ReflectionTestUtils.getField(layer2, "openAiClient")).isSameAs(client);
        assertThat(ReflectionTestUtils.getField(layer2, "openAiClientAsync")).isSameAs(async);
        assertThat(layer2.getOptions().getModel()).isEqualTo("gpt-6.1-sol");
    }

    /**
     * An Anthropic model of the application whose options carry its connection settings gives a
     * variant with a client of Contexa's own built from them (its own connection pool and dispatcher); the application's
     * model keeps its options and client.
     */
    @Test
    @DisplayName("An Anthropic chat model gives one of another model id with its connection settings on a client of its own")
    void anAnthropicModelGivesAVariantOnAClientOfItsOwn() {
        AnthropicChatModel layer1 = AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").model("claude-haiku-5-5").maxTokens(321).build())
                .build();

        ChatModel layer2 = ChatModelVariants.withModel(layer1, "claude-opus-5-5").orElseThrow();

        assertThat(layer2).isInstanceOf(AnthropicChatModel.class).isNotSameAs(layer1);
        assertThat(((AnthropicChatModel) layer2).getAnthropicClient()).isNotSameAs(layer1.getAnthropicClient());
        AnthropicChatOptions options = (AnthropicChatOptions) layer2.getOptions();
        assertThat(options.getModel()).isEqualTo("claude-opus-5-5");
        assertThat(options.getMaxTokens()).isEqualTo(321);
        assertThat(options.getApiKey()).isEqualTo("test");
        assertThat(layer1.getOptions().getModel()).isEqualTo("claude-haiku-5-5");
    }

    /** A layer model made from Contexa's instance runs on Contexa's client, not on another one. */
    @Test
    @DisplayName("A variant of a Contexa instance shares the instance's Anthropic client")
    void aVariantOfAContexaInstanceSharesItsAnthropicClient() {
        AnthropicChatModel application = AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").model("claude-haiku-5-5").build())
                .build();
        AnthropicChatModel contexas = (AnthropicChatModel) ChatModelVariants.copyOf(application).orElseThrow();

        AnthropicChatModel layer2 = (AnthropicChatModel) ChatModelVariants.withModel(contexas, "claude-sonnet-5-5")
                .orElseThrow();

        assertThat(layer2.getAnthropicClient()).isSameAs(contexas.getAnthropicClient());
        assertThat(contexas.getAnthropicClient()).isNotSameAs(application.getAnthropicClient());
    }

    /**
     * A model the application built with a client of its own carries no connection settings in its options, so its
     * variant shares that client (as Spring AI 1.1's variants shared the model's client).
     */
    @Test
    @DisplayName("A variant of an Anthropic model built on the application's own client shares that client")
    void aVariantOfAModelOnTheApplicationsOwnClientSharesIt() {
        AnthropicClient client = AnthropicSetup.setupSyncClient(null, "test", null, null, null, null);
        AnthropicChatModel layer1 = AnthropicChatModel.builder()
                .anthropicClient(client)
                .options(AnthropicChatOptions.builder().model("claude-haiku-5-5").maxTokens(321).build())
                .build();

        AnthropicChatModel layer2 = (AnthropicChatModel) ChatModelVariants.withModel(layer1, "claude-opus-5-5")
                .orElseThrow();

        assertThat(layer2.getAnthropicClient()).isSameAs(client);
        assertThat(layer2.getOptions().getModel()).isEqualTo("claude-opus-5-5");
    }

    @Test
    @DisplayName("A chat model of no provider Contexa rebuilds gives none")
    void aModelThatCannotBeCopiedGivesNone() {
        ChatModel custom = new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return null;
            }

            @Override
            public ChatOptions getOptions() {
                return AnthropicChatOptions.builder().model("claude-haiku-5-5").build();
            }
        };

        assertThat(ChatModelVariants.withModel(custom, "claude-opus-5-5")).isEmpty();
    }

    @Test
    @DisplayName("No base model or no model id gives none")
    void nothingToCopyGivesNone() {
        assertThat(ChatModelVariants.withModel(null, "gpt-6.1-sol")).isEmpty();
        assertThat(ChatModelVariants.withModel(openAi("gpt-6-luna"), " ")).isEmpty();
    }

    /**
     * A copy and a variant are Contexa's own instances, whose defaults Contexa sets for its calls; the model they
     * were made from is not.
     */
    @Test
    @DisplayName("Copies and variants are recorded as Contexa's instances, the model they were made from is not")
    void copiesAndVariantsAreContexasOwnInstances() {
        OpenAiChatModel application = openAi("gpt-6-luna");

        ChatModel copy = ChatModelVariants.copyOf(application).orElseThrow();
        ChatModel variant = ChatModelVariants.withModel(application, "gpt-6.1-sol").orElseThrow();

        assertThat(ContexaChatModelInstances.isContexas(copy)).isTrue();
        assertThat(ContexaChatModelInstances.isContexas(variant)).isTrue();
        assertThat(ContexaChatModelInstances.isContexas(application)).isFalse();
        assertThat(ContexaChatModelInstances.isContexas(null)).isFalse();
    }
}
