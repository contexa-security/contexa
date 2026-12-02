/*
 * Copyright 2026 The Contexa Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.autoconfigure.core.llm;

import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

class OpenAiChatModelOptionsAutoConfigurationTest {

    @Test
    @DisplayName("gpt-5-nano uses the completion token limit and the default sampling options without user configuration")
    void gpt5NanoUsesCompletionTokenAndDefaultSamplingOptionsWithoutUserConfiguration() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.ai.openai.chat.options.model", "gpt-5-nano");
        OpenAiChatModelOptionsAutoConfiguration
                .providerAwareChatOptionsEnvironmentBridge(environment)
                .postProcessBeanFactory(new DefaultListableBeanFactory());

        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setMaxTokens(128);
        context.setTemperature(0.2d);
        context.setTopP(0.8d);
        context.addMetadata("selectedModelProvider", "openai");

        ChatOptions options = ProviderAwareChatOptionsFactory.buildRuntimeOptions(
                context,
                new StubChatModel(OpenAiChatOptions.builder()
                        .model("gpt-5-nano")
                        .maxTokens(256)
                        .build()));

        assertThat(options).isInstanceOf(OpenAiChatOptions.class);
        OpenAiChatOptions openAiOptions = (OpenAiChatOptions) options;
        assertThat(openAiOptions.getMaxTokens()).isNull();
        assertThat(openAiOptions.getMaxCompletionTokens()).isEqualTo(128);
        assertThat(openAiOptions.getTemperature()).isNull();
        assertThat(openAiOptions.getTopP()).isNull();
    }

    /** Spring AI 2's key names the configured model when the model's options name none. */
    @Test
    @DisplayName("Spring AI 2's chat model key names the model whose capabilities apply when the options name none")
    void springAi2sChatModelKeyNamesTheConfiguredModel() {
        OpenAiChatOptions options = runtimeOptions(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.model", "gpt-5-nano"));

        assertThat(options.getMaxTokens()).isNull();
        assertThat(options.getMaxCompletionTokens()).isEqualTo(128);
    }

    /** With both keys set, Spring AI 2's key is read before its deprecated alias. */
    @Test
    @DisplayName("Spring AI 2's chat model key wins over its deprecated alias with options")
    void springAi2sChatModelKeyWinsOverItsDeprecatedAlias() {
        OpenAiChatOptions options = runtimeOptions(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.model", "gpt-5-nano")
                .withProperty("spring.ai.openai.chat.options.model", "gpt-4.1"));

        assertThat(options.getMaxTokens()).isNull();
        assertThat(options.getMaxCompletionTokens()).isEqualTo(128);
    }

    /**
     * The runtime options of an OpenAI call on a model whose options name no model, after the bridge read the settings.
     * Spring AI 2's OpenAI options always name one (gpt-5-mini when built without), so the model here has options of no
     * provider's kind and is OpenAI's by the call's selected provider.
     */
    private static OpenAiChatOptions runtimeOptions(MockEnvironment environment) {
        OpenAiChatModelOptionsAutoConfiguration
                .providerAwareChatOptionsEnvironmentBridge(environment)
                .postProcessBeanFactory(new DefaultListableBeanFactory());
        ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
        context.setMaxTokens(128);
        context.addMetadata("selectedModelProvider", "openai");

        ChatOptions options = ProviderAwareChatOptionsFactory.buildRuntimeOptions(context,
                new StubChatModel(ChatOptions.builder().maxTokens(256).build()));

        assertThat(options).isInstanceOf(OpenAiChatOptions.class);
        return (OpenAiChatOptions) options;
    }

    private record StubChatModel(ChatOptions defaultOptions) implements ChatModel {

        @Override
        public ChatResponse call(Prompt prompt) {
            throw new UnsupportedOperationException("not used");
        }

        @Override
        public ChatOptions getOptions() {
            return defaultOptions;
        }
    }
}
