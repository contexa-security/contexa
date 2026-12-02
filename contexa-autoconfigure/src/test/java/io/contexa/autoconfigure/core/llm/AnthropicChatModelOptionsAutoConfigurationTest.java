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

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.anthropic.AnthropicCacheOptions;
import org.springframework.ai.anthropic.AnthropicCacheStrategy;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.mock.env.MockEnvironment;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Claude Haiku 5.5: the defaults of the Anthropic chat model Contexa calls are made fit for the Claude model it runs.
 * Spring AI 2.1 sends no sampling value to any Claude model, so Contexa's instance carries none; and Anthropic caches only
 * the prompt a request marks, so the system prompt is marked unless a cache strategy is configured. This is done on
 * Contexa's own instance of the model; the model it is made from keeps its options. The sampling values the tests set
 * stand for an application that still sets them through Spring AI's deprecated option methods.
 */
@SuppressWarnings("removal")
class AnthropicChatModelOptionsAutoConfigurationTest {

    @Test
    @DisplayName("A Contexa instance of a Claude model that takes only the default sampling drops the Spring AI temperature, caches its system prompt and leaves the original as it is")
    void aClaudeModelThatTakesOnlyTheDefaultSamplingLosesTheSpringAiTemperatureAndCachesItsSystemPrompt() {
        AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-5-5").temperature(0.8d)
                .topK(5).maxTokens(500).build());

        ChatModel contexas = copies(new MockEnvironment()).of(model);

        AnthropicChatOptions defaults = (AnthropicChatOptions) contexas.getOptions();
        assertThat(defaults.getTemperature()).isNull();
        assertThat(defaults.getTopK()).isNull();
        assertThat(defaults.getMaxTokens()).isEqualTo(500);
        assertThat(defaults.getCacheOptions().getStrategy()).isEqualTo(AnthropicCacheStrategy.SYSTEM_ONLY);
        AnthropicChatOptions original = (AnthropicChatOptions) model.getOptions();
        assertThat(original.getTemperature()).isEqualTo(0.8d);
        assertThat(original.getTopK()).isEqualTo(5);
    }

    @Test
    @DisplayName("A Contexa instance of the same model is made once")
    void aModelsInstanceIsMadeOnce() {
        AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-5-5").maxTokens(500).build());
        ContexaChatModelCopies copies = copies(new MockEnvironment());

        assertThat(copies.of(model)).isSameAs(copies.of(model)).isNotSameAs(model);
    }

    @Test
    @DisplayName("An older Claude model's instance carries no sampling value either, and a configured cache strategy is kept")
    void anOlderClaudeModelCarriesNoSamplingValueAndAConfiguredCacheStrategyIsKept() {
        AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-4-5").temperature(0.8d)
                .cacheOptions(AnthropicCacheOptions.builder().strategy(AnthropicCacheStrategy.TOOLS_ONLY).build())
                .build());

        AnthropicChatOptions defaults = (AnthropicChatOptions) copies(new MockEnvironment()).of(model).getOptions();

        assertThat(defaults.getTemperature()).isNull();
        assertThat(defaults.getCacheOptions().getStrategy()).isEqualTo(AnthropicCacheStrategy.TOOLS_ONLY);
    }

    @Test
    @DisplayName("An older Claude model's instance gets no temperature where the application set none")
    void anOlderClaudeModelGetsNoTemperatureWhereTheApplicationSetNone() {
        AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-4-5").build());

        AnthropicChatOptions defaults = (AnthropicChatOptions) copies(new MockEnvironment()).of(model).getOptions();

        assertThat(defaults.getTemperature()).isNull();
        assertThat(defaults.getMaxTokens()).isEqualTo(ContexaChatModelCopies.SPRING_AI_1_ANTHROPIC_MAX_TOKENS);
    }

    @Test
    @DisplayName("The system prompt cache can be turned off by configuration")
    void theSystemPromptCacheCanBeTurnedOff() {
        AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-5-5").build());

        ChatModel contexas = copies(new MockEnvironment()
                .withProperty("contexa.llm.model-capabilities.anthropic.system-prompt-cache", "false")).of(model);

        assertThat(((AnthropicChatOptions) contexas.getOptions()).getCacheOptions().getStrategy())
                .isEqualTo(AnthropicCacheStrategy.NONE);
    }

    /**
     * Spring AI 2.1's Anthropic chat model sends API version 2026-10-21 unless the application sets another one, and no
     * temperature, top-p or top-k with any version: the version header an application sets no longer decides whether
     * Contexa's options carry sampling.
     */
    @Test
    @DisplayName("Whatever anthropic-version header the application sets, no Claude model's instance carries a sampling value")
    void whateverTheVersionHeaderNoClaudeModelsInstanceCarriesASamplingValue() {
        AnthropicChatModelOptionsAutoConfiguration.CapabilitiesBridge bridge =
                AnthropicChatModelOptionsAutoConfiguration.anthropicModelCapabilitiesEnvironmentBridge();
        for (String version : List.of("2026-10-21", "2023-06-01", "")) {
            bridge.setEnvironment(new MockEnvironment()
                    .withProperty("spring.ai.anthropic.custom-headers.anthropic-version", version));
            bridge.postProcessBeanFactory(new DefaultListableBeanFactory());
            AnthropicChatModel model = model(AnthropicChatOptions.builder().model("claude-haiku-4-5").temperature(0.8d)
                    .topP(0.9d).build());

            AnthropicChatOptions defaults =
                    (AnthropicChatOptions) copies(new MockEnvironment()).of(model).getOptions();
            assertThat(defaults.getTemperature()).as(version).isNull();
            assertThat(defaults.getTopP()).as(version).isNull();
        }
    }

    /**
     * What Spring AI 2.1 changes: without a header of the application's the Anthropic client sends API version
     * 2026-10-21, and a request whose options still carry a temperature goes out without it.
     */
    @Test
    @DisplayName("Without a version header the Anthropic client sends 2026-10-21 and no temperature")
    void withoutAVersionHeaderTheClientSendsTheSamplingFreeVersionAndNoTemperature() throws Exception {
        List<String> versions = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            versions.addAll(exchange.getRequestHeaders().getOrDefault("anthropic-version", List.of()));
            byte[] answer = ("{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"m\","
                    + "\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"stop_reason\":\"end_turn\","
                    + "\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
        });
        server.start();
        try {
            AnthropicChatModel model = AnthropicChatModel.builder()
                    .options(AnthropicChatOptions.builder().apiKey("test").maxRetries(0)
                            .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                            .model("claude-haiku-4-5").temperature(0.3d).maxTokens(10).build())
                    .build();
            model.call(new Prompt("hello"));

            assertThat(versions).containsExactly("2026-10-21");
            assertThat(bodies).singleElement().satisfies(body -> assertThat(body).doesNotContain("temperature"));
        }
        finally {
            server.stop(0);
        }
    }

    /**
     * The anthropic-version header an application sets in Spring AI 2's custom headers
     * is the version its Anthropic client sends, in place of the SDK's own.
     */
    @Test
    @DisplayName("The anthropic-version header the application sets is the version the Anthropic client sends")
    void theVersionHeaderTheApplicationSetsIsTheVersionTheClientSends() throws Exception {
        List<String> versions = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            versions.addAll(exchange.getRequestHeaders().getOrDefault("anthropic-version", List.of()));
            byte[] answer = ("{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"m\","
                    + "\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"stop_reason\":\"end_turn\","
                    + "\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
        });
        server.start();
        try {
            AnthropicChatModel model = AnthropicChatModel.builder()
                    .options(AnthropicChatOptions.builder().apiKey("test").maxRetries(0)
                            .baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                            .customHeaders(Map.of("anthropic-version", "2023-06-01"))
                            .model("claude-haiku-4-5").maxTokens(10).build())
                    .build();
            model.call(new Prompt("hello"));

            assertThat(versions).containsExactly("2023-06-01");
        }
        finally {
            server.stop(0);
        }
    }

    /**
     * The post-processor bean methods take nothing: a parameter resolved by type makes Spring create FactoryBeans and
     * what they need while post-processors are registered, and those beans (the chat model among them) then miss
     * the post-processors.
     */
    @Test
    @DisplayName("The post-processor bean methods take no parameters")
    void thePostProcessorBeanMethodsTakeNothing() {
        assertThat(Arrays.stream(AnthropicChatModelOptionsAutoConfiguration.class.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Bean.class)))
                .isNotEmpty()
                .allMatch(method -> method.getParameterCount() == 0);
        assertThat(Arrays.stream(OllamaChatModelOptionsAutoConfiguration.class.getDeclaredMethods())
                .filter(method -> method.isAnnotationPresent(Bean.class)))
                .isNotEmpty()
                .allMatch(method -> method.getParameterCount() == 0);
    }

    private static ContexaChatModelCopies copies(MockEnvironment environment) {
        return new ContexaChatModelCopies(environment);
    }

    private static AnthropicChatModel model(AnthropicChatOptions options) {
        return AnthropicChatModel.builder().options(options.mutate().apiKey("test").build()).build();
    }
}
