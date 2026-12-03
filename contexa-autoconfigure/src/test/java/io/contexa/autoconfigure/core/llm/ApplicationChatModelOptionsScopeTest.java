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
package io.contexa.autoconfigure.core.llm;

import com.sun.net.httpserver.HttpServer;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.pipeline.streaming.JsonStreamingProcessor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicCacheStrategy;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.messages.Message;
import org.springframework.ai.chat.messages.SystemMessage;
import org.springframework.ai.chat.messages.UserMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Contexa adjusts the default options of the chat model it calls for the model that runs (sampling values the
 * newest models refuse, the token limit field of OpenAI's reasoning models, the system prompt cache). It does so on an
 * instance of its own; the application's chat model beans keep the options the application gave them, and the
 * application's own calls send what they send without Contexa.
 * <p>
 * The sampling values the tests set stand for an application that still sets them through Spring AI's deprecated
 * option methods.
 */
@SuppressWarnings("removal")
@DisplayName("Spring AI model option adjustments apply only to Contexa's instances")
class ApplicationChatModelOptionsScopeTest {

    private static final String ANSWER = "{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
            + "\"model\":\"claude-haiku-5-5\",\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],"
            + "\"stop_reason\":\"end_turn\",\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}";

    private static ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(AnthropicChatModelOptionsAutoConfiguration.class,
                        OpenAiChatModelOptionsAutoConfiguration.class, CoreLLMTieredAutoConfiguration.class))
                .withBean(ContexaProperties.class)
                .withBean(AdvisorRegistry.class, () -> mock(AdvisorRegistry.class))
                .withBean(JsonStreamingProcessor.class, () -> mock(JsonStreamingProcessor.class));
    }

    private static AnthropicChatModel applicationsAnthropicModel(String baseUrl) {
        return AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").baseUrl(baseUrl).model("claude-haiku-5-5")
                        .temperature(0.8d).topK(5).maxTokens(500).build())
                .build();
    }

    private static OpenAiChatModel applicationsOpenAiModel(String baseUrl) {
        return OpenAiChatModel.builder()
                .options(OpenAiChatOptions.builder().apiKey("test").baseUrl(baseUrl).model("gpt-5-nano")
                        .temperature(0.7d).maxTokens(100).build())
                .build();
    }

    @Test
    @DisplayName("The application's Anthropic model bean keeps the default options the application gave it")
    void theApplicationsAnthropicModelKeepsItsOptions() {
        runner().withBean("anthropicChatModel", ChatModel.class, () -> applicationsAnthropicModel(null))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    context.getBean("contexaPrimaryChatModel");
                    AnthropicChatOptions defaults =
                            (AnthropicChatOptions) context.getBean("anthropicChatModel", ChatModel.class).getOptions();
                    assertThat(defaults.getTemperature()).isEqualTo(0.8d);
                    assertThat(defaults.getTopK()).isEqualTo(5);
                    assertThat(defaults.getCacheOptions() == null
                            || defaults.getCacheOptions().getStrategy() == AnthropicCacheStrategy.NONE).isTrue();
                });
    }

    @Test
    @DisplayName("The application's OpenAI model bean keeps the default options the application gave it")
    void theApplicationsOpenAiModelKeepsItsOptions() {
        runner().withPropertyValues("contexa.llm.selection.chat.priority=openai")
                .withBean("openAiChatModel", ChatModel.class, () -> applicationsOpenAiModel(null))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    context.getBean("contexaPrimaryChatModel");
                    OpenAiChatOptions defaults =
                            (OpenAiChatOptions) context.getBean("openAiChatModel", ChatModel.class).getOptions();
                    assertThat(defaults.getTemperature()).isEqualTo(0.7d);
                    assertThat(defaults.getMaxTokens()).isEqualTo(100);
                    assertThat(defaults.getMaxCompletionTokens()).isNull();
                });
    }

    /**
     * Contexa's copy carries the application's connection settings (API key, address, time limit) and retries nothing on
     * its client, because Contexa retries a failed call itself. It runs on an Anthropic client of its own built from the
     * settings, so its calls have a connection pool and dispatcher of their own.
     */
    @Test
    @DisplayName("The Anthropic model Contexa calls is a copy of the application's bean with Contexa's adjustments on a client of its own with the same connection settings")
    void contexaCallsACopyOfTheApplicationsAnthropicModel() {
        runner().withBean("anthropicChatModel", ChatModel.class, () -> applicationsAnthropicModel(null))
                .run(context -> {
                    ChatModel application = context.getBean("anthropicChatModel", ChatModel.class);
                    ChatModel contexas = context.getBean("contexaPrimaryChatModel", ChatModel.class);

                    assertThat(contexas).isInstanceOf(AnthropicChatModel.class).isNotSameAs(application);
                    AnthropicChatOptions defaults = (AnthropicChatOptions) contexas.getOptions();
                    assertThat(defaults.getModel()).isEqualTo("claude-haiku-5-5");
                    assertThat(defaults.getTemperature()).isNull();
                    assertThat(defaults.getTopK()).isNull();
                    assertThat(defaults.getMaxTokens()).isEqualTo(500);
                    assertThat(defaults.getCacheOptions().getStrategy()).isEqualTo(AnthropicCacheStrategy.SYSTEM_ONLY);
                    AnthropicChatOptions applications = (AnthropicChatOptions) application.getOptions();
                    assertThat(defaults.getApiKey()).isEqualTo(applications.getApiKey());
                    assertThat(defaults.getBaseUrl()).isEqualTo(applications.getBaseUrl());
                    assertThat(defaults.getMaxRetries()).as("Contexa retries a failed call itself, so its client retries none").isZero();
                    assertThat(applications.getMaxRetries()).as("the application's own bean keeps the retries it was given").isNull();
                    assertThat(defaults.getTimeout()).isEqualTo(applications.getTimeout());
                    assertThat(((AnthropicChatModel) contexas).getAnthropicClient())
                            .isNotSameAs(((AnthropicChatModel) application).getAnthropicClient());
                });
    }

    /**
     * Contexa's copy of an application's OpenAI model whose options carry its credentials runs on clients of its own
     * built from them, with the same connection settings.
     */
    @Test
    @DisplayName("The OpenAI model Contexa calls is a copy of the application's bean with the reasoning model token field and sampling adjustment only on the copy, on clients of its own")
    void contexaCallsACopyOfTheApplicationsOpenAiModel() {
        runner().withPropertyValues("contexa.llm.selection.chat.priority=openai")
                .withBean("openAiChatModel", ChatModel.class, () -> applicationsOpenAiModel(null))
                .run(context -> {
                    ChatModel application = context.getBean("openAiChatModel", ChatModel.class);
                    ChatModel contexas = context.getBean("contexaPrimaryChatModel", ChatModel.class);

                    assertThat(contexas).isInstanceOf(OpenAiChatModel.class).isNotSameAs(application);
                    OpenAiChatOptions defaults = (OpenAiChatOptions) contexas.getOptions();
                    assertThat(defaults.getModel()).isEqualTo("gpt-5-nano");
                    assertThat(defaults.getTemperature()).isNull();
                    assertThat(defaults.getMaxTokens()).isNull();
                    assertThat(defaults.getMaxCompletionTokens()).isEqualTo(100);
                    OpenAiChatOptions applications = (OpenAiChatOptions) application.getOptions();
                    assertThat(defaults.getApiKey()).isEqualTo(applications.getApiKey());
                    assertThat(defaults.getBaseUrl()).isEqualTo(applications.getBaseUrl());
                    assertThat(defaults.getMaxRetries()).as("Contexa retries a failed call itself, so its client retries none").isZero();
                    assertThat(applications.getMaxRetries()).as("the application's own bean keeps the retries it was given").isEqualTo(3);
                    assertThat(defaults.getTimeout()).isEqualTo(applications.getTimeout());
                    assertThat(ReflectionTestUtils.getField(contexas, "openAiClient"))
                            .isNotSameAs(ReflectionTestUtils.getField(application, "openAiClient"));
                    assertThat(ReflectionTestUtils.getField(contexas, "openAiClientAsync"))
                            .isNotSameAs(ReflectionTestUtils.getField(application, "openAiClientAsync"));
                });
    }

    /**
     * What goes over the wire: the application's call through its own bean, with options of its own, marks no cache, as
     * without Contexa (Spring AI 2.1 sends no sampling value to any Claude model, the application's own call included);
     * Contexa's call, with the options Contexa builds from the model it calls, sends no sampling value and marks the
     * system prompt.
     */
    @Test
    @DisplayName("The application's call body is the one without Contexa and only Contexa's call body carries the adjustment")
    void onlyContexasCallCarriesTheAdjustment() throws Exception {
        FakeProviders providers = FakeProviders.start();
        try {
            runner().withBean("anthropicChatModel", ChatModel.class,
                            () -> applicationsAnthropicModel(providers.baseUrl()))
                    .run(context -> {
                        List<Message> messages = List.of(new SystemMessage("You decide."), new UserMessage("hello"));
                        context.getBean("anthropicChatModel", ChatModel.class)
                                .call(new Prompt(messages, AnthropicChatOptions.builder().maxTokens(500).build()));
                        ChatModel contexas = context.getBean("contexaPrimaryChatModel", ChatModel.class);
                        Prompt prompt = new Prompt(messages);
                        contexas.call(new Prompt(messages, ProviderAwareChatOptionsFactory.buildRuntimeOptions(
                                ExecutionContext.from(prompt), contexas)));
                    });
        } finally {
            providers.stop();
        }

        assertThat(providers.bodies).hasSize(2);
        assertThat(providers.bodies.get(0)).as("the application's call").doesNotContain("\"temperature\"")
                .doesNotContain("cache_control");
        assertThat(providers.bodies.get(1)).as("Contexa's call").doesNotContain("\"temperature\"")
                .contains("cache_control");
    }

    /**
     * A chat model of the application's own class around a provider's model (Spring AI 2's provider model classes are
     * final, so this is the model Contexa makes no copy of): Contexa calls the application's bean as it is. Its calls
     * through Contexa's orchestrator leave the bean's default options as the application gave them, and the
     * application's own call sends the body it sends without Contexa; Contexa's call carries what Contexa asks for in its
     * request.
     */
    @Test
    @DisplayName("After a Contexa call on an application Anthropic model of a class of its own, the application's call body is the one without Contexa")
    void anApplicationsAnthropicModelOfItsOwnClassSendsTheBodyOfWithoutContexa() throws Exception {
        FakeProviders providers = FakeProviders.start();
        try {
            String withoutContexa = providers.callAnthropic(providers.applicationsAnthropicModelOfItsOwnClass());
            List<String> inContext = new ArrayList<>();
            runner().withBean("anthropicChatModel", ChatModel.class, providers::applicationsAnthropicModelOfItsOwnClass)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        ChatModel application = context.getBean("anthropicChatModel", ChatModel.class);
                        assertThat(context.getBean("contexaPrimaryChatModel", ChatModel.class)).isSameAs(application);
                        inContext.add(providers.callAnthropic(application));
                        contexasCall(context.getBean(UnifiedLLMOrchestrator.class));
                        inContext.add(providers.bodies.get(providers.bodies.size() - 1));
                        inContext.add(providers.callAnthropic(application));
                        AnthropicChatOptions defaults = (AnthropicChatOptions) application.getOptions();
                        assertThat(defaults.getTemperature()).isEqualTo(0.8d);
                        assertThat(defaults.getTopK()).isEqualTo(5);
                    });

            assertThat(inContext).hasSize(3);
            assertThat(inContext.get(0)).as("the application's call before Contexa's").isEqualTo(withoutContexa);
            assertThat(inContext.get(2)).as("the application's call after Contexa's").isEqualTo(withoutContexa);
            assertThat(inContext.get(1)).as("Contexa's call").contains("\"max_tokens\":300");
        } finally {
            providers.stop();
        }
    }

    @Test
    @DisplayName("After a Contexa call on an application OpenAI model of a class of its own, the application's call body is the one without Contexa")
    void anApplicationsOpenAiModelOfItsOwnClassSendsTheBodyOfWithoutContexa() throws Exception {
        FakeProviders providers = FakeProviders.start();
        try {
            String withoutContexa = providers.callOpenAi(providers.applicationsOpenAiModelOfItsOwnClass());
            List<String> inContext = new ArrayList<>();
            runner().withPropertyValues("contexa.llm.selection.chat.priority=openai")
                    .withBean("openAiChatModel", ChatModel.class, providers::applicationsOpenAiModelOfItsOwnClass)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        ChatModel application = context.getBean("openAiChatModel", ChatModel.class);
                        assertThat(context.getBean("contexaPrimaryChatModel", ChatModel.class)).isSameAs(application);
                        inContext.add(providers.callOpenAi(application));
                        contexasCall(context.getBean(UnifiedLLMOrchestrator.class));
                        inContext.add(providers.bodies.get(providers.bodies.size() - 1));
                        inContext.add(providers.callOpenAi(application));
                        OpenAiChatOptions defaults = (OpenAiChatOptions) application.getOptions();
                        assertThat(defaults.getTemperature()).isEqualTo(0.7d);
                        assertThat(defaults.getMaxTokens()).isEqualTo(100);
                        assertThat(defaults.getMaxCompletionTokens()).isNull();
                    });

            assertThat(inContext).hasSize(3);
            assertThat(inContext.get(0)).as("the application's call before Contexa's").isEqualTo(withoutContexa);
            assertThat(inContext.get(2)).as("the application's call after Contexa's").isEqualTo(withoutContexa);
            assertThat(inContext.get(1)).as("Contexa's call").contains("\"max_completion_tokens\":300");
        } finally {
            providers.stop();
        }
    }

    /** A call of Contexa's engine as its pipeline makes one: an answer limit, a temperature, no retry. */
    private static void contexasCall(UnifiedLLMOrchestrator orchestrator) {
        ExecutionContext call = ExecutionContext.from(
                new Prompt(List.of(new SystemMessage("You decide."), new UserMessage("hello"))));
        call.setRequestId("application-own-class");
        call.setMaxTokens(300);
        call.setTemperature(0.0d);
        call.addMetadata("disableRetries", true);
        orchestrator.execute(call).block();
    }

    /** An application's chat model of a class of its own that calls a provider's model. */
    static final class ApplicationsChatModel implements ChatModel {

        private final ChatModel provider;

        ApplicationsChatModel(ChatModel provider) {
            this.provider = provider;
        }

        @Override
        public ChatResponse call(Prompt prompt) {
            return provider.call(prompt);
        }

        @Override
        public ChatOptions getOptions() {
            return provider.getOptions();
        }
    }

    /** One local HTTP server answering as Anthropic's messages API and OpenAI's chat completions API; it keeps bodies. */
    private static final class FakeProviders {

        private static final String OPENAI_ANSWER = "{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion\",\"created\":1,"
                + "\"model\":\"gpt-5-nano\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\","
                + "\"content\":\"ok\",\"refusal\":null},\"logprobs\":null,\"finish_reason\":\"stop\"}],"
                + "\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}";

        private final List<String> bodies = new CopyOnWriteArrayList<>();
        private final HttpServer server;

        private FakeProviders(HttpServer server) {
            this.server = server;
        }

        static FakeProviders start() throws Exception {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            FakeProviders providers = new FakeProviders(server);
            server.createContext("/", exchange -> {
                providers.bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                boolean openAi = exchange.getRequestURI().getPath().endsWith("/chat/completions");
                byte[] answer = (openAi ? OPENAI_ANSWER : ANSWER).getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, answer.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(answer);
                }
            });
            server.start();
            return providers;
        }

        String baseUrl() {
            return "http://127.0.0.1:" + server.getAddress().getPort();
        }

        ApplicationsChatModel applicationsAnthropicModelOfItsOwnClass() {
            return new ApplicationsChatModel(applicationsAnthropicModel(baseUrl()));
        }

        ApplicationsChatModel applicationsOpenAiModelOfItsOwnClass() {
            return new ApplicationsChatModel(applicationsOpenAiModel(baseUrl()));
        }

        /** The application's own call through its model, with options of its own; the body it sent. */
        String callAnthropic(ChatModel model) {
            int sent = bodies.size();
            model.call(new Prompt(List.of(new SystemMessage("You decide."), new UserMessage("hello")),
                    AnthropicChatOptions.builder().maxTokens(500).build()));
            return bodies.get(sent);
        }

        String callOpenAi(ChatModel model) {
            int sent = bodies.size();
            model.call(new Prompt(List.of(new SystemMessage("You decide."), new UserMessage("hello")),
                    OpenAiChatOptions.builder().maxTokens(100).build()));
            return bodies.get(sent);
        }

        void stop() {
            server.stop(0);
        }
    }
}
