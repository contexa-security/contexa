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
import io.contexa.contexacore.std.llm.client.provider.OpenAiModelClients;
import io.contexa.contexacore.std.pipeline.streaming.JsonStreamingProcessor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.model.openai.autoconfigure.OpenAiChatAutoConfiguration;
import org.springframework.ai.model.tool.ToolCallingManager;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * The OpenAI chat model Spring AI's auto-configuration builds keeps its connection
 * settings out of its options, so Contexa builds clients of its own for it from the same connection properties; Contexa's
 * calls then run on Contexa's connection pool and dispatcher with the application's settings, as Spring AI 1.1's model,
 * built on the application's RestClient builder, sent them over Contexa's connection. A model the application
 * built itself gets no such clients.
 */
class ContexaOpenAiModelClientsTest {

    private static final String ANSWER = "{\"id\":\"chatcmpl-1\",\"object\":\"chat.completion\",\"created\":1,"
            + "\"model\":\"gpt-5-nano\",\"choices\":[{\"index\":0,\"message\":{\"role\":\"assistant\","
            + "\"content\":\"ok\",\"refusal\":null},\"logprobs\":null,\"finish_reason\":\"stop\"}],"
            + "\"usage\":{\"prompt_tokens\":1,\"completion_tokens\":1,\"total_tokens\":2}}";

    private static ApplicationContextRunner runner(String baseUrl) {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OpenAiChatAutoConfiguration.class,
                        OpenAiChatModelOptionsAutoConfiguration.class, CoreLLMTieredAutoConfiguration.class))
                .withBean(ToolCallingManager.class, () -> ToolCallingManager.builder().build())
                .withBean(ContexaProperties.class)
                .withBean(AdvisorRegistry.class, () -> mock(AdvisorRegistry.class))
                .withBean(JsonStreamingProcessor.class, () -> mock(JsonStreamingProcessor.class))
                .withPropertyValues("spring.ai.openai.api-key=test", "spring.ai.openai.base-url=" + baseUrl,
                        "spring.ai.openai.chat.model=gpt-5-nano", "spring.ai.openai.max-retries=0",
                        "contexa.llm.selection.chat.priority=openai");
    }

    @Test
    @DisplayName("Contexa's copy of Spring AI's auto-configured OpenAI model runs on clients of its own that reach the configured server")
    void contexasCopyOfTheAutoConfiguredModelRunsOnClientsOfItsOwn() throws Exception {
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] answer = ANSWER.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
        });
        server.start();
        try {
            runner("http://127.0.0.1:" + server.getAddress().getPort()).run(context -> {
                assertThat(context).hasNotFailed();
                OpenAiChatModel application = context.getBean("openAiChatModel", OpenAiChatModel.class);
                ChatModel contexas = context.getBean("contexaPrimaryChatModel", ChatModel.class);

                assertThat(contexas).isInstanceOf(OpenAiChatModel.class).isNotSameAs(application);
                assertThat(((OpenAiChatOptions) application.getOptions()).getApiKey())
                        .as("Spring AI keeps the connection settings out of the model's options").isNull();
                assertThat(ReflectionTestUtils.getField(contexas, "openAiClient"))
                        .isNotSameAs(ReflectionTestUtils.getField(application, "openAiClient"));
                assertThat(ReflectionTestUtils.getField(contexas, "openAiClientAsync"))
                        .isNotSameAs(ReflectionTestUtils.getField(application, "openAiClientAsync"));

                contexas.call(new Prompt("hello"));
            });
        } finally {
            server.stop(0);
        }

        assertThat(bodies).hasSize(1);
        assertThat(bodies.get(0)).contains("\"model\":\"gpt-5-nano\"");
    }

    @Test
    @DisplayName("Contexa's copy of the auto-configured model sends a failing request once while the application's model keeps its retries")
    void contexasCopySendsAFailingRequestOnceAndTheApplicationsModelKeepsItsRetries() throws Exception {
        AtomicInteger requests = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] failure = "{\"error\":{\"message\":\"boom\",\"type\":\"server_error\",\"code\":null}}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(500, failure.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(failure);
            }
        });
        server.start();
        try {
            runner("http://127.0.0.1:" + server.getAddress().getPort())
                    .withPropertyValues("spring.ai.openai.max-retries=2")
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        OpenAiChatModel application = context.getBean("openAiChatModel", OpenAiChatModel.class);
                        ChatModel contexas = context.getBean("contexaPrimaryChatModel", ChatModel.class);

                        assertThatThrownBy(() -> contexas.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
                        assertThat(requests.get()).as("Contexa's copy retries nothing itself").isEqualTo(1);

                        requests.set(0);
                        assertThatThrownBy(() -> application.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
                        assertThat(requests.get()).as("the application's model keeps its retries").isEqualTo(3);
                    });
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("Contexa's clients are made once for Spring AI's auto-configured model and not for a model the application built")
    void theClientsAreMadeOnlyForTheAutoConfiguredModel() {
        runner("http://127.0.0.1:1").run(context -> {
            assertThat(context).hasNotFailed();
            OpenAiModelClients clients = context.getBean(OpenAiModelClients.class);
            OpenAiChatModel application = context.getBean("openAiChatModel", OpenAiChatModel.class);
            OpenAiChatModel builtByTheApplication = OpenAiChatModel.builder()
                    .options(OpenAiChatOptions.builder().apiKey("test").model("gpt-5-nano").build())
                    .build();

            assertThat(clients.clientsFor(application)).isPresent();
            assertThat(clients.clientsFor(application).orElseThrow())
                    .isSameAs(clients.clientsFor(application).orElseThrow());
            assertThat(clients.clientsFor(builtByTheApplication)).isEmpty();
        });
    }
}
