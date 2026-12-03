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

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Contexa retries a failed provider call itself. The client of the model it made for its own calls must not retry the
 * request again beneath it, or a failing provider received the client's tries for every one of Contexa's (three times
 * as many as with Spring AI 1.1). The model of the application keeps the retries the application set.
 */
class ChatModelClientRetriesTest {

    private static final int APPLICATION_RETRIES = 2;

    private final AtomicInteger requests = new AtomicInteger();
    private HttpServer server;

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private String failingProvider(String body) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            byte[] answer = body.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(500, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
        });
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Test
    @DisplayName("An Anthropic model Contexa made for its own calls sends a failing request once, and the application's model keeps its retries")
    void anAnthropicCopySendsAFailingRequestOnce() throws Exception {
        String baseUrl = failingProvider("{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"boom\"}}");
        AnthropicChatModel application = AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").baseUrl(baseUrl).model("claude-haiku-5-5")
                        .maxRetries(APPLICATION_RETRIES).build())
                .build();
        ChatModel contexas = ChatModelVariants.copyOf(application).orElseThrow();

        assertThatThrownBy(() -> contexas.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(requests.get()).as("Contexa's copy retries nothing itself").isEqualTo(1);

        requests.set(0);
        assertThatThrownBy(() -> application.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(requests.get()).as("the application's model keeps its retries").isEqualTo(1 + APPLICATION_RETRIES);
    }

    @Test
    @DisplayName("A variant of another model id of an Anthropic model sends a failing request once as well")
    void anAnthropicVariantSendsAFailingRequestOnce() throws Exception {
        String baseUrl = failingProvider("{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"boom\"}}");
        AnthropicChatModel application = AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").baseUrl(baseUrl).model("claude-haiku-5-5")
                        .maxRetries(APPLICATION_RETRIES).build())
                .build();
        ChatModel layer2 = ChatModelVariants.withModel(application, "claude-opus-5-5").orElseThrow();

        assertThatThrownBy(() -> layer2.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);

        assertThat(requests.get()).isEqualTo(1);
    }

    @Test
    @DisplayName("An OpenAI model whose options carry its credentials gives a copy that sends a failing request once")
    void anOpenAiCopySendsAFailingRequestOnce() throws Exception {
        String baseUrl = failingProvider("{\"error\":{\"message\":\"boom\",\"type\":\"server_error\",\"code\":null}}");
        OpenAiChatModel application = OpenAiChatModel.builder()
                .options(OpenAiChatOptions.builder().apiKey("test").baseUrl(baseUrl).model("gpt-5-nano")
                        .maxRetries(APPLICATION_RETRIES).build())
                .build();
        ChatModel contexas = ChatModelVariants.copyOf(application).orElseThrow();

        assertThatThrownBy(() -> contexas.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(requests.get()).as("Contexa's copy retries nothing itself").isEqualTo(1);

        requests.set(0);
        assertThatThrownBy(() -> application.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(requests.get()).as("the application's model keeps its retries").isEqualTo(1 + APPLICATION_RETRIES);
    }
}
