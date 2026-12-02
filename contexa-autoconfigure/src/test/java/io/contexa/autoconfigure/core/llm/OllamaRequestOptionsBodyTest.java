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
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.ollama.OllamaChatModel;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.ai.ollama.api.OllamaChatOptions;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What an Ollama call of Contexa sends, as Spring AI 2.0.3's Ollama model writes it over a local
 * server: the call's model, the context length every call asks for (16,384 tokens by default), the answer limit as
 * num_predict, the platform's temperature, and thinking turned off when the call asks for it, as
 * ProviderAwareChatOptionsFactoryTest and OllamaChatModelOptionsAutoConfigurationTest expect of the options.
 */
class OllamaRequestOptionsBodyTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String ANSWER = "{\"model\":\"qwen3:8b\",\"created_at\":\"2026-11-11T00:00:00Z\","
            + "\"message\":{\"role\":\"assistant\",\"content\":\"ALLOW\"},\"done_reason\":\"stop\",\"done\":true,"
            + "\"total_duration\":1,\"load_duration\":1,\"prompt_eval_count\":1,\"prompt_eval_duration\":1,"
            + "\"eval_count\":1,\"eval_duration\":1}";

    @Test
    @DisplayName("An Ollama call sends its model, context length, answer limit, temperature and thinking off")
    void anOllamaCallSendsItsOptions() {
        JsonNode body = sentBody("qwen3:8b", context -> context.addMetadata("disableOllamaThinking", true));

        assertThat(body.get("model").asString()).isEqualTo("qwen3:8b");
        assertThat(body.get("stream").asBoolean()).isFalse();
        JsonNode options = body.get("options");
        assertThat(options.get("num_ctx").asInt()).isEqualTo(16_384);
        assertThat(options.get("num_predict").asInt()).isEqualTo(2_048);
        assertThat(options.get("temperature").asDouble()).isEqualTo(0.0d);
        assertThat(body.has("think")).isTrue();
        assertThat(body.get("think").asBoolean()).isFalse();
    }

    @Test
    @DisplayName("An Ollama call that does not ask for thinking off sends no think field")
    void anOllamaCallWithoutThinkingOffSendsNoThinkField() {
        JsonNode body = sentBody("llama3.1:8b", context -> {
        });

        assertThat(body.get("model").asString()).isEqualTo("llama3.1:8b");
        assertThat(body.get("options").get("num_predict").asInt()).isEqualTo(2_048);
        assertThat(body.has("think") && !body.get("think").isNull()).isFalse();
    }

    /** The body an orchestrator call of Contexa on an Ollama model of the given model sends. */
    private static JsonNode sentBody(String modelName, Consumer<ExecutionContext> settings) {
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = ollama(bodies);
        try {
            OllamaChatModel model = OllamaChatModel.builder()
                    .ollamaApi(OllamaApi.builder().baseUrl("http://127.0.0.1:" + server.getAddress().getPort()).build())
                    .options(OllamaChatOptions.builder().model(modelName).build())
                    .build();
            ExecutionContext context = ExecutionContext.from(new Prompt("security prompt"));
            context.setRequestId("ollama-request-options");
            context.setMaxTokens(2_048);
            context.setTemperature(0.0d);
            context.setPreferredModel(modelName);
            context.addMetadata("selectedModelProvider", "ollama");
            context.addMetadata("disableRetries", true);
            settings.accept(context);

            orchestrator(model).execute(context).block();
        } finally {
            server.stop(0);
        }
        assertThat(bodies).hasSize(1);
        return JSON.readTree(bodies.get(0));
    }

    private static HttpServer ollama(List<String> bodies) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/api/chat", exchange -> {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                byte[] answer = ANSWER.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, answer.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(answer);
                }
            });
            server.start();
            return server;
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }

    private static UnifiedLLMOrchestrator orchestrator(ChatModel model) {
        ModelSelectionStrategy selection = new ModelSelectionStrategy() {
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
        return new UnifiedLLMOrchestrator(selection, null, new TieredLLMProperties(), new AdvisorRegistry(),
                new SecurityPlaneProperties());
    }
}
