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

import com.sun.net.httpserver.HttpServer;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.messages.SystemMessage;
import org.springframework.ai.chat.messages.UserMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A chat model the orchestrator is handed as the application has it (one Contexa could not make an instance of
 * its own of: a wrapper, a copy that failed, a model Contexa did not build) keeps the default options the application
 * gave it, whatever Contexa's calls on it ask for: the default sampling of a model that takes no other, thinking on an
 * older model, and the resend after a provider refusal. The application's own call through the same model sends the
 * body it sent before Contexa called it. The real Spring AI 2.0.3 Anthropic model over a local HTTP server; no provider
 * is called.
 * <p>
 * The sampling values the tests set stand for an application that still sets them through Spring AI's deprecated
 * option methods. Spring AI 2.1 sends no sampling value to any Claude model, the application's own call included, so
 * the application's body carries none either before or after Contexa's call.
 */
@SuppressWarnings("removal")
@DisplayName("Contexa calls leave the default options of the chat model the application has as they are")
class ApplicationChatModelDefaultsTest {

    private static final String ANSWER = "{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
            + "\"model\":\"m\",\"content\":[{\"type\":\"text\",\"text\":\"{\\\"action\\\":\\\"ALLOW\\\"}\"}],"
            + "\"stop_reason\":\"end_turn\",\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}";

    @Test
    @DisplayName("A Contexa call on a model that takes only the default sampling leaves the application's options and body")
    void aModelThatTakesOnlyTheDefaultSamplingKeepsTheApplicationsOptions() throws IOException {
        try (ApplicationsModel application = new ApplicationsModel("claude-haiku-5-5")) {
            String before = application.callItself();
            application.orchestrator().execute(decisionCall("PROVIDER_DEFAULT", null)).block();
            String after = application.callItself();

            assertThat(after).isEqualTo(before).doesNotContain("\"temperature\"").doesNotContain("\"top_k\"");
            assertThat(application.defaults().getTemperature()).isEqualTo(0.8d);
            assertThat(application.defaults().getTopK()).isEqualTo(5);
        }
    }

    @Test
    @DisplayName("A Contexa call with thinking on an older model leaves the application's temperature")
    void thinkingOnAnOlderModelKeepsTheApplicationsTemperature() throws IOException {
        try (ApplicationsModel application = new ApplicationsModel("claude-sonnet-4-6")) {
            String before = application.callItself();
            application.orchestrator().execute(decisionCall("BUDGET", 2048)).block();
            String after = application.callItself();

            assertThat(after).isEqualTo(before).doesNotContain("\"temperature\"");
            assertThat(application.defaults().getTemperature()).isEqualTo(0.8d);
            assertThat(application.defaults().getTopK()).isEqualTo(5);
        }
    }

    @Test
    @DisplayName("The resend after the provider refuses a sampling value leaves the application's options")
    void theResendAfterARefusalKeepsTheApplicationsOptions() throws IOException {
        try (ApplicationsModel application = new ApplicationsModel("claude-nova-application-defaults")) {
            String before = application.callItself();
            application.refuseNext("`temperature` is deprecated for this model.");
            try {
                application.orchestrator().execute(decisionCall("PROVIDER_DEFAULT", null)).block();
            } catch (RuntimeException ignored) {
            }
            String after = application.callItself();

            assertThat(after).isEqualTo(before).doesNotContain("\"temperature\"").doesNotContain("\"top_k\"");
            assertThat(application.defaults().getTemperature()).isEqualTo(0.8d);
            assertThat(application.defaults().getTopK()).isEqualTo(5);
        }
    }

    /** A security decision's model call as the pipeline step builds it, with the layer's thinking setting. */
    private static ExecutionContext decisionCall(String thinking, Integer budget) {
        ExecutionContext context = ExecutionContext.from(
                new Prompt(List.of(new SystemMessage("system rules"), new UserMessage("decide"))));
        context.setRequestId("application-defaults");
        context.setMaxTokens(4096);
        context.setTemperature(0.0d);
        context.setTier(1);
        context.addMetadata("anthropicThinking", thinking);
        if (budget != null) {
            context.addMetadata("anthropicThinkingBudgetTokens", budget);
        }
        context.addMetadata("anthropicThinkingAllowanceTokens", 0);
        context.addMetadata("disableRetries", true);
        return context;
    }

    /**
     * The application's Spring AI 2.0.3 Anthropic model on a client of its own, over a local HTTP server that keeps
     * every request body; it answers each request, and refuses the ones it is told to.
     */
    private static final class ApplicationsModel implements AutoCloseable {

        private final List<String> bodies = new CopyOnWriteArrayList<>();
        private final Queue<String> refusals = new ConcurrentLinkedQueue<>();
        private final HttpServer server;
        private final AnthropicChatModel model;

        private ApplicationsModel(String modelId) throws IOException {
            this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            this.server.createContext("/", exchange -> {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                String refusal = refusals.poll();
                byte[] answer = (refusal == null ? ANSWER
                        : "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\""
                                + refusal + "\"}}").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(refusal == null ? 200 : 400, answer.length);
                try (OutputStream out = exchange.getResponseBody()) {
                    out.write(answer);
                }
            });
            this.server.start();
            this.model = AnthropicChatModel.builder()
                    .options(AnthropicChatOptions.builder().apiKey("test")
                            .baseUrl("http://127.0.0.1:" + server.getAddress().getPort()).maxRetries(0)
                            .model(modelId).maxTokens(500).temperature(0.8d).topK(5).build())
                    .build();
        }

        private void refuseNext(String message) {
            refusals.add(message);
        }

        /** The application's own call through its model, with options of its own; the body it sent. */
        private String callItself() {
            int sent = bodies.size();
            model.call(new Prompt(List.of(new SystemMessage("You decide."), new UserMessage("hello")),
                    AnthropicChatOptions.builder().maxTokens(500).build()));
            return bodies.get(sent);
        }

        private AnthropicChatOptions defaults() {
            return (AnthropicChatOptions) model.getOptions();
        }

        private UnifiedLLMOrchestrator orchestrator() {
            ChatModel selected = model;
            ModelSelectionStrategy selection = new ModelSelectionStrategy() {
                @Override
                public ChatModel selectModel(ExecutionContext context) {
                    return selected;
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

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
