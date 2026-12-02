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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.messages.SystemMessage;
import org.springframework.ai.chat.messages.UserMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.mock.env.MockEnvironment;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A security decision's model request through Spring AI 2.0.3 against the request Spring
 * AI 1.1.8 sent for the same input. The input and the request are those of a Spring Boot 3.x run (one Layer 1 call, one
 * Layer 2 call with its 2,560-token limit), copied byte for byte into the test resources under {@code /boot4/judgment-3x/}.
 * The call goes as a decision's does: the application's Anthropic model, Contexa's instance of
 * it, the orchestrator's raw call with the decision's output schema, its answer limit and its determinism.
 *
 * <p>Three layers are compared: (1) the system and user text are the same characters, (2) the model, max_tokens, the
 * system prompt's cache mark, no thinking and no sampling are the same values, (3) the whole body is the same after four
 * normalizations, and nothing else: the order of object keys at any depth; {@code output_format} and
 * {@code output_config.format}; 1.1.8's {@code "stream": false} and no key; and 1.1.8's user content of one text block
 * with only its type and text and 2.0.3's content of that text.
 */
class JudgmentRequestBodyAsSpringAi11Test {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String BASELINE = "/boot4/judgment-3x/";
    private static final String USER_ROLE_LABEL = "[user]\n";
    private static final String ANSWER = "{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
            + "\"model\":\"claude-haiku-5-5\",\"content\":[{\"type\":\"text\",\"text\":\"{\\\"action\\\":\\\"ALLOW\\\"}\"}],"
            + "\"stop_reason\":\"end_turn\",\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}";

    static Stream<Arguments> calls() {
        return Stream.of(Arguments.of("A-BLOCK-call1", 1), Arguments.of("P-ESCALATE-ASYNC-call3", 2));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("calls")
    @DisplayName("The system and user text of a decision request are the characters Spring AI 1.1.8 sent")
    void theTextsAreTheOnesOfBefore(String call, int layer) {
        JsonNode before = baseline(call, "body.json");
        JsonNode sent = sentBody(call, layer);

        assertThat(systemText(sent)).isEqualTo(systemText(before));
        assertThat(userText(sent)).isEqualTo(userText(before));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("calls")
    @DisplayName("The model, answer limit and system prompt cache mark of a decision request are the values Spring AI 1.1.8 sent, with no thinking and no sampling")
    void theParametersAreTheValuesOfBefore(String call, int layer) {
        JsonNode before = baseline(call, "body.json");
        JsonNode sent = sentBody(call, layer);

        assertThat(sent.get("model")).isEqualTo(before.get("model"));
        assertThat(sent.get("max_tokens").asLong()).isEqualTo(before.get("max_tokens").asLong());
        assertThat(cacheMark(sent)).isEqualTo(cacheMark(before)).isNotNull();
        for (String absent : List.of("thinking", "temperature", "top_p", "top_k")) {
            assertThat(sent.has(absent)).as(absent).isEqualTo(before.has(absent)).isFalse();
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("calls")
    @DisplayName("A decision request body is the body Spring AI 1.1.8 sent after the migration's four normalizations")
    void theBodyIsTheBodyOfBefore(String call, int layer) {
        JsonNode before = baseline(call, "body.json");
        JsonNode sent = sentBody(call, layer);

        assertThat(sent).as("the body sent, compared with the 1.1.8 body of %s", call)
                .isEqualTo(asSpringAi2Writes(before));
    }

    /**
     * The comparison of layer (3) fails on any difference the four normalizations do not name: the Layer 1 baseline
     * body with its user content split into two text blocks, with a cache mark on its block, with its answer limit
     * written as a decimal, and with a key 2.0.3 does not send, against the baseline body as 2.0.3 writes it.
     */
    @Test
    @DisplayName("A difference outside the four normalizations still fails the decision body comparison")
    void aDifferenceOutsideTheNormalizationsStillFails() {
        JsonNode before = baseline("A-BLOCK-call1", "body.json");
        JsonNode sent = asSpringAi2Writes(before);
        String text = userText(before);

        assertThat(sent).isEqualTo(asSpringAi2Writes(before));
        ObjectNode twoBlocks = (ObjectNode) before.deepCopy();
        ((ObjectNode) twoBlocks.get("messages").get(0)).set("content", JSON.readTree(JSON.writeValueAsString(List.of(
                Map.of("type", "text", "text", text.substring(0, 10)),
                Map.of("type", "text", "text", text.substring(10))))));
        ObjectNode markedBlock = (ObjectNode) before.deepCopy();
        ((ObjectNode) markedBlock.get("messages").get(0).get("content").get(0)).putObject("cache_control")
                .put("type", "ephemeral");
        ObjectNode decimalLimit = (ObjectNode) before.deepCopy();
        decimalLimit.put("max_tokens", 4096.0d);
        ObjectNode extraKey = (ObjectNode) before.deepCopy();
        extraKey.put("temperature", 0.0d);

        for (JsonNode changed : List.of(twoBlocks, markedBlock, decimalLimit, extraKey)) {
            assertThat(asSpringAi2Writes(changed)).isNotEqualTo(sent);
        }
    }

    /** The body the decision's request sends through Spring AI 2.0.3, for the baseline's input of a call. */
    private static JsonNode sentBody(String call, int layer) {
        JsonNode params = baseline(call, "params.json");
        String system = text(call, "system.txt");
        String user = text(call, "user.txt");
        assertThat(user).startsWith(USER_ROLE_LABEL);
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = provider(bodies);
        try {
            AnthropicChatModel application = AnthropicChatModel.builder()
                    .options(AnthropicChatOptions.builder().apiKey("test")
                            .baseUrl("http://127.0.0.1:" + server.getAddress().getPort()).maxRetries(0)
                            .model(params.get("model").asString()).build())
                    .build();
            ChatModel contexas = new ContexaChatModelCopies(new MockEnvironment()).of(application);
            ExecutionContext context = ExecutionContext.from(new Prompt(List.of(new SystemMessage(system),
                    new UserMessage(user.substring(USER_ROLE_LABEL.length())))));
            context.setRequestId("judgment-request-body-" + call);
            context.setMaxTokens(params.get("max_tokens").asInt());
            context.setTemperature(0.0d);
            context.setSeed(1);
            context.setTier(layer);
            context.addMetadata(ExecutionContext.OUTPUT_SCHEMA,
                    JSON.writeValueAsString(params.get("output_format").get("schema")));
            context.addMetadata("anthropicThinking", "PROVIDER_DEFAULT");
            context.addMetadata("anthropicThinkingAllowanceTokens", 0);
            context.addMetadata("disableRetries", true);

            orchestrator(contexas).execute(context).block();
        } finally {
            server.stop(0);
        }
        assertThat(bodies).hasSize(1);
        return JSON.readTree(bodies.get(0));
    }

    private static String systemText(JsonNode body) {
        return texts(body.get("system"));
    }

    private static String userText(JsonNode body) {
        JsonNode messages = body.get("messages");
        assertThat(messages.size()).isEqualTo(1);
        assertThat(messages.get(0).get("role").asString()).isEqualTo("user");
        return texts(messages.get(0).get("content"));
    }

    /** A content value's text: the string itself, or the text of its text blocks in their order. */
    private static String texts(JsonNode content) {
        if (content.isString()) {
            return content.asString();
        }
        StringBuilder text = new StringBuilder();
        for (JsonNode block : content) {
            assertThat(block.get("type").asString()).isEqualTo("text");
            text.append(block.get("text").asString());
        }
        return text.toString();
    }

    private static JsonNode cacheMark(JsonNode body) {
        JsonNode system = body.get("system");
        return system.isArray() && !system.isEmpty() ? system.get(system.size() - 1).get("cache_control") : null;
    }

    /**
     * The 1.1.8 body after the output format, stream and user content normalizations, on a copy; the key order is left to
     * the comparison of objects, which ignores it. The
     * normalizations are applied to the 1.1.8 body only, so a {@code "stream": false} or a block content of 2.0.3's own
     * is a difference; nothing else is changed.
     */
    private static JsonNode asSpringAi2Writes(JsonNode springAi11Body) {
        ObjectNode copy = (ObjectNode) springAi11Body.deepCopy();
        JsonNode stream = copy.get("stream");
        if (stream != null && stream.isBoolean() && !stream.asBoolean()) {
            copy.remove("stream");
        }
        JsonNode outputFormat = copy.remove("output_format");
        if (outputFormat != null) {
            ObjectNode outputConfig = copy.has("output_config")
                    ? (ObjectNode) copy.get("output_config") : copy.putObject("output_config");
            outputConfig.set("format", outputFormat);
        }
        JsonNode messages = copy.get("messages");
        if (messages != null && messages.isArray()) {
            for (JsonNode message : messages) {
                JsonNode content = message.get("content");
                if (message instanceof ObjectNode user && "user".equals(message.path("role").asString())
                        && isOneTextBlock(content)) {
                    user.put("content", content.get(0).get("text").asString());
                }
            }
        }
        return copy;
    }

    /** A content of one block with only the keys type ("text") and text. */
    private static boolean isOneTextBlock(JsonNode content) {
        if (content == null || !content.isArray() || content.size() != 1) {
            return false;
        }
        JsonNode block = content.get(0);
        return block.isObject() && block.size() == 2 && "text".equals(block.path("type").asString())
                && block.has("text") && block.get("text").isString();
    }

    private static HttpServer provider(List<String> bodies) {
        try {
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

    private static JsonNode baseline(String call, String kind) {
        return JSON.readTree(text(call, kind));
    }

    private static String text(String call, String kind) {
        String name = BASELINE + call + "." + kind;
        try (InputStream in = JudgmentRequestBodyAsSpringAi11Test.class.getResourceAsStream(name)) {
            assertThat(in).as(name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException ex) {
            throw new UncheckedIOException(ex);
        }
    }
}
