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
import io.contexa.contexacore.std.llm.model.ChatModelVariants;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.messages.SystemMessage;
import org.springframework.ai.chat.messages.UserMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The request body an Anthropic model call sends for a layer's thinking settings, read as Spring AI 2.0.3's own
 * Anthropic model writes it (the real AnthropicChatModel on the Anthropic SDK client over a local HTTP server; no
 * provider is called). The layer settings travel on the call's metadata as the pipeline step puts them there.
 *
 * <p>A whole body is compared with the body Spring AI 1.1.8 sent: the same after four normalizations (the order of
 * object keys at any depth; {@code output_format} and {@code output_config.format}; 1.1.8's {@code "stream": false}
 * and no key; 1.1.8's user content of one text block with only its type and text, and 2.0.3's content of that text),
 * and nothing else.
 * <p>
 * The sampling values the tests set stand for an application that still sets them through Spring AI's deprecated
 * option methods.
 */
@SuppressWarnings("removal")
class AnthropicThinkingRequestBodyTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final String ANSWER = "{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\","
            + "\"model\":\"m\",\"content\":[{\"type\":\"text\",\"text\":\"{\\\"action\\\":\\\"ALLOW\\\"}\"}],"
            + "\"stop_reason\":\"end_turn\",\"stop_sequence\":null,\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}";

    private final List<AnthropicServer> servers = new CopyOnWriteArrayList<>();

    @AfterEach
    void stopServers() {
        servers.forEach(AnthropicServer::stop);
    }

    /**
     * With the default settings the body is the one Spring AI 1.1.8 sent before the settings existed (the golden
     * bodies were captured on the core before the settings): Claude Haiku 5.5 at Layer 1, Claude Sonnet 5.5 at Layer 2,
     * and Claude Haiku 4.5. The one intended difference: Spring AI 1.1.8 sent the platform's temperature to Claude Haiku
     * 4.5, and Spring AI 2.1 sends no temperature to any Claude model.
     */
    @Test
    @DisplayName("The default settings send the body Spring AI 1.1.8 sent")
    void theDefaultSettingsSendTheBodyOfBefore() {
        assertSameBody(firstBody("claude-haiku-5-5", 4096, defaultSettings()),
                "{\"model\":\"claude-haiku-5-5\",\"messages\":[{\"content\":[{\"type\":\"text\",\"text\":\"decide\"}],"
                        + "\"role\":\"user\"}],\"system\":\"system rules\",\"max_tokens\":4096,\"stream\":false}");
        assertSameBody(firstBody("claude-sonnet-5-5", 2560, defaultSettings()),
                "{\"model\":\"claude-sonnet-5-5\",\"messages\":[{\"content\":[{\"type\":\"text\",\"text\":\"decide\"}],"
                        + "\"role\":\"user\"}],\"system\":\"system rules\",\"max_tokens\":2560,\"stream\":false}");
        assertSameBody(firstBody("claude-haiku-4-5", 4096, defaultSettings()),
                "{\"model\":\"claude-haiku-4-5\",\"messages\":[{\"content\":[{\"type\":\"text\",\"text\":\"decide\"}],"
                        + "\"role\":\"user\"}],\"system\":\"system rules\",\"max_tokens\":4096,\"stream\":false}");
    }

    /**
     * Claude Haiku 5.5 at Layer 1 with the default settings and with thinking off, and
     * Claude Sonnet 5.5 at Layer 2 with thinking off, which Contexa does not send (the refusal of Spring AI 1.1 is
     * kept).
     */
    @Test
    @DisplayName("The design examples send the bodies Spring AI 1.1.8 sent")
    void theDesignExamplesSendTheseBodies() {
        String messages = "\"messages\":[{\"content\":[{\"type\":\"text\",\"text\":\"decide\"}],\"role\":\"user\"}],"
                + "\"system\":\"system rules\",";
        String haikuDefault = firstBody("claude-haiku-5-5", 4096, defaultSettings());
        String haikuOff = firstBody("claude-haiku-5-5", 4096, settings("OFF", null, 0));
        AnthropicServer sonnet = server("claude-sonnet-5-5");
        sonnet.answer();
        ExecutionContext sonnetCall = decisionCall(2560, settings("OFF", null, 0));
        sonnet.orchestrator().execute(sonnetCall).block();
        String sonnetOff = sonnet.bodies.get(0);

        assertSameBody(haikuDefault, "{\"model\":\"claude-haiku-5-5\"," + messages
                + "\"max_tokens\":4096,\"stream\":false}");
        assertSameBody(haikuOff, "{\"model\":\"claude-haiku-5-5\"," + messages
                + "\"max_tokens\":4096,\"stream\":false,\"thinking\":{\"type\":\"disabled\"}}");
        assertSameBody(sonnetOff, "{\"model\":\"claude-sonnet-5-5\"," + messages
                + "\"max_tokens\":2560,\"stream\":false}");
        assertThat(sonnetCall.getMetadata().get("providerThinkingAdjustment"))
                .isEqualTo(List.of("NOT_EXPRESSIBLE_SPRING_AI_1_1"));
    }

    /** The default settings send no thinking field, and the call records that and the output limit. */
    @Test
    @DisplayName("The default settings record the model's default thinking and the output limit")
    void theDefaultSettingsRecordTheModelDefaultThinking() {
        AnthropicServer server = server("claude-haiku-5-5");
        server.answer();
        ExecutionContext call = decisionCall(4096, defaultSettings());

        server.orchestrator().execute(call).block();

        assertThat(call.getMetadata())
                .containsEntry("providerThinkingRequested", "PROVIDER_DEFAULT")
                .containsEntry("providerThinking", "ABSENT")
                .containsEntry("providerThinkingSource", "MODEL_DEFAULT")
                .containsEntry("providerMaxTokensSent", 4096)
                .doesNotContainKey("providerThinkingAdjustment");
    }

    /**
     * What each thinking setting sends to each row of the Claude API's table, a model first seen at call time included:
     * the thinking field,
     * the output limit (answer limit 4,096, budget 2,048, allowance 512) and no temperature, because Spring AI 2.1 does
     * not send sampling values to Claude models; adaptive thinking and between_tools are not sent and are recorded as
     * left out.
     */
    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("settingsPerModel")
    @DisplayName("Each thinking setting sends what the model takes")
    void eachSettingSendsWhatTheModelTakes(String model, String mode, String thinking, int maxTokens,
                                           boolean temperature, String adjustment) {
        AnthropicServer server = server(model);
        server.answer();
        ExecutionContext call = decisionCall(4096, settings(mode, 2048, 512));

        server.orchestrator().execute(call).block();

        JsonNode body = JSON.readTree(server.bodies.get(0));
        assertThat(body.has("thinking") ? body.get("thinking") : null).as("thinking")
                .isEqualTo(thinking != null ? JSON.readTree(thinking) : null);
        assertThat(body.get("max_tokens").asInt()).as("max_tokens").isEqualTo(maxTokens);
        assertThat(body.has("temperature")).as("temperature").isEqualTo(temperature);
        assertThat(body.has("output_config")).as("output_config").isFalse();
        assertThat(call.getMetadata()).containsEntry("providerMaxTokensSent", maxTokens);
        if (adjustment != null) {
            assertThat(call.getMetadata().get("providerThinkingAdjustment")).isEqualTo(List.of(adjustment));
        } else {
            assertThat(call.getMetadata()).doesNotContainKey("providerThinkingAdjustment");
        }
        if (!temperature) {
            assertThat(call.getMetadata().get("determinismNotApplied")).asList().contains("temperature");
        }
    }

    static Stream<Arguments> settingsPerModel() {
        String disabled = "{\"type\":\"disabled\"}";
        String budget = "{\"type\":\"enabled\",\"budget_tokens\":2048}";
        String notExpressible = "NOT_EXPRESSIBLE_SPRING_AI_1_1";
        String budgetRefused = "BUDGET_NOT_ACCEPTED_BY_MODEL";
        String alwaysOn = "OFF_NOT_POSSIBLE_ALWAYS_ON";
        return Stream.of(
                Arguments.of("claude-opus-5-5", "OFF", null, 4608, false, alwaysOn),
                Arguments.of("claude-opus-5-5", "ADAPTIVE", null, 4608, false, notExpressible),
                Arguments.of("claude-opus-5-5", "BUDGET", null, 4608, false, budgetRefused),
                Arguments.of("claude-fable-5-1", "OFF", null, 4608, false, alwaysOn),
                Arguments.of("claude-mythos-preview", "OFF", null, 4608, false, alwaysOn),
                Arguments.of("claude-mythos-preview", "BUDGET", budget, 6144, false, null),
                Arguments.of("claude-opus-5", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-opus-5", "BUDGET", null, 4608, false, budgetRefused),
                Arguments.of("claude-sonnet-5-5", "OFF", null, 4608, false, notExpressible),
                Arguments.of("claude-sonnet-5-5", "ADAPTIVE", null, 4608, false, notExpressible),
                Arguments.of("claude-sonnet-5-5", "BUDGET", null, 4608, false, budgetRefused),
                Arguments.of("claude-sonnet-5", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-haiku-5-5", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-haiku-5-5", "ADAPTIVE", null, 4608, false, notExpressible),
                Arguments.of("claude-haiku-5-5", "BUDGET", null, 4608, false, budgetRefused),
                Arguments.of("claude-opus-4-7", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-opus-4-8", "ADAPTIVE", null, 4096, false, notExpressible),
                Arguments.of("claude-opus-4-7", "BUDGET", null, 4096, false, budgetRefused),
                Arguments.of("claude-sonnet-4-6", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-sonnet-4-6", "ADAPTIVE", null, 4096, false, notExpressible),
                Arguments.of("claude-sonnet-4-6", "BUDGET", budget, 6144, false, null),
                Arguments.of("claude-opus-4-5-20251101", "ADAPTIVE", null, 4096, false, "ADAPTIVE_NOT_ACCEPTED_BY_MODEL"),
                Arguments.of("claude-opus-4-5", "BUDGET", budget, 6144, false, null),
                Arguments.of("claude-haiku-4-5", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-haiku-4-5-20251001", "BUDGET", budget, 6144, false, null),
                Arguments.of("claude-sonnet-4-20250514", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-nova-1", "OFF", disabled, 4096, false, null),
                Arguments.of("claude-nova-1", "ADAPTIVE", null, 4096, false, notExpressible),
                Arguments.of("claude-nova-1", "BUDGET", budget, 6144, false, null));
    }

    /**
     * Thinking on an older model takes the temperature out of the request and leaves the model's default
     * temperature (Spring AI's 0.8) out of it, and the call records the platform's temperature as
     * not applied; a later call without thinking sends no temperature either, since Spring AI 2.1 sends none to any
     * Claude model.
     */
    @Test
    @DisplayName("Thinking on an older model sends no temperature")
    void thinkingOnAnOlderModelSendsNoTemperature() {
        AnthropicServer server = server("claude-sonnet-4-6");
        server.answer();
        server.answer();
        ExecutionContext budgetCall = decisionCall(4096, settings("BUDGET", 2048, 0));
        ExecutionContext defaultCall = decisionCall(4096, defaultSettings());

        server.orchestrator().execute(budgetCall).block();
        server.orchestrator().execute(defaultCall).block();

        JsonNode body = JSON.readTree(server.bodies.get(0));
        assertThat(body.get("thinking")).isEqualTo(JSON.readTree("{\"type\":\"enabled\",\"budget_tokens\":2048}"));
        assertThat(body.has("temperature")).isFalse();
        assertThat(body.get("max_tokens").asInt()).isEqualTo(6144);
        assertThat(budgetCall.getMetadata().get("determinismNotApplied")).isEqualTo(List.of("temperature", "seed"));
        assertThat(budgetCall.getMetadata()).containsEntry("providerThinking", "ENABLED")
                .containsEntry("providerThinkingBudgetTokens", 2048)
                .containsEntry("providerThinkingSource", "LAYER_SETTING");
        assertThat(JSON.readTree(server.bodies.get(1)).has("temperature"))
                .as("Spring AI 2.1 sends no temperature to a Claude model, with thinking or without").isFalse();
    }

    /**
     * A thinking budget in the Spring AI default options is sent as the model's
     * defaults have it, the output limit adds that budget to the answer limit, and the older model loses its temperature.
     */
    @Test
    @DisplayName("A Spring AI default thinking budget is added to the answer limit")
    void aSpringAiDefaultThinkingBudgetIsAddedToTheAnswerLimit() {
        AnthropicServer server = server(AnthropicChatOptions.builder().model("claude-sonnet-4-6")
                .maxTokens(500).temperature(0.8d).thinkingEnabled(2048L));
        server.answer();
        ExecutionContext call = decisionCall(4096, defaultSettings());

        server.orchestrator().execute(call).block();

        JsonNode body = JSON.readTree(server.bodies.get(0));
        assertThat(body.get("thinking")).isEqualTo(JSON.readTree("{\"type\":\"enabled\",\"budget_tokens\":2048}"));
        assertThat(body.get("max_tokens").asInt()).isEqualTo(6144);
        assertThat(body.has("temperature")).isFalse();
        assertThat(call.getMetadata()).containsEntry("providerThinkingSource", "SPRING_AI_DEFAULT_OPTIONS")
                .containsEntry("providerThinking", "ENABLED");
    }

    /**
     * For a model first seen at call time: thinking off with an effort the model takes only at high or
     * below leaves both out; an effort level the model lacks is left out; any effort is recorded as not sent (the
     * refusal of Spring AI 1.1 is kept) and never reaches the body.
     */
    @Test
    @DisplayName("An effort is never sent and a conflict leaves both fields out")
    void anEffortIsNeverSentAndAConflictLeavesBothFieldsOut() {
        AnthropicServer conflict = server("claude-haiku-5-5");
        conflict.answer();
        Map<String, Object> offWithXhigh = settings("OFF", null, 0);
        offWithXhigh.put("anthropicEffort", "XHIGH");
        AnthropicServer lacking = server("claude-sonnet-4-6");
        lacking.answer();
        Map<String, Object> xhighOnSonnet46 = settings("PROVIDER_DEFAULT", null, 0);
        xhighOnSonnet46.put("anthropicEffort", "XHIGH");
        AnthropicServer low = server("claude-haiku-5-5");
        low.answer();
        Map<String, Object> lowEffort = settings("OFF", null, 0);
        lowEffort.put("anthropicEffort", "LOW");

        ExecutionContext conflictCall = decisionCall(4096, offWithXhigh);
        ExecutionContext lackingCall = decisionCall(4096, xhighOnSonnet46);
        ExecutionContext lowCall = decisionCall(4096, lowEffort);
        conflict.orchestrator().execute(conflictCall).block();
        lacking.orchestrator().execute(lackingCall).block();
        low.orchestrator().execute(lowCall).block();

        assertThat(JSON.readTree(conflict.bodies.get(0)).has("thinking")).isFalse();
        assertThat(conflictCall.getMetadata().get("providerThinkingAdjustment"))
                .isEqualTo(List.of("OFF_WITH_EFFORT_NOT_ACCEPTED"));
        assertThat(conflictCall.getMetadata()).containsEntry("providerEffortRequested", "XHIGH");
        assertThat(lackingCall.getMetadata().get("providerThinkingAdjustment")).isEqualTo(List.of("EFFORT_NOT_SUPPORTED"));
        assertThat(JSON.readTree(low.bodies.get(0)).get("thinking")).isEqualTo(JSON.readTree("{\"type\":\"disabled\"}"));
        assertThat(lowCall.getMetadata().get("providerThinkingAdjustment"))
                .isEqualTo(List.of("NOT_EXPRESSIBLE_SPRING_AI_1_1"));
        for (AnthropicServer server : List.of(conflict, lacking, low)) {
            assertThat(server.bodies.get(0)).doesNotContain("effort").doesNotContain("output_config");
        }
    }

    /**
     * A 400 that names the thinking field the call sent (each of the Claude API's refusals Contexa can provoke) is
     * sent once more without it, with the allowance on the answer limit as the model's default is then unknown; the
     * model's later calls leave the field out from the start.
     */
    @ParameterizedTest(name = "{0}")
    @MethodSource("thinkingRefusals")
    @DisplayName("A refused thinking field is sent once more without it")
    void aRefusedThinkingFieldIsSentOnceMoreWithoutIt(String model, String mode, String refusal) {
        AnthropicServer server = server(model);
        server.refuse(400, refusal);
        server.answer();
        server.answer();
        ExecutionContext first = decisionCall(4096, settings(mode, 2048, 512));
        ExecutionContext later = decisionCall(4096, settings(mode, 2048, 512));

        String answer = server.orchestrator().execute(first).block();
        server.orchestrator().execute(later).block();

        assertThat(answer).isEqualTo("{\"action\":\"ALLOW\"}");
        assertThat(server.bodies).hasSize(3);
        assertThat(JSON.readTree(server.bodies.get(0)).has("thinking")).isTrue();
        JsonNode resent = JSON.readTree(server.bodies.get(1));
        assertThat(resent.has("thinking")).isFalse();
        assertThat(resent.get("max_tokens").asInt()).isEqualTo(4608);
        assertThat(first.getMetadata().get("providerThinkingAdjustment"))
                .isEqualTo(List.of("PROVIDER_REJECTED_RESENT_WITHOUT_THINKING"));
        assertThat(first.getMetadata().get("providerRejectedFields")).isEqualTo(List.of("thinking"));
        assertThat(first.getMetadata()).doesNotContainKey("providerCallFailed");
        assertThat(JSON.readTree(server.bodies.get(2)).has("thinking")).isFalse();
        assertThat(later.getMetadata().get("providerThinkingAdjustment"))
                .isEqualTo(List.of("PROVIDER_REJECTED_EARLIER_LEFT_OUT"));
    }

    static Stream<Arguments> thinkingRefusals() {
        return Stream.of(
                Arguments.of("claude-nova-enabled", "BUDGET", "\\\"thinking.type.enabled\\\" is not supported for this"
                        + " model. Use \\\"thinking.type.adaptive\\\" and \\\"output_config.effort\\\" to control thinking"
                        + " behavior."),
                Arguments.of("claude-nova-disabled", "OFF", "\\\"thinking.type.disabled\\\" is not supported for this"
                        + " model."),
                Arguments.of("claude-nova-disabled-effort", "OFF", "output_config.effort 'xhigh' is not supported when"
                        + " thinking is disabled on this model."));
    }

    /**
     * A 400 that names no field the call sent, and a rate limit that names the thinking field, are not sent again
     * by the safety net: one request, and the failure is today's. The model client retries nothing here
     * ({@code maxRetries} 0), so a second request could only come from Contexa.
     */
    @Test
    @DisplayName("A refusal of something else is not sent again")
    void aRefusalOfSomethingElseIsNotSentAgain() {
        AnthropicServer other = server("claude-nova-other");
        other.refuse(400, "messages: text content blocks must be non-empty");
        AnthropicServer limited = server("claude-nova-limited");
        limited.refuse(429, "rate limit for requests with thinking reached");
        Map<String, Object> noRetries = settings("BUDGET", 2048, 0);
        noRetries.put("disableRetries", true);

        assertThatThrownBy(() -> other.orchestrator().execute(decisionCall(4096, settings("BUDGET", 2048, 0))).block())
                .hasMessageContaining("400");
        assertThatThrownBy(() -> limited.orchestrator().execute(decisionCall(4096, noRetries)).block())
                .hasMessageContaining("429");

        assertThat(other.bodies).hasSize(1);
        assertThat(limited.bodies).hasSize(1);
    }

    /** A resend refused again fails as today, and nothing is kept: the model's next call sends the field again. */
    @Test
    @DisplayName("A resend refused again keeps nothing")
    void aResendRefusedAgainKeepsNothing() {
        AnthropicServer server = server("claude-nova-twice");
        String refusal = "\\\"thinking.type.disabled\\\" is not supported for this model.";
        server.refuse(400, refusal);
        server.refuse(400, "max_tokens: must be at most 1");
        server.answer();
        ExecutionContext first = decisionCall(4096, settings("OFF", null, 0));

        assertThatThrownBy(() -> server.orchestrator().execute(first).block()).hasMessageContaining("400");
        server.orchestrator().execute(decisionCall(4096, settings("OFF", null, 0))).block();

        assertThat(server.bodies).hasSize(3);
        assertThat(JSON.readTree(server.bodies.get(1)).has("thinking")).isFalse();
        assertThat(JSON.readTree(server.bodies.get(2)).get("thinking")).isEqualTo(JSON.readTree("{\"type\":\"disabled\"}"));
        assertThat(first.getMetadata()).containsEntry("providerCallFailed", true);
    }

    /**
     * The resend stays within the call's time limit: it gets what the refused request left of it, not a new limit.
     * The provider takes 600 ms to refuse and 700 ms to answer under a 1,000 ms limit, so the resend times out where a
     * new limit would have let it answer.
     */
    @Test
    @DisplayName("The resend gets what is left of the call's time limit")
    void theResendGetsWhatIsLeftOfTheCallsTimeLimit() {
        AnthropicServer server = server("claude-nova-slow");
        server.respondAfter(600, 400, error("\\\"thinking.type.disabled\\\" is not supported for this model."));
        server.respondAfter(700, 200, ANSWER);
        Map<String, Object> settings = settings("OFF", null, 0);
        settings.put("callTimeoutMs", 1000L);
        settings.put("disableRetries", true);
        ExecutionContext call = decisionCall(4096, settings);

        assertThatThrownBy(() -> server.orchestrator().execute(call).block()).hasMessageContaining("timeout");

        assertThat(server.bodies).hasSize(2);
        assertThat(call.getMetadata()).containsEntry("providerCallFailureCategory", "PROVIDER_CALL_TIMEOUT");
    }

    /**
     * A difference the four normalizations do not name still fails the comparison: a user content
     * of two text blocks or of a block with a cache mark against a content of text, a number written another way, a key
     * one body has and the other has not, and 2.0.3's own {@code "stream": false}.
     */
    @Test
    @DisplayName("A difference outside the four normalizations still fails the body comparison")
    void aDifferenceOutsideTheNormalizationsStillFails() {
        String sent = "{\"model\":\"m\",\"max_tokens\":4096,\"messages\":[{\"role\":\"user\",\"content\":\"decide\"}]}";

        assertSameBody(sent, "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,"
                + "\"messages\":[{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"decide\"}]}]}");
        for (String springAi11Body : List.of(
                "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":"
                        + "[{\"type\":\"text\",\"text\":\"dec\"},{\"type\":\"text\",\"text\":\"ide\"}]}]}",
                "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":"
                        + "[{\"type\":\"text\",\"text\":\"decide\",\"cache_control\":{\"type\":\"ephemeral\"}}]}]}",
                "{\"model\":\"m\",\"max_tokens\":4096.0,\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":"
                        + "[{\"type\":\"text\",\"text\":\"decide\"}]}]}",
                "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,\"temperature\":0.0,\"messages\":[{\"role\":\"user\","
                        + "\"content\":[{\"type\":\"text\",\"text\":\"decide\"}]}]}")) {
            assertThatThrownBy(() -> assertSameBody(sent, springAi11Body)).as(springAi11Body)
                    .isInstanceOf(AssertionError.class);
        }
        assertThatThrownBy(() -> assertSameBody(
                "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":\"decide\"}]}",
                "{\"model\":\"m\",\"max_tokens\":4096,\"stream\":false,\"messages\":[{\"role\":\"user\",\"content\":"
                        + "[{\"type\":\"text\",\"text\":\"decide\"}]}]}"))
                .as("2.0.3's own stream key").isInstanceOf(AssertionError.class);
    }

    /**
     * The body sent compared with the body Spring AI 1.1.8 sent: object key order is ignored, 1.1.8's
     * {@code output_format} is 2.0.3's {@code output_config.format}, 1.1.8's {@code "stream": false} is no key and
     * 1.1.8's user content of one text block with only its type and text is 2.0.3's content of that text; any other
     * difference fails. All of these but the key order are applied to the 1.1.8 body only.
     */
    static void assertSameBody(String sent, String springAi11Body) {
        JsonNode actual = JSON.readTree(sent);
        assertThat(actual).as("the body sent, compared after the four normalizations with: %s", springAi11Body)
                .isEqualTo(asSpringAi2Writes(JSON.readTree(springAi11Body)));
    }

    /** The 1.1.8 body with its output format, stream flag and one-text-block user content written as 2.0.3 writes them. */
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

    private String firstBody(String model, int answerLimit, Map<String, Object> settings) {
        AnthropicServer server = server(model);
        server.answer();
        server.orchestrator().execute(decisionCall(answerLimit, settings)).block();
        return server.bodies.get(0);
    }

    private AnthropicServer server(String modelId) {
        return server(AnthropicChatOptions.builder().model(modelId).maxTokens(500).temperature(0.8d));
    }

    private AnthropicServer server(AnthropicChatOptions.Builder defaults) {
        AnthropicServer server = new AnthropicServer(defaults);
        servers.add(server);
        return server;
    }

    private static Map<String, Object> defaultSettings() {
        return settings("PROVIDER_DEFAULT", null, 0);
    }

    private static Map<String, Object> settings(String mode, Integer budget, int allowance) {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put("anthropicThinking", mode);
        if (budget != null) {
            settings.put("anthropicThinkingBudgetTokens", budget);
        }
        settings.put("anthropicThinkingAllowanceTokens", allowance);
        return settings;
    }

    private static String error(String message) {
        return "{\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\",\"message\":\"" + message + "\"}}";
    }

    /** A security decision's model call as the pipeline step builds it: the platform's limit and determinism. */
    private static ExecutionContext decisionCall(int answerLimit, Map<String, Object> settings) {
        ExecutionContext context = ExecutionContext.from(
                new Prompt(List.of(new SystemMessage("system rules"), new UserMessage("decide"))));
        context.setRequestId("anthropic-thinking-body");
        context.setMaxTokens(answerLimit);
        context.setTemperature(0.0d);
        context.setSeed(1);
        context.setTier(1);
        settings.forEach(context::addMetadata);
        return context;
    }

    /** One answer of the local server: after a delay, a status and a body. */
    private record Scripted(long delayMs, int status, String body) {
    }

    /**
     * Spring AI 2.0.3's Anthropic model over a local HTTP server that keeps every request body and answers as scripted
     * (an unscripted request gets 599, so it fails the call it belongs to). The orchestrator calls Contexa's own
     * instance of it, as the runtime catalog gives Contexa: an application's model keeps its defaults
     * (ApplicationChatModelDefaultsTest). The model client retries nothing ({@code maxRetries} 0), as Spring AI 1.1.8's
     * model retried no 4xx answer.
     */
    private static final class AnthropicServer {

        private final List<String> bodies = new CopyOnWriteArrayList<>();
        private final Queue<Scripted> script = new ConcurrentLinkedQueue<>();
        private final ExecutorService executor = Executors.newCachedThreadPool();
        private final HttpServer server;
        private final ChatModel model;

        private AnthropicServer(AnthropicChatOptions.Builder defaults) {
            try {
                this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            } catch (IOException ex) {
                throw new UncheckedIOException(ex);
            }
            this.server.setExecutor(executor);
            this.server.createContext("/", exchange -> {
                bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                Scripted next = script.poll();
                Scripted answer = next != null ? next : new Scripted(0L, 599, error("unscripted request"));
                if (answer.delayMs() > 0L) {
                    try {
                        Thread.sleep(answer.delayMs());
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                    }
                }
                byte[] bytes = answer.body().getBytes(StandardCharsets.UTF_8);
                try {
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(answer.status(), bytes.length);
                    try (OutputStream out = exchange.getResponseBody()) {
                        out.write(bytes);
                    }
                } catch (IOException closedByTheClient) {
                    exchange.close();
                }
            });
            this.server.start();
            AnthropicChatModel application = AnthropicChatModel.builder()
                    .options(defaults.apiKey("test").baseUrl("http://127.0.0.1:" + server.getAddress().getPort())
                            .maxRetries(0).build())
                    .build();
            this.model = ChatModelVariants.copyOf(application).orElseThrow();
        }

        private void answer() {
            respondAfter(0L, 200, ANSWER);
        }

        private void refuse(int status, String message) {
            respondAfter(0L, status, error(message));
        }

        private void respondAfter(long delayMs, int status, String body) {
            script.add(new Scripted(delayMs, status, body));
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

        private void stop() {
            server.stop(0);
            executor.shutdownNow();
        }
    }
}
