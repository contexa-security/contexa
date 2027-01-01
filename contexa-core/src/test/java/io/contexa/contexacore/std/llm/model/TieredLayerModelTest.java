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

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import tools.jackson.databind.json.JsonMapper;
import com.sun.net.httpserver.HttpServer;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.std.llm.client.ExecutionContext;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.contexa.contexacore.std.llm.exception.ModelSelectionException;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeCatalog;
import io.contexa.contexacore.std.llm.strategy.DynamicModelSelectionStrategy;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The layer models named in application.yml: a model id with no runtime
 * binding is made from the primary chat model, the layer's analysis then runs on it (the selection records it, no
 * fallback), and a layer model that cannot be made is told once at the start, with the model that runs in its place.
 * <p>
 * The sampling values the tests set stand for an application that still sets them through Spring AI's deprecated
 * option methods; Spring AI 2.1 sends none of them to any Claude model, the application's own model included.
 */
@SuppressWarnings("removal")
class TieredLayerModelTest {

    private static final JsonMapper JSON = JsonMapper.builder().build();

    private final LlmRuntimeCatalog noBindings = mock(LlmRuntimeCatalog.class);
    private final Logger logger = (Logger) LoggerFactory.getLogger(TieredLayerModelVerifier.class);
    private final ListAppender<ILoggingEvent> logged = new ListAppender<>();
    private TieredLLMProperties properties;
    private OpenAiChatModel primary;

    @AfterEach
    void releaseLogs() {
        logger.detachAppender(logged);
    }

    @BeforeEach
    void setUp() {
        logged.start();
        logger.addAppender(logged);
        when(noBindings.getChatBindings()).thenReturn(List.of());
        when(noBindings.findChatBinding(any())).thenReturn(Optional.empty());
        properties = new TieredLLMProperties();
        properties.getLayer1().setModel("gpt-6-luna");
        properties.getLayer2().setModel("gpt-6.1-sol");
        primary = OpenAiChatModel.builder()
                .options(OpenAiChatOptions.builder().apiKey("test").model("gpt-6-luna").build())
                .build();
    }

    private DynamicModelRegistry registry(ChatModel base) {
        DynamicModelRegistry registry = new DynamicModelRegistry(null, properties, noBindings);
        if (base != null) {
            registry.setVariantBase(() -> base);
        }
        registry.initialize();
        return registry;
    }

    private static String modelOf(ChatModel model) {
        return model.getOptions().getModel();
    }

    @Test
    @DisplayName("a layer model with no binding is made from the primary chat model, once")
    void anUnboundLayerModelIsMadeFromThePrimary() {
        DynamicModelRegistry registry = registry(primary);

        ChatModel layer2 = registry.getModel("gpt-6.1-sol");

        assertThat(modelOf(layer2)).isEqualTo("gpt-6.1-sol");
        assertThat(registry.getModel("gpt-6.1-sol")).isSameAs(layer2);
        assertThat(registry.getDescriptor("gpt-6.1-sol").getProvider()).isEqualTo("openai");
    }

    @Test
    @DisplayName("the tier 2 analysis runs on the layer2 model, and the selection names it without a fallback")
    void theSecondLayerRunsOnItsModel() {
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(primary), properties,
                primary);
        ExecutionContext context = ExecutionContext.builder().prompt(new Prompt("security prompt")).tier(2).build();

        ChatModel selected = selection.selectModel(context);

        assertThat(modelOf(selected)).isEqualTo("gpt-6.1-sol");
        assertThat(context.getMetadata())
                .containsEntry("selectedModelId", "gpt-6.1-sol")
                .containsEntry("modelSelectionSource", "tier:2")
                .containsEntry("modelSelectionFallbackUsed", false);
    }

    @Test
    @DisplayName("without a base, or with one that cannot be copied, an unbound layer model is not made")
    void anUnboundModelWithoutABaseIsNotMade() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");

        assertThatThrownBy(() -> registry(null).getModel("gpt-6.1-sol")).isInstanceOf(ModelSelectionException.class);
        assertThatThrownBy(() -> registry(anthropic).getModel("gpt-6.1-sol"))
                .isInstanceOf(ModelSelectionException.class);
    }

    /**
     * A layer model that cannot be made no longer stops the start. This case asked for the stop; the
     * decision is that an application that ran stays running whatever model is set, so the start says once which layer
     * runs on which model instead. The stop never happened anyway: the verifier was not registered.
     */
    @Test
    @DisplayName("a layer model that cannot be made leaves the start going and says which model runs in its place")
    void aLayerModelThatCannotBeMadeIsToldInOneErrorLine() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");
        properties.getLayer1().setModel("claude-haiku-5-5");
        DynamicModelRegistry registry = registry(anthropic);

        assertThatCode(() -> new TieredLayerModelVerifier(registry, properties, () -> anthropic)
                .afterSingletonsInstantiated()).doesNotThrowAnyException();

        assertThat(errors()).singleElement().satisfies(line -> assertThat(line)
                .contains("contexa.security.tiered.llm.layer2.model", "gpt-6.1-sol", "layer 2", "claude-haiku-5-5")
                .doesNotContain("layer 1"));
    }

    /** The selection takes a layer's backup model before the primary one, so the line names the backup. */
    @Test
    @DisplayName("the line names the backup model when the layer has one that can be made")
    void theLineNamesTheBackupModel() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");
        properties.getLayer1().setModel("claude-haiku-5-5");
        TieredLLMProperties.LayerConfig.BackupConfig backup = new TieredLLMProperties.LayerConfig.BackupConfig();
        backup.setModel("claude-opus-5-5");
        properties.getLayer2().setBackup(backup);

        new TieredLayerModelVerifier(registry(anthropic), properties, () -> anthropic).afterSingletonsInstantiated();

        assertThat(errors()).singleElement().satisfies(line -> assertThat(line).contains("gpt-6.1-sol", "claude-opus-5-5"));
    }

    @Test
    @DisplayName("without any chat model the line says that the layer has no model")
    void theLineSaysWhenNoModelIsLeft() {
        new TieredLayerModelVerifier(registry(null), properties, () -> null).afterSingletonsInstantiated();

        assertThat(errors()).hasSize(2).allSatisfy(line -> assertThat(line).contains("no chat model"));
    }

    /**
     * OBSERVE and DISABLED send no request to a layer, so an application without a chat model printed two
     * error lines at every start for a state its operator chose.
     */
    @Test
    @DisplayName("a zero trust mode that runs no layer says nothing of the layer models, even without any chat model")
    void aModeThatRunsNoLayerSaysNothing() {
        new TieredLayerModelVerifier(registry(null), properties, () -> null, () -> false).afterSingletonsInstantiated();

        assertThat(errors()).isEmpty();

        new TieredLayerModelVerifier(registry(null), properties, () -> null, () -> true).afterSingletonsInstantiated();

        assertThat(errors()).hasSize(2);
    }

    @Test
    @DisplayName("the start says nothing when both layer models are made, and when none is set")
    void madeOrUnsetLayerModelsAreNotTold() {
        new TieredLayerModelVerifier(registry(primary), properties, () -> primary).afterSingletonsInstantiated();
        TieredLLMProperties none = new TieredLLMProperties();
        new TieredLayerModelVerifier(new DynamicModelRegistry(null, none, noBindings), none, () -> primary)
                .afterSingletonsInstantiated();

        assertThat(errors()).isEmpty();
    }

    /**
     * With Anthropic each layer runs on the model set for it from the settings alone. Measured before:
     * 24,832 calls, none on the second layer's model.
     */
    @Test
    @DisplayName("each layer of an Anthropic primary model runs on its own model, and the selection names it")
    void anAnthropicLayerRunsOnItsModelFromTheSettingsAlone() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");
        properties.getLayer1().setModel("claude-haiku-5-5");
        properties.getLayer2().setModel("claude-sonnet-5-5");
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(anthropic), properties,
                anthropic);
        ExecutionContext layer1 = ExecutionContext.builder().prompt(new Prompt("security prompt")).tier(1).build();
        ExecutionContext layer2 = ExecutionContext.builder().prompt(new Prompt("security prompt")).tier(2).build();

        assertThat(modelOf(selection.selectModel(layer1))).isEqualTo("claude-haiku-5-5");
        assertThat(modelOf(selection.selectModel(layer2))).isEqualTo("claude-sonnet-5-5");
        assertThat(layer2.getMetadata())
                .containsEntry("selectedModelId", "claude-sonnet-5-5")
                .containsEntry("selectedModelProvider", "anthropic")
                .containsEntry("modelSelectionFallbackUsed", false);
    }

    /**
     * One chat model bean of the second layer's model pushed Spring AI's own out, and the first layer ran
     * on the second layer's model too. Its model is now made from that bean.
     */
    @Test
    @DisplayName("a single chat model of the second layer's model leaves the first layer on its own model")
    void aSingleChatModelOfTheSecondLayerLeavesTheFirstLayerOnItsModel() {
        AnthropicChatModel onlyBean = anthropic("claude-sonnet-5-5");
        properties.getLayer1().setModel("claude-haiku-5-5");
        properties.getLayer2().setModel("claude-sonnet-5-5");
        DynamicModelRegistry registry = registry(onlyBean);

        assertThat(modelOf(registry.getModel("claude-haiku-5-5"))).isEqualTo("claude-haiku-5-5");
        assertThat(modelOf(registry.getModel("claude-sonnet-5-5"))).isEqualTo("claude-sonnet-5-5");
    }

    /**
     * What a call on an Anthropic layer model sends. Spring AI merges a model's default options into every
     * request and leaves no way to take one out, so a layer model that refuses sampling values needs defaults of its
     * own, or the provider answers 400 on every call of that layer. The primary model keeps its temperature.
     */
    @Test
    @DisplayName("a call on an Anthropic layer model sends its model and only what that model takes")
    void aCallOnAnAnthropicLayerModelSendsItsModel() throws Exception {
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer provider = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        provider.createContext("/v1/messages", exchange -> {
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] answer = ("{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude\","
                    + "\"content\":[{\"type\":\"text\",\"text\":\"ok\"}],\"stop_reason\":\"end_turn\","
                    + "\"stop_sequence\":null,\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        provider.start();
        try {
            AnthropicChatModel older = AnthropicChatModel.builder()
                    .options(AnthropicChatOptions.builder().apiKey("test")
                            .baseUrl("http://127.0.0.1:" + provider.getAddress().getPort()).maxRetries(0)
                            .model("claude-haiku-4-5").temperature(0.8).maxTokens(64).build())
                    .build();
            properties.getLayer1().setModel("claude-haiku-4-5");
            properties.getLayer2().setModel("claude-sonnet-5-5");
            ChatModel layer2 = registry(older).getModel("claude-sonnet-5-5");

            ProviderAwareChatOptionsFactory.checkModelDefaultOptions(layer2);
            layer2.call(new Prompt("security prompt"));
            older.call(new Prompt("security prompt"));

            assertThat(bodies).hasSize(2);
            assertThat(JSON.readTree(bodies.get(0)).path("model").asText()).isEqualTo("claude-sonnet-5-5");
            assertThat(JSON.readTree(bodies.get(0)).has("temperature")).as("refused by that model").isFalse();
            assertThat(JSON.readTree(bodies.get(1)).path("model").asText()).isEqualTo("claude-haiku-4-5");
            assertThat(JSON.readTree(bodies.get(1)).has("temperature")).isFalse();
        } finally {
            provider.stop(0);
        }
    }

    /**
     * The model set for the requests of agents acting for a person judges those only. A call says so with the mark the
     * platform sets; a call without it, or with a mark of another shape, is judged by the layer's model.
     */
    @Test
    @DisplayName("the agent model of a layer judges the requests marked as an agent's for a person, and no other")
    void theAgentModelJudgesTheRequestsOfAgentsOnly() {
        properties.getLayer1().setAgentModel(" gpt-6-agents ");
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(primary), properties,
                primary);
        ExecutionContext agent = ExecutionContext.forTier(1, new Prompt("security prompt"))
                .addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE);

        assertThat(modelOf(selection.selectModel(agent))).isEqualTo("gpt-6-agents");
        assertThat(agent.getMetadata())
                .containsEntry("selectedModelId", "gpt-6-agents")
                .containsEntry("runtimeModelId", "gpt-6-agents")
                .containsEntry("selectedModelProvider", "openai")
                .containsEntry("modelSelectionSource", "tier:1:agent")
                .containsEntry("modelSelectionFallbackUsed", false);
        for (Object mark : new Object[] {null, Boolean.FALSE, "true"}) {
            ExecutionContext other = ExecutionContext.forTier(1, new Prompt("security prompt"));
            if (mark != null) {
                other.addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, mark);
            }
            assertThat(modelOf(selection.selectModel(other))).as(String.valueOf(mark)).isEqualTo("gpt-6-luna");
            assertThat(other.getMetadata()).containsEntry("modelSelectionSource", "tier:1");
        }
    }

    /** Each layer has an agent model of its own: one set for the first layer does not reach the second. */
    @Test
    @DisplayName("each layer asks its own agent model, and a layer without one asks its layer model")
    void eachLayerAsksItsOwnAgentModel() {
        properties.getLayer1().setAgentModel("gpt-6-agents");
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(primary), properties,
                primary);
        ExecutionContext layer2 = ExecutionContext.forTier(2, new Prompt("security prompt"))
                .addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE);

        assertThat(modelOf(selection.selectModel(layer2))).isEqualTo("gpt-6.1-sol");

        properties.getLayer2().setAgentModel("gpt-6-agents-second");
        DynamicModelSelectionStrategy both = new DynamicModelSelectionStrategy(registry(primary), properties, primary);
        assertThat(modelOf(both.selectModel(layer2))).isEqualTo("gpt-6-agents-second");
        assertThat(layer2.getMetadata()).containsEntry("modelSelectionSource", "tier:2:agent");
    }

    /** With no agent model set an agent's request is judged as before, and its record reads as before. */
    @Test
    @DisplayName("without an agent model an agent's request runs on the layer model, recorded as before")
    void withoutAnAgentModelNothingChanges() {
        properties.getLayer1().setAgentModel("  ");
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(primary), properties,
                primary);
        ExecutionContext agent = ExecutionContext.forTier(1, new Prompt("security prompt"))
                .addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE);

        assertThat(modelOf(selection.selectModel(agent))).isEqualTo("gpt-6-luna");
        assertThat(agent.getMetadata())
                .containsEntry("modelSelectionSource", "tier:1")
                .containsEntry("modelSelectionFallbackUsed", false)
                .containsEntry("modelSelectionCandidates", List.of("gpt-6-luna"));
    }

    /** An application whose layers run on the primary chat model can name a model for its agents alone. */
    @Test
    @DisplayName("an agent model is asked for agents when the layer names no model of its own")
    void anAgentModelWithoutALayerModel() {
        TieredLLMProperties agentsOnly = new TieredLLMProperties();
        agentsOnly.getLayer1().setAgentModel("gpt-6-agents");
        properties = agentsOnly;
        DynamicModelSelectionStrategy selection = new DynamicModelSelectionStrategy(registry(primary), agentsOnly,
                primary);
        ExecutionContext agent = ExecutionContext.forTier(1, new Prompt("security prompt"))
                .addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE);
        ExecutionContext person = ExecutionContext.forTier(1, new Prompt("security prompt"));

        assertThat(modelOf(selection.selectModel(agent))).isEqualTo("gpt-6-agents");
        assertThat(selection.selectModel(person)).isSameAs(primary);
        assertThat(person.getMetadata()).containsEntry("modelSelectionFallbackUsed", false);
    }

    /** An agent model that cannot be made is told at the start with the model that judges instead: the layer's. */
    @Test
    @DisplayName("an agent model that cannot be made is told in one error line that names the layer model")
    void anAgentModelThatCannotBeMadeIsTold() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");
        properties.getLayer1().setModel("claude-haiku-5-5");
        properties.getLayer1().setAgentModel("gpt-6-agents");
        properties.getLayer2().setModel("claude-sonnet-5-5");

        new TieredLayerModelVerifier(registry(anthropic), properties, () -> anthropic).afterSingletonsInstantiated();

        assertThat(errors()).singleElement().satisfies(line -> assertThat(line)
                .contains("contexa.security.tiered.llm.layer1.agent-model", "gpt-6-agents", "'claude-haiku-5-5'",
                        "agents acting for a person"));

        logged.list.clear();
        properties.getLayer1().setAgentModel("claude-sonnet-5-5");
        new TieredLayerModelVerifier(registry(anthropic), properties, () -> anthropic).afterSingletonsInstantiated();
        assertThat(errors()).as("an agent model that can be made says nothing").isEmpty();
    }

    /** The line names the model the selection takes, with the layer's own model gone as well. */
    @Test
    @DisplayName("with the layer model gone as well, the agent model's line names the backup, and the selection takes it")
    void theAgentModelLineNamesWhatTheSelectionTakes() {
        AnthropicChatModel anthropic = anthropic("claude-haiku-5-5");
        TieredLLMProperties.LayerConfig.BackupConfig backup = new TieredLLMProperties.LayerConfig.BackupConfig();
        backup.setModel("claude-opus-5-5");
        properties.getLayer1().setBackup(backup);
        properties.getLayer1().setAgentModel("gpt-6-agents");
        properties.getLayer2().setModel("claude-sonnet-5-5");
        DynamicModelRegistry registry = registry(anthropic);

        new TieredLayerModelVerifier(registry, properties, () -> anthropic).afterSingletonsInstantiated();

        assertThat(errors()).hasSize(2).allSatisfy(line -> assertThat(line).contains("'claude-opus-5-5'"));
        ExecutionContext agent = ExecutionContext.forTier(1, new Prompt("security prompt"))
                .addMetadata(ExecutionContext.DELEGATED_AGENT_REQUEST, Boolean.TRUE);
        assertThat(modelOf(new DynamicModelSelectionStrategy(registry, properties, anthropic).selectModel(agent)))
                .isEqualTo("claude-opus-5-5");
        assertThat(agent.getMetadata())
                .containsEntry("modelSelectionSource", "tier:1:backup")
                .containsEntry("modelSelectionFallbackUsed", true)
                .containsEntry("modelSelectionCandidates", List.of("gpt-6-agents", "gpt-6-luna", "claude-opus-5-5"));
    }

    private static AnthropicChatModel anthropic(String model) {
        return AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").model(model).build())
                .build();
    }

    private List<String> errors() {
        return logged.list.stream().filter(event -> event.getLevel() == Level.ERROR)
                .map(ILoggingEvent::getFormattedMessage).toList();
    }
}
