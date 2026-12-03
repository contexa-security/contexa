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
package io.contexa.contexacore.std.llm.client.provider;

import com.anthropic.errors.AnthropicServiceException;
import com.anthropic.models.messages.ThinkingConfigParam;
import io.contexa.contexacore.std.llm.client.ContexaChatModelInstances;
import io.contexa.contexacore.std.llm.client.ProviderChatModelSupport;
import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.contexa.contexacore.std.llm.client.ProviderOptionField;
import io.contexa.contexacore.std.llm.client.ProviderThinking;
import io.micrometer.observation.ObservationRegistry;
import java.util.Optional;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.anthropic.http.okhttp.AnthropicHttpClientBuilderCustomizer;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.observation.ChatModelObservationConvention;
import org.springframework.ai.chat.prompt.ChatOptions;

/**
 * Anthropic's chat models and options for Contexa. A chat model instance of Contexa made from the application's model
 * gets a client of its own built from the connection settings Spring AI put in the application's options (base URL,
 * API key, time limit, retries, proxy, headers) and the application's HTTP client customizers, so Contexa's calls keep
 * the application's settings and interceptors on a connection pool and dispatcher of their own. An application
 * model built with a client of the application's own carries no connection settings in its options; its instance then
 * shares that client. An instance made from one of Contexa's instances (a layer model) shares Contexa's client.
 */
public final class AnthropicChatModelSupport implements ProviderChatModelSupport {

    /**
     * How often the client of a model Contexa made for its own calls retries a request again. Contexa retries a failed
     * provider call itself (with its own limit and waits); a retry of the client beneath it multiplied what a failing
     * provider received for one call by the client's three tries, which the model of Spring AI 1.1 did not.
     */
    static final int OWN_CLIENT_MAX_RETRIES = 0;

    private static final String ENABLED = "enabled";
    private static final String DISABLED = "disabled";
    private static final String ADAPTIVE = "adaptive";
    private static final String BETWEEN_TOOLS = "between_tools";

    @Override
    public String provider() {
        return "anthropic";
    }

    @Override
    public boolean supports(ChatModel model) {
        return model instanceof AnthropicChatModel;
    }

    @Override
    public boolean supportsOptions(ChatOptions options) {
        return options instanceof AnthropicChatOptions;
    }

    @Override
    public ChatOptions.Builder<?> builder(ChatOptions values) {
        if (values instanceof AnthropicChatOptions anthropic) {
            return anthropic.mutate();
        }
        AnthropicChatOptions.Builder builder = AnthropicChatOptions.builder();
        if (values != null) {
            builder.combineWith(values.mutate());
        }
        return builder;
    }

    @Override
    public Optional<ChatModel> withDefaultOptions(ChatModel base, ChatOptions defaults, ProviderCollaborators given) {
        if (!(base instanceof AnthropicChatModel model)) {
            return Optional.empty();
        }
        AnthropicChatOptions options = defaults instanceof AnthropicChatOptions anthropic
                ? anthropic : (AnthropicChatOptions) builder(defaults).build();
        ProviderCollaborators collaborators = given != null ? given : ProviderCollaborators.NONE;
        AnthropicChatModel.Builder builder = AnthropicChatModel.builder().options(options);
        if (ContexaChatModelInstances.isContexas(model) || model.getOptions().getApiKey() == null) {
            builder.anthropicClient(model.getAnthropicClient());
        } else {
            builder.options(options.mutate().maxRetries(OWN_CLIENT_MAX_RETRIES).build());
            builder.httpClientBuilderCustomizers(collaborators.beans(AnthropicHttpClientBuilderCustomizer.class));
        }
        ObservationRegistry observationRegistry = collaborators.observationRegistry().get();
        if (observationRegistry != null) {
            builder.observationRegistry(observationRegistry);
        }
        AnthropicChatModel built = builder.build();
        ChatModelObservationConvention convention = collaborators.observationConvention().get();
        if (convention != null) {
            built.setObservationConvention(convention);
        }
        return Optional.of(built);
    }

    @Override
    public Object read(ChatOptions options, ProviderOptionField field) {
        if (field != ProviderOptionField.ANTHROPIC_THINKING || !(options instanceof AnthropicChatOptions anthropic)) {
            return null;
        }
        ThinkingConfigParam thinking = anthropic.getThinking();
        if (thinking == null) {
            return null;
        }
        if (thinking.isEnabled()) {
            long budget = thinking.asEnabled().budgetTokens();
            return new ProviderThinking(ENABLED, budget <= Integer.MAX_VALUE ? (int) budget : null);
        }
        if (thinking.isDisabled()) {
            return new ProviderThinking(DISABLED, null);
        }
        if (thinking.isAdaptive()) {
            return new ProviderThinking(ADAPTIVE, null);
        }
        if (thinking.isBetweenTools()) {
            return new ProviderThinking(BETWEEN_TOOLS, null);
        }
        return null;
    }

    /**
     * Sets the thinking Contexa sends, the types it sent with Spring AI 1.1 (enabled with a budget, disabled), or takes
     * it out for null; any other type is not sent.
     */
    @Override
    public boolean write(ChatOptions.Builder<?> builder, ProviderOptionField field, Object value) {
        if (field != ProviderOptionField.ANTHROPIC_THINKING || !(builder instanceof AnthropicChatOptions.Builder anthropic)) {
            return false;
        }
        if (value == null) {
            anthropic.thinking(null);
            return true;
        }
        if (!(value instanceof ProviderThinking thinking)) {
            return false;
        }
        if (ENABLED.equals(thinking.type()) && thinking.budgetTokens() != null) {
            anthropic.thinkingEnabled(thinking.budgetTokens());
            return true;
        }
        if (DISABLED.equals(thinking.type())) {
            anthropic.thinkingDisabled();
            return true;
        }
        return false;
    }

    @Override
    public Integer providerStatus(Throwable error) {
        return error instanceof AnthropicServiceException service ? service.statusCode() : null;
    }
}
