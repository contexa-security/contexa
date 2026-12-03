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

import com.openai.client.OpenAIClient;
import com.openai.client.OpenAIClientAsync;
import com.openai.errors.OpenAIServiceException;
import com.openai.models.completions.CompletionUsage;
import io.contexa.contexacore.std.llm.client.ContexaChatModelInstances;
import io.contexa.contexacore.std.llm.client.ProviderChatModelSupport;
import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.contexa.contexacore.std.llm.client.ProviderOptionField;
import io.micrometer.observation.ObservationRegistry;
import java.lang.reflect.Field;
import java.util.Optional;
import org.springframework.ai.chat.metadata.Usage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.observation.ChatModelObservationConvention;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.ai.openai.http.okhttp.OpenAiHttpClientBuilderCustomizer;
import org.springframework.util.ReflectionUtils;

/**
 * OpenAI's chat models and options for Contexa. A chat model instance of Contexa made from the application's model runs
 * on OpenAI SDK clients of its own with the application's connection settings and HTTP client customizers, so Contexa's
 * calls keep the application's settings and interceptors on a connection pool and dispatcher of their own, as
 * Spring AI 1.1's model, built on the application's RestClient builder, sent them over a connection of Contexa's own.
 * The clients are built from the connection settings in the application's options when the options carry its
 * credentials; else from the connection properties Spring AI's auto-configuration built the model's clients from
 * ({@link OpenAiModelClients}, the auto-configuration keeps them out of the model's options). A model built on clients of
 * the application's own with neither shares those clients, read from the model's fields, as does an instance made from
 * one of Contexa's instances (a layer model). When the fields cannot be read, no instance is made.
 */
public final class OpenAiChatModelSupport implements ProviderChatModelSupport {

    /**
     * How often the client of a model Contexa made for its own calls retries a request again. Contexa retries a failed
     * provider call itself (with its own limit and waits); a retry of the client beneath it multiplied what a failing
     * provider received for one call by the client's tries, which the model of Spring AI 1.1 did not.
     */
    static final int OWN_CLIENT_MAX_RETRIES = 0;

    private static final Field SYNC_CLIENT = clientField("openAiClient");
    private static final Field ASYNC_CLIENT = clientField("openAiClientAsync");

    @Override
    public String provider() {
        return "openai";
    }

    @Override
    public boolean supports(ChatModel model) {
        return model instanceof OpenAiChatModel;
    }

    @Override
    public boolean supportsOptions(ChatOptions options) {
        return options instanceof OpenAiChatOptions;
    }

    @Override
    public ChatOptions.Builder<?> builder(ChatOptions values) {
        if (values instanceof OpenAiChatOptions openAi) {
            return openAi.mutate();
        }
        OpenAiChatOptions.Builder builder = OpenAiChatOptions.builder();
        if (values != null) {
            builder.combineWith(values.mutate());
        }
        return builder;
    }

    @Override
    public Optional<ChatModel> withDefaultOptions(ChatModel base, ChatOptions defaults, ProviderCollaborators given) {
        if (!(base instanceof OpenAiChatModel model)) {
            return Optional.empty();
        }
        OpenAiChatOptions options = defaults instanceof OpenAiChatOptions openAi
                ? openAi : (OpenAiChatOptions) builder(defaults).build();
        ProviderCollaborators collaborators = given != null ? given : ProviderCollaborators.NONE;
        OpenAiChatModel.Builder builder = OpenAiChatModel.builder().options(options);
        if (ContexaChatModelInstances.isContexas(model)) {
            if (!shareClients(model, builder)) {
                return Optional.empty();
            }
        } else if (carriesCredentials(model.getOptions())) {
            builder.options(options.mutate().maxRetries(OWN_CLIENT_MAX_RETRIES).build());
            builder.httpClientBuilderCustomizers(collaborators.beans(OpenAiHttpClientBuilderCustomizer.class));
        } else {
            Optional<OpenAiModelClients.Clients> own = collaborators.beans(OpenAiModelClients.class).stream()
                    .map(clients -> clients.clientsFor(model))
                    .flatMap(Optional::stream)
                    .findFirst();
            if (own.isPresent()) {
                builder.openAiClient(own.get().sync()).openAiClientAsync(own.get().async());
            } else if (!shareClients(model, builder)) {
                return Optional.empty();
            }
        }
        ObservationRegistry observationRegistry = collaborators.observationRegistry().get();
        if (observationRegistry != null) {
            builder.observationRegistry(observationRegistry);
        }
        OpenAiChatModel built = builder.build();
        ChatModelObservationConvention convention = collaborators.observationConvention().get();
        if (convention != null) {
            built.setObservationConvention(convention);
        }
        return Optional.of(built);
    }

    @Override
    public Object read(ChatOptions options, ProviderOptionField field) {
        if (!(options instanceof OpenAiChatOptions openAi)) {
            return null;
        }
        return switch (field) {
            case MAX_COMPLETION_TOKENS -> openAi.getMaxCompletionTokens();
            case SEED -> openAi.getSeed();
            case REASONING_EFFORT -> openAi.getReasoningEffort();
            case VERBOSITY -> openAi.getVerbosity();
            case PROMPT_CACHE_KEY -> openAi.getPromptCacheKey();
            default -> null;
        };
    }

    @Override
    public boolean write(ChatOptions.Builder<?> builder, ProviderOptionField field, Object value) {
        if (!(builder instanceof OpenAiChatOptions.Builder openAi)) {
            return false;
        }
        switch (field) {
            case MAX_COMPLETION_TOKENS -> openAi.maxCompletionTokens((Integer) value);
            case SEED -> openAi.seed((Integer) value);
            case REASONING_EFFORT -> openAi.reasoningEffort((String) value);
            case VERBOSITY -> openAi.verbosity((String) value);
            case PROMPT_CACHE_KEY -> openAi.promptCacheKey((String) value);
            case STRICT_OUTPUT_SCHEMA -> openAi.responseFormat(value == null ? null
                    : OpenAiChatModel.ResponseFormat.builder().type(OpenAiChatModel.ResponseFormat.Type.JSON_SCHEMA)
                            .jsonSchema((String) value).strict(Boolean.TRUE).build());
            default -> {
                return false;
            }
        }
        return true;
    }

    @Override
    public Integer providerStatus(Throwable error) {
        return error instanceof OpenAIServiceException service ? service.statusCode() : null;
    }

    /** OpenAI's reasoning tokens, counted inside its completion tokens (completion_tokens_details.reasoning_tokens). */
    @Override
    public Integer reasoningTokens(Usage usage) {
        if (!(usage.getNativeUsage() instanceof CompletionUsage completionUsage)) {
            return null;
        }
        return completionUsage.completionTokensDetails()
                .flatMap(CompletionUsage.CompletionTokensDetails::reasoningTokens)
                .map(Long::intValue)
                .orElse(null);
    }

    /** Whether the options carry the credentials Spring AI builds a model's clients with (an API key or a credential). */
    private static boolean carriesCredentials(OpenAiChatOptions options) {
        return options != null && (options.getApiKey() != null || options.getCredential() != null);
    }

    /** Puts the model's own two clients on the builder; false when they cannot be read. */
    private static boolean shareClients(OpenAiChatModel model, OpenAiChatModel.Builder builder) {
        if (SYNC_CLIENT == null || ASYNC_CLIENT == null) {
            return false;
        }
        Object client = ReflectionUtils.getField(SYNC_CLIENT, model);
        Object asyncClient = ReflectionUtils.getField(ASYNC_CLIENT, model);
        if (!(client instanceof OpenAIClient syncClient)) {
            return false;
        }
        builder.openAiClient(syncClient);
        if (asyncClient instanceof OpenAIClientAsync async) {
            builder.openAiClientAsync(async);
        }
        return true;
    }

    private static Field clientField(String name) {
        Field field = ReflectionUtils.findField(OpenAiChatModel.class, name);
        if (field != null) {
            ReflectionUtils.makeAccessible(field);
        }
        return field;
    }
}
