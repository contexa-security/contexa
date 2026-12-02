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

import io.contexa.contexacore.std.llm.client.ContexaChatModelInstances;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.contexa.contexacore.std.llm.client.ProviderChatModelSupport;
import io.contexa.contexacore.std.llm.client.ProviderChatModelSupports;
import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;

import java.util.Optional;

/**
 * A chat model of another model id made from a configured one: the same provider, client and default options, only the
 * model differs. Spring AI 2's chat models give no copy of themselves and their options are immutable, so the
 * provider's {@link ProviderChatModelSupport} builds a new instance with new default options (Anthropic and OpenAI);
 * any other provider gives none. An instance has default options of its own because a request cannot take a default
 * out: Spring AI merges the defaults back into what a request leaves out, and a model that refuses a default sampling
 * value answers 400. {@link #copyOf} gives one of the same model in the same way. Every instance made here is recorded
 * as Contexa's ({@link ContexaChatModelInstances}) and gets the default options the model it runs takes
 * ({@link ProviderAwareChatOptionsFactory#normalizedDefaultOptions}); no other chat model's options are changed.
 */
@Slf4j
public final class ChatModelVariants {

    private ChatModelVariants() {
    }

    /** A chat model of the model id made from the base model, without an application context. */
    public static Optional<ChatModel> withModel(ChatModel base, String modelId) {
        return withModel(base, modelId, ProviderCollaborators.NONE);
    }

    /** A chat model of the model id made from the base model, built with the given application's beans. */
    public static Optional<ChatModel> withModel(ChatModel base, String modelId, ProviderCollaborators collaborators) {
        if (base == null || modelId == null || modelId.isBlank()) {
            return Optional.empty();
        }
        ProviderChatModelSupport support = ProviderChatModelSupports.of(base);
        ChatOptions defaults = base.getOptions();
        if (support == null || defaults == null) {
            return Optional.empty();
        }
        try {
            ChatOptions.Builder<?> builder = support.builder(defaults);
            builder.model(modelId.trim());
            return rebuilt(base, support, builder.build(), collaborators);
        } catch (RuntimeException e) {
            log.error("[ChatModelVariants] A chat model of model {} could not be made from {}", modelId,
                    base.getClass().getSimpleName(), e);
            return Optional.empty();
        }
    }

    /**
     * An instance of a configured chat model of its own, for the calls of whoever made it: the same provider, client,
     * observation and model, and default options of its own, so what is set in them is not set for the model it was made
     * from. None for a chat model that cannot be rebuilt.
     */
    public static Optional<ChatModel> copyOf(ChatModel base) {
        return copyOf(base, base != null ? base.getOptions() : null);
    }

    /** An instance of the configured chat model of its own with the given default options, without an application context. */
    public static Optional<ChatModel> copyOf(ChatModel base, ChatOptions defaults) {
        return copyOf(base, defaults, ProviderCollaborators.NONE);
    }

    /**
     * An instance of the configured chat model of its own with the given default options, built with the given
     * application's beans; none when none can be made.
     */
    public static Optional<ChatModel> copyOf(ChatModel base, ChatOptions defaults, ProviderCollaborators collaborators) {
        if (base == null || defaults == null) {
            return Optional.empty();
        }
        ProviderChatModelSupport support = ProviderChatModelSupports.of(base);
        if (support == null) {
            return Optional.empty();
        }
        try {
            return rebuilt(base, support, defaults, collaborators);
        } catch (RuntimeException e) {
            log.error("[ChatModelVariants] A copy of the chat model could not be made from {}",
                    base.getClass().getSimpleName(), e);
            return Optional.empty();
        }
    }

    /**
     * A new instance of the model with the given default options as the model it runs takes them, recorded as one
     * Contexa made for its own calls.
     */
    private static Optional<ChatModel> rebuilt(ChatModel base, ProviderChatModelSupport support, ChatOptions options,
                                               ProviderCollaborators collaborators) {
        ChatOptions normalized = ProviderAwareChatOptionsFactory.normalizedDefaultOptions(options).options();
        return support.withDefaultOptions(base, normalized, collaborators != null ? collaborators : ProviderCollaborators.NONE)
                .filter(model -> model != base)
                .map(ContexaChatModelInstances::add);
    }
}
