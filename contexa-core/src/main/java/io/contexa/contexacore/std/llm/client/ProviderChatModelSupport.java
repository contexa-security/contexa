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

import java.util.Optional;
import org.springframework.ai.chat.metadata.Usage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;

/**
 * What Contexa does with the chat models and chat options of one Spring AI provider, written with the provider's own
 * types. Spring AI 2 chat options are immutable and are changed through their builders; a provider's models give no
 * copy of themselves. Contexa's option assembly and model instances work through this interface, so the core reaches
 * no provider type outside the implementations, which are loaded only when the provider is on the class path
 * ({@link ProviderChatModelSupports}).
 */
public interface ProviderChatModelSupport {

    /** The provider, in the names {@link ChatModelProviders} gives ("anthropic", "openai", "ollama"). */
    String provider();

    /** Whether the chat model is one of this provider's. */
    boolean supports(ChatModel model);

    /** Whether the chat options are this provider's. */
    boolean supportsOptions(ChatOptions options);

    /**
     * A builder of this provider's chat options holding the values of the given options: a copy of them when they are
     * this provider's, else their common values (model, sampling, maximum tokens, tool callbacks); empty for none.
     */
    ChatOptions.Builder<?> builder(ChatOptions values);

    /**
     * A new instance of the provider's chat model with the given default options and the base model's client: the
     * client itself when the base model is one Contexa made, else one built for Contexa's calls from the base model's
     * connection settings where the provider allows it, else the base model's. Empty when no instance can be made. The
     * instance is built with the given application's beans ({@link ProviderCollaborators#NONE} without a context).
     */
    Optional<ChatModel> withDefaultOptions(ChatModel base, ChatOptions defaults, ProviderCollaborators collaborators);

    /** The value of the field the options carry; null when they carry none or the provider has no such field. */
    default Object read(ChatOptions options, ProviderOptionField field) {
        return null;
    }

    /**
     * Sets the field on a builder of this provider's options, or takes it out for null; false when the builder is not
     * this provider's, the provider has no such field or cannot send the value.
     */
    default boolean write(ChatOptions.Builder<?> builder, ProviderOptionField field, Object value) {
        return false;
    }

    /** The HTTP status of the provider's own error for a refused request; null when it is not one. */
    default Integer providerStatus(Throwable error) {
        return null;
    }

    /** The reasoning tokens the provider counts inside its completion tokens; null when it reports none. */
    default Integer reasoningTokens(Usage usage) {
        return null;
    }
}
