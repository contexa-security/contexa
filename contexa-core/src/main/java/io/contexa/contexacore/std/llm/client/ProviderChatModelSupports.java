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

import io.contexa.contexacore.std.llm.client.provider.AnthropicChatModelSupport;
import io.contexa.contexacore.std.llm.client.provider.OllamaChatModelSupport;
import io.contexa.contexacore.std.llm.client.provider.OpenAiChatModelSupport;
import java.util.ArrayList;
import java.util.List;
import org.springframework.ai.chat.metadata.Usage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.util.ClassUtils;

/**
 * The {@link ProviderChatModelSupport} of each Spring AI chat provider on the class path (Anthropic, OpenAI, Ollama).
 * A provider's support is created only when the provider's chat model class is present, so an application without a
 * provider never loads its types. It holds no application state: the application's beans a model instance is built
 * with come with each call ({@link ProviderCollaborators}).
 */
public final class ProviderChatModelSupports {

    private static final String ANTHROPIC_CHAT_MODEL = "org.springframework.ai.anthropic.AnthropicChatModel";
    private static final String OPENAI_CHAT_MODEL = "org.springframework.ai.openai.OpenAiChatModel";
    private static final String OLLAMA_CHAT_MODEL = "org.springframework.ai.ollama.OllamaChatModel";

    private static final List<ProviderChatModelSupport> SUPPORTS = present();

    private ProviderChatModelSupports() {
    }

    private static List<ProviderChatModelSupport> present() {
        ClassLoader loader = ProviderChatModelSupports.class.getClassLoader();
        List<ProviderChatModelSupport> supports = new ArrayList<>();
        if (ClassUtils.isPresent(ANTHROPIC_CHAT_MODEL, loader)) {
            supports.add(AnthropicHolder.create());
        }
        if (ClassUtils.isPresent(OPENAI_CHAT_MODEL, loader)) {
            supports.add(OpenAiHolder.create());
        }
        if (ClassUtils.isPresent(OLLAMA_CHAT_MODEL, loader)) {
            supports.add(OllamaHolder.create());
        }
        return List.copyOf(supports);
    }

    /** The support of the chat model's provider; null for a model of a provider Contexa has none for. */
    public static ProviderChatModelSupport of(ChatModel model) {
        if (model == null) {
            return null;
        }
        for (ProviderChatModelSupport support : SUPPORTS) {
            if (support.supports(model)) {
                return support;
            }
        }
        return null;
    }

    /** The support of the options' provider; null for options of no provider Contexa has one for. */
    public static ProviderChatModelSupport ofOptions(ChatOptions options) {
        if (options == null) {
            return null;
        }
        for (ProviderChatModelSupport support : SUPPORTS) {
            if (support.supportsOptions(options)) {
                return support;
            }
        }
        return null;
    }

    /** The support of the named provider; null when it is not on the class path. */
    public static ProviderChatModelSupport ofProvider(String provider) {
        for (ProviderChatModelSupport support : SUPPORTS) {
            if (support.provider().equalsIgnoreCase(provider != null ? provider.trim() : "")) {
                return support;
            }
        }
        return null;
    }

    /** The HTTP status of a provider's own error for a refused request, whichever provider raised it; else null. */
    public static Integer providerStatus(Throwable error) {
        if (error == null) {
            return null;
        }
        for (ProviderChatModelSupport support : SUPPORTS) {
            Integer status = support.providerStatus(error);
            if (status != null) {
                return status;
            }
        }
        return null;
    }

    /** The reasoning tokens the usage's provider counts inside its completion tokens; null when none reports them. */
    public static Integer reasoningTokens(Usage usage) {
        if (usage == null) {
            return null;
        }
        for (ProviderChatModelSupport support : SUPPORTS) {
            Integer tokens = support.reasoningTokens(usage);
            if (tokens != null) {
                return tokens;
            }
        }
        return null;
    }

    /** Loaded only when Anthropic's chat model is on the class path. */
    private static final class AnthropicHolder {
        static ProviderChatModelSupport create() {
            return new AnthropicChatModelSupport();
        }
    }

    /** Loaded only when OpenAI's chat model is on the class path. */
    private static final class OpenAiHolder {
        static ProviderChatModelSupport create() {
            return new OpenAiChatModelSupport();
        }
    }

    /** Loaded only when Ollama's chat model is on the class path. */
    private static final class OllamaHolder {
        static ProviderChatModelSupport create() {
            return new OllamaChatModelSupport();
        }
    }
}
