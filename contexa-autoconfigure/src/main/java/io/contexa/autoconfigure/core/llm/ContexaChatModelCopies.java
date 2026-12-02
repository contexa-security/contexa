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

import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.contexa.contexacore.std.llm.model.ChatModelVariants;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.anthropic.AnthropicCacheOptions;
import org.springframework.ai.anthropic.AnthropicCacheStrategy;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

import java.util.Collections;
import java.util.Map;
import java.util.WeakHashMap;

/**
 * The OpenAI and Anthropic chat models Contexa calls are instances of its own. Contexa sets in a model's default
 * options what the model it runs takes (no sampling value for a model that refuses one, the token limit field of OpenAI's
 * reasoning models, no thinking field the provider refused, Anthropic's system prompt cache), and Spring AI merges the
 * defaults into every request the model sends. Setting them in the application's chat model bean changed the
 * application's own calls. So Contexa calls a copy of the bean, made once: the application's connection settings and
 * model, with default options of its own. The bean keeps what the application gave it. Any other chat model, and one
 * that cannot be copied, is called as it is, and Contexa sets nothing in its default options.
 * <p>
 * Spring AI 1.1 gave a chat model built from the application's properties defaults Spring AI 2 no longer gives
 * (Anthropic's max_tokens 500 and temperature 0.8, OpenAI's temperature 0.7). A copy whose application set neither the
 * property nor the value keeps them, so Contexa's requests that leave them to the model send what they sent before;
 * the application's bean keeps Spring AI 2's defaults.
 */
@Slf4j
public final class ContexaChatModelCopies {

    private static final String OPENAI_CHAT_MODEL = "org.springframework.ai.openai.OpenAiChatModel";
    private static final String ANTHROPIC_CHAT_MODEL = "org.springframework.ai.anthropic.AnthropicChatModel";
    /** Spring AI 1.1's Anthropic chat property default ({@code AnthropicChatModel.DEFAULT_MAX_TOKENS}). */
    static final int SPRING_AI_1_ANTHROPIC_MAX_TOKENS = 500;
    /** Spring AI 1.1's OpenAI chat property default temperature ({@code OpenAiChatProperties.DEFAULT_TEMPERATURE}). */
    static final double SPRING_AI_1_OPENAI_TEMPERATURE = 0.7d;

    private final Environment environment;
    private final ProviderCollaborators collaborators;
    private final Map<ChatModel, ChatModel> copies = Collections.synchronizedMap(new WeakHashMap<>());

    /** Copies made without an application context: their models get the builders' defaults. */
    public ContexaChatModelCopies(Environment environment) {
        this(environment, ProviderCollaborators.NONE);
    }

    /** Copies built with the beans of the application the given collaborators read. */
    public ContexaChatModelCopies(Environment environment, ProviderCollaborators collaborators) {
        this.environment = environment;
        this.collaborators = collaborators != null ? collaborators : ProviderCollaborators.NONE;
    }

    /** Contexa's instance of the chat model: its copy, made the first time it is asked for, or the model itself. */
    public ChatModel of(ChatModel model) {
        if (model == null || !adjusted(model)) {
            return model;
        }
        return copies.computeIfAbsent(model, this::copy);
    }

    /** The chat models whose default options Contexa sets for its calls. */
    private static boolean adjusted(ChatModel model) {
        String type = model.getClass().getName();
        return OPENAI_CHAT_MODEL.equals(type) || ANTHROPIC_CHAT_MODEL.equals(type);
    }

    private ChatModel copy(ChatModel model) {
        ChatOptions defaults = model.getOptions();
        if (ANTHROPIC_CHAT_MODEL.equals(model.getClass().getName())) {
            defaults = AnthropicDefaults.forContexa(defaults, environment, systemPromptCache());
        } else if (OPENAI_CHAT_MODEL.equals(model.getClass().getName())) {
            defaults = OpenAiDefaults.forContexa(defaults, environment);
        }
        ChatModel copy = ChatModelVariants.copyOf(model, defaults, collaborators).orElse(null);
        if (copy == null) {
            log.error("[ContexaChatModels] No copy of the chat model {} could be made: Contexa calls it as it is, with "
                    + "the default options the application set", model);
            return model;
        }
        return copy;
    }

    /** contexa.llm.model-capabilities.anthropic.system-prompt-cache, on unless switched off. */
    private boolean systemPromptCache() {
        return environment == null
                || AnthropicChatModelOptionsAutoConfiguration.capabilities(environment).isSystemPromptCache();
    }

    /** Whether the application set one of the properties (Spring AI 2's key or its deprecated alias). */
    private static boolean configured(Environment environment, String... keys) {
        if (environment == null) {
            return false;
        }
        for (String key : keys) {
            if (StringUtils.hasText(environment.getProperty(key))) {
                return true;
            }
        }
        return false;
    }

    /** Kept apart, so that an application without Anthropic's library never loads its classes. */
    private static final class AnthropicDefaults {

        /**
         * The copy's defaults: Spring AI 1.1's max_tokens where the application set none, and Anthropic's cache of
         * the system prompt, which Anthropic applies only to a prompt a request marks, when no cache strategy is
         * configured. Spring AI 1.1's default temperature is not restored: Spring AI 2.1 sends no sampling value to any
         * Claude model.
         */
        static ChatOptions forContexa(ChatOptions options, Environment environment, boolean systemPromptCache) {
            if (!(options instanceof AnthropicChatOptions defaults)) {
                return options;
            }
            AnthropicChatOptions.Builder builder = defaults.mutate();
            Integer maxTokens = defaults.getMaxTokens();
            if ((maxTokens == null || maxTokens.equals(AnthropicChatOptions.DEFAULT_MAX_TOKENS))
                    && !configured(environment, "spring.ai.anthropic.chat.max-tokens",
                    "spring.ai.anthropic.chat.options.max-tokens")) {
                builder.maxTokens(SPRING_AI_1_ANTHROPIC_MAX_TOKENS);
            }
            AnthropicCacheOptions cache = defaults.getCacheOptions();
            if (systemPromptCache && (cache == null || cache.getStrategy() == AnthropicCacheStrategy.NONE)) {
                builder.cacheOptions(AnthropicCacheOptions.builder().strategy(AnthropicCacheStrategy.SYSTEM_ONLY).build());
            }
            return builder.build();
        }
    }

    /** Kept apart, so that an application without OpenAI's library never loads its classes. */
    private static final class OpenAiDefaults {

        /** The copy's defaults: Spring AI 1.1's temperature where the application set none. */
        static ChatOptions forContexa(ChatOptions options, Environment environment) {
            if (!(options instanceof OpenAiChatOptions defaults) || defaults.getTemperature() != null
                    || configured(environment, "spring.ai.openai.chat.temperature",
                    "spring.ai.openai.chat.options.temperature")) {
                return options;
            }
            OpenAiChatOptions.Builder builder = defaults.mutate();
            builder.temperature(SPRING_AI_1_OPENAI_TEMPERATURE);
            return builder.build();
        }
    }
}
