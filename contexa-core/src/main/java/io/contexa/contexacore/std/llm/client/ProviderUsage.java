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

import org.springframework.ai.chat.metadata.Usage;

/**
 * The token counts of a provider's usage, counted the same way for every provider: the prompt tokens are all the input
 * tokens of the call, as OpenAI counts them. Spring AI 2 counts them so itself: an Anthropic usage's prompt tokens are
 * its input tokens with its prompt cache reads and writes, and every usage reports the cache reads and writes on
 * {@link Usage} (Spring AI 1.1 counted Anthropic's input tokens alone and left the cache in the provider's own usage).
 * Adding the cache to the prompt tokens again would count it twice.
 */
public final class ProviderUsage {

    private ProviderUsage() {
    }

    /** Every input token of the call, Anthropic's prompt cache reads and writes included. */
    public static Integer promptTokens(Usage usage) {
        return usage != null ? usage.getPromptTokens() : null;
    }

    /** The prompt tokens above and the completion tokens. */
    public static Integer totalTokens(Usage usage) {
        return usage != null ? usage.getTotalTokens() : null;
    }

    /** The input tokens read from the provider's prompt cache; null when not reported. */
    public static Integer cacheReadTokens(Usage usage) {
        return integer(usage != null ? usage.getCacheReadInputTokens() : null);
    }

    /** Anthropic's prompt cache writes, which cost more than the input tokens; null when not reported. */
    public static Integer cacheWriteTokens(Usage usage) {
        return integer(usage != null ? usage.getCacheWriteInputTokens() : null);
    }

    /**
     * The input tokens the provider served from its prompt cache: OpenAI's cached prompt tokens (counted inside its
     * prompt tokens), Anthropic's cache reads. Null when the provider reports none, which is not zero.
     */
    public static Integer cachedPromptTokens(Usage usage) {
        return cacheReadTokens(usage);
    }

    /** The reasoning tokens OpenAI counts inside its completion tokens; null when not reported. */
    public static Integer reasoningTokens(Usage usage) {
        return ProviderChatModelSupports.reasoningTokens(usage);
    }

    private static Integer integer(Long value) {
        return value != null ? value.intValue() : null;
    }
}
