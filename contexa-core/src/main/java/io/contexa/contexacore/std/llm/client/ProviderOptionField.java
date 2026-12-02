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

/**
 * The chat option fields of one provider that Contexa sets or reads, beyond the ones every Spring AI chat option has
 * (model, temperature, top-p, top-k, maximum tokens, output schema). A provider's {@link ProviderChatModelSupport}
 * reads and writes them with its own option types.
 */
public enum ProviderOptionField {

    /** Anthropic's thinking, a {@link ProviderThinking}. */
    ANTHROPIC_THINKING,

    /** OpenAI's max_completion_tokens, an Integer. */
    MAX_COMPLETION_TOKENS,

    /** OpenAI's and Ollama's seed, an Integer. */
    SEED,

    /** OpenAI's reasoning effort, a String. */
    REASONING_EFFORT,

    /** OpenAI's verbosity, a String. */
    VERBOSITY,

    /** OpenAI's prompt cache key, a String. */
    PROMPT_CACHE_KEY,

    /**
     * OpenAI's output schema as a strict JSON schema response format, the schema a String: strict is set, not left to
     * the model's default for an unset value.
     */
    STRICT_OUTPUT_SCHEMA,

    /** Ollama's num_ctx, an Integer. */
    NUM_CTX,

    /** Ollama's num_predict, an Integer. */
    NUM_PREDICT,

    /** Whether Ollama's thinking is turned off, a Boolean: true sends think false, null leaves it out. */
    THINKING_OFF
}
