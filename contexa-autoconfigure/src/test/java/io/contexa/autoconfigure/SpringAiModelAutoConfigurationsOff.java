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
package io.contexa.autoconfigure;

import java.util.List;

/**
 * Leaves Spring AI's model auto-configurations out of an application a test starts with full auto-configuration. The
 * test class path of this module holds Spring AI's Anthropic, OpenAI and Ollama auto-configurations, so that the class
 * names Contexa orders its own auto-configuration after can be checked; an application of a test that stands on "the
 * application's chat and embedding models are the test's one each" would get Spring AI's models beside them. The
 * names are the ones those jars register (META-INF/spring AutoConfiguration.imports of Spring AI 2.1.0). This leaves
 * Contexa's reading of the application's settings as it is, where spring.ai.model.*=none would be read as a provider.
 */
public final class SpringAiModelAutoConfigurationsOff {

    private static final List<String> NAMES = List.of(
            "org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiChatAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiResponsesChatAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiEmbeddingAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiImageAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiAudioSpeechAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiAudioTranscriptionAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiModerationAutoConfiguration",
            "org.springframework.ai.model.openai.autoconfigure.OpenAiDecisionAutoConfiguration",
            "org.springframework.ai.model.ollama.autoconfigure.OllamaApiAutoConfiguration",
            "org.springframework.ai.model.ollama.autoconfigure.OllamaChatAutoConfiguration",
            "org.springframework.ai.model.ollama.autoconfigure.OllamaEmbeddingAutoConfiguration",
            "org.springframework.ai.model.ollama.autoconfigure.OllamaDecisionAutoConfiguration");

    /** The property that leaves them out, in the form a test passes its properties. */
    public static final String PROPERTY = "spring.autoconfigure.exclude=" + String.join(",", NAMES);

    private SpringAiModelAutoConfigurationsOff() {
    }
}
