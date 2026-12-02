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
package io.contexa.autoconfigure.compat;

import io.contexa.autoconfigure.core.llm.runtime.SpringModelServerResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.ollama.OllamaChatModel;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.ai.ollama.api.OllamaChatOptions;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The embedding model names and sizes Contexa reads from Spring AI's settings.
 * Spring AI 2's keys, without ".options", are read before their deprecated aliases with it, each alone and both set
 * (Spring AI 2's key wins); Spring AI 2 has no Ollama embedding dimensions key, and Contexa reads the alias as 3.x did.
 */
class EmbeddingSettingKeysTest {

    @Test
    @DisplayName("An OpenAI embedding model is named by Spring AI 2's key, by its alias alone, and by the key when both are set")
    void anOpenAiEmbeddingModelIsNamedByTheNewKeyFirst() {
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.model", "text-embedding-3-large"), "openai"))
                .contains("text-embedding-3-large");
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.options.model", "text-embedding-3-small"), "openai"))
                .contains("text-embedding-3-small");
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.model", "text-embedding-3-large")
                .withProperty("spring.ai.openai.embedding.options.model", "text-embedding-3-small"), "openai"))
                .contains("text-embedding-3-large");
    }

    @Test
    @DisplayName("An Ollama embedding model is named by Spring AI 2's key, by its alias alone, and by the key when both are set")
    void anOllamaEmbeddingModelIsNamedByTheNewKeyFirst() {
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.model", "bge-m3"), "ollama")).contains("bge-m3");
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"), "ollama"))
                .contains("nomic-embed-text");
        assertThat(EmbeddingDimensionResolver.configuredModelForProvider(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.model", "bge-m3")
                .withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"), "ollama"))
                .contains("bge-m3");
    }

    @Test
    @DisplayName("The model server resolver names an Ollama embedding model by Spring AI 2's key before its alias")
    void theModelServerResolverNamesAnOllamaEmbeddingModelByTheNewKeyFirst() {
        OllamaChatModel ollama = OllamaChatModel.builder()
                .ollamaApi(OllamaApi.builder().baseUrl("http://127.0.0.1:1").build())
                .options(OllamaChatOptions.builder().model("qwen3:8b").build())
                .build();

        assertThat(new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.model", "bge-m3")
                .withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"))
                .embeddingModelName(ollama)).isEqualTo("bge-m3");
        assertThat(new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"))
                .embeddingModelName(ollama)).isEqualTo("nomic-embed-text");
    }

    @Test
    @DisplayName("An OpenAI embedding size is read from Spring AI 2's key, from its alias alone, and from the key when both are set")
    void anOpenAiEmbeddingSizeIsReadFromTheNewKeyFirst() {
        assertThat(EmbeddingDimensionResolver.modelOutputDimensions(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.dimensions", "512"), "openai", "text-embedding-3-large"))
                .hasValue(512);
        assertThat(EmbeddingDimensionResolver.modelOutputDimensions(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.options.dimensions", "768"), "openai", "text-embedding-3-large"))
                .hasValue(768);
        assertThat(EmbeddingDimensionResolver.modelOutputDimensions(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.dimensions", "512")
                .withProperty("spring.ai.openai.embedding.options.dimensions", "768"), "openai", "text-embedding-3-large"))
                .hasValue(512);
    }

    /** Spring AI 2 has no Ollama embedding dimensions key; Contexa reads the alias as the declared size. */
    @Test
    @DisplayName("An Ollama embedding size under Spring AI 1.1's key is still the declared size Contexa reads")
    void anOllamaEmbeddingSizeUnderTheOldKeyIsStillRead() {
        assertThat(EmbeddingDimensionResolver.modelOutputDimensions(new MockEnvironment()
                .withProperty("spring.ai.ollama.embedding.options.dimensions", "768"), "ollama", "nomic-embed-text"))
                .hasValue(768);
        assertThat(EmbeddingDimensionResolver.modelOutputDimensions(new MockEnvironment()
                .withProperty("contexa.llm.embedding.ollama.dimensions", "1024")
                .withProperty("spring.ai.ollama.embedding.options.dimensions", "768"), "ollama", "nomic-embed-text"))
                .as("Contexa's own key comes first, as in 3.x").hasValue(1024);
    }
}
