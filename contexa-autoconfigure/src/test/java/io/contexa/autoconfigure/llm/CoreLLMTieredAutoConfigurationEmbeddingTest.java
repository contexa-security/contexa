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
package io.contexa.autoconfigure.llm;

import io.contexa.autoconfigure.core.llm.CoreLLMTieredAutoConfiguration;
import io.contexa.autoconfigure.properties.ContexaLlmSelectionProperties;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.std.llm.gate.ModelServerGates;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeCatalog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.ollama.OllamaEmbeddingModel;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.ResponseErrorHandler;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CoreLLMTieredAutoConfigurationEmbeddingTest {

    @EnableConfigurationProperties(ContexaProperties.class)
    static class BoundProperties {
    }

    private final ApplicationContextRunner ollama = new ApplicationContextRunner()
            .withUserConfiguration(CoreLLMTieredAutoConfiguration.OllamaConfiguration.class,
                    BoundProperties.class)
            .withPropertyValues("contexa.llm.chat.ollama.base-url=http://127.0.0.1:11434");

    /** Two beans of the one embedding model kept the application from starting: which one was meant could not be told. */
    @Test
    @DisplayName("A server of its own for the embeddings leaves the chat server without an embedding model")
    void aDedicatedEmbeddingServerLeavesNoSharedEmbeddingModel() {
        ollama.withPropertyValues("contexa.llm.embedding.ollama.dedicated-runtime-enabled=true",
                "contexa.llm.embedding.ollama.base-url=http://127.0.0.1:11436").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBeanNamesForType(OllamaEmbeddingModel.class))
                    .containsExactly("contexaDedicatedOllamaEmbeddingModel");
        });
    }

    @Test
    @DisplayName("Without a server of their own the embeddings run on the chat server")
    void withoutADedicatedServerTheEmbeddingsRunOnTheChatServer() {
        ollama.run(context -> assertThat(context.getBeanNamesForType(OllamaEmbeddingModel.class))
                .containsExactly("contexaSharedOllamaEmbeddingModel"));
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<ModelServerGates> noGates() {
        return mock(ObjectProvider.class);
    }

    private CoreLLMTieredAutoConfiguration createConfiguration(String embeddingPriority) {
        CoreLLMTieredAutoConfiguration configuration = new CoreLLMTieredAutoConfiguration();
        ContexaProperties properties = new ContexaProperties();
        properties.getLlm().setEmbeddingModelPriority(embeddingPriority);
        ReflectionTestUtils.setField(configuration, "contexaProperties", properties);
        ReflectionTestUtils.setField(configuration, "contexaLlmSelectionProperties", new ContexaLlmSelectionProperties());
        return configuration;
    }

    @Test
    void shouldResolveFixedPrimaryEmbeddingModelThroughRuntimeCatalog() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("ollama,openai");
        LlmRuntimeCatalog catalog = mock(LlmRuntimeCatalog.class);
        EmbeddingModel embeddingModel = mock(EmbeddingModel.class);
        when(catalog.resolvePrimaryEmbeddingModel("openai")).thenReturn(Optional.of(embeddingModel));

        EmbeddingModel selected = configuration.fixedPrimaryEmbeddingModel(catalog, noGates());

        assertThat(selected).isSameAs(embeddingModel);
        verify(catalog).resolvePrimaryEmbeddingModel("openai");
    }

    @Test
    void shouldPreferSelectionPriorityOverLegacyEmbeddingModelPriority() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("legacy-openai,legacy-ollama");
        ContexaLlmSelectionProperties selectionProperties = new ContexaLlmSelectionProperties();
        selectionProperties.getEmbedding().setPriority("voyageai");
        ReflectionTestUtils.setField(configuration, "contexaLlmSelectionProperties", selectionProperties);
        LlmRuntimeCatalog catalog = mock(LlmRuntimeCatalog.class);
        EmbeddingModel embeddingModel = mock(EmbeddingModel.class);
        when(catalog.resolvePrimaryEmbeddingModel("voyageai")).thenReturn(Optional.of(embeddingModel));

        EmbeddingModel selected = configuration.fixedPrimaryEmbeddingModel(catalog, noGates());

        assertThat(selected).isSameAs(embeddingModel);
        verify(catalog).resolvePrimaryEmbeddingModel("voyageai");
    }

    @Test
    void shouldFailFastWhenNoFixedEmbeddingModelCanBeResolved() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("openai,ollama");
        LlmRuntimeCatalog catalog = mock(LlmRuntimeCatalog.class);
        when(catalog.resolvePrimaryEmbeddingModel("openai")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> configuration.fixedPrimaryEmbeddingModel(catalog, noGates()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("No embedding runtime binding could be resolved for fixed provider");
    }

    @Test
    void shouldRejectMultipleFixedEmbeddingProviders() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("legacy-openai");
        ContexaLlmSelectionProperties selectionProperties = new ContexaLlmSelectionProperties();
        selectionProperties.getEmbedding().setPriority("openai,ollama");
        ReflectionTestUtils.setField(configuration, "contexaLlmSelectionProperties", selectionProperties);

        assertThatThrownBy(() -> configuration.fixedPrimaryEmbeddingModel(mock(LlmRuntimeCatalog.class), noGates()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Embedding runtime must be fixed to exactly one provider");
    }

    @Test
    void shouldRejectDynamicPriorityEmbeddingSelection() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("openai");

        assertThatThrownBy(() -> configuration.dynamicPriorityPrimaryEmbeddingModel(mock(LlmRuntimeCatalog.class)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Dynamic priority embedding selection is not supported");
    }

    @Test
    void shouldSupportSpringPrimaryModeForEmbeddingSelection() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("ollama,openai");
        ContexaLlmSelectionProperties selectionProperties = new ContexaLlmSelectionProperties();
        selectionProperties.getEmbedding().setMode(ContexaLlmSelectionProperties.Mode.SPRING_PRIMARY);
        ReflectionTestUtils.setField(configuration, "contexaLlmSelectionProperties", selectionProperties);
        LlmRuntimeCatalog catalog = mock(LlmRuntimeCatalog.class);
        EmbeddingModel embeddingModel = mock(EmbeddingModel.class);
        when(catalog.resolveSpringPrimaryEmbeddingModel()).thenReturn(Optional.of(embeddingModel));

        EmbeddingModel selected = configuration.springPrimaryEmbeddingModel(catalog, noGates());

        assertThat(selected).isSameAs(embeddingModel);
        verify(catalog).resolveSpringPrimaryEmbeddingModel();
    }

    /**
     * The Ollama API bean takes the response error handler Spring AI's OllamaApi builder asks for (a type Spring
     * Framework 7.1 marks for removal; Spring AI 2.1 has no other way to set it).
     */
    @Test
    @SuppressWarnings("removal")
    @DisplayName("A dedicated embedding runtime without a base URL fails fast")
    void shouldFailFastWhenDedicatedEmbeddingRuntimeMissingBaseUrl() {
        CoreLLMTieredAutoConfiguration configuration = createConfiguration("ollama,openai");
        ContexaProperties properties = (ContexaProperties) ReflectionTestUtils.getField(configuration, "contexaProperties");
        properties.getLlm().getEmbedding().getOllama().setDedicatedRuntimeEnabled(true);

        ObjectProvider<RestClient.Builder> restClientBuilderProvider = mock(ObjectProvider.class);
        ObjectProvider<WebClient.Builder> webClientBuilderProvider = mock(ObjectProvider.class);
        ObjectProvider<ResponseErrorHandler> responseErrorHandlerProvider = mock(ObjectProvider.class);
        ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider = mock(ObjectProvider.class);
        ObjectProvider<HttpClientSettings> requestFactorySettingsProvider = mock(ObjectProvider.class);

        CoreLLMTieredAutoConfiguration.OllamaConfiguration ollamaConfig = new CoreLLMTieredAutoConfiguration.OllamaConfiguration();
        assertThatThrownBy(() -> ollamaConfig.contexaDedicatedEmbeddingOllamaApi(
                restClientBuilderProvider,
                webClientBuilderProvider,
                responseErrorHandlerProvider,
                requestFactoryBuilderProvider,
                requestFactorySettingsProvider,
                properties))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("contexa.llm.embedding.ollama.base-url");
    }
}
