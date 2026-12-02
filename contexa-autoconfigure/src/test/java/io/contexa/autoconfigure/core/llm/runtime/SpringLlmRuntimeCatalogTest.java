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
package io.contexa.autoconfigure.core.llm.runtime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import io.contexa.autoconfigure.properties.ContexaLlmBindingProperties;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeBinding;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.mock.env.MockEnvironment;

class SpringLlmRuntimeCatalogTest {

    @Test
    @DisplayName("A lower priority provider is not touched when a higher priority binding resolves")
    void shouldNotTouchLowerPriorityProviderWhenHigherPriorityBindingResolves() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition ollamaDefinition = mock(BeanDefinition.class);
        BeanDefinition openAiDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"ollamaChatModel", "openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType("ollamaChatModel", false);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        when(beanFactory.containsBeanDefinition("ollamaChatModel")).thenReturn(true);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("ollamaChatModel")).thenReturn(ollamaDefinition);
        when(beanFactory.getBeanDefinition("openAiChatModel")).thenReturn(openAiDefinition);
        when(ollamaDefinition.isPrimary()).thenReturn(false);
        when(openAiDefinition.isPrimary()).thenReturn(false);

        ChatModel ollamaChatModel = mock(ChatModel.class);
        when(applicationContext.getBean("ollamaChatModel", ChatModel.class)).thenReturn(ollamaChatModel);
        when(applicationContext.getBean("openAiChatModel", ChatModel.class)).thenThrow(new IllegalStateException("should not touch openai"));

        ContexaProperties properties = new ContexaProperties();
        ContexaLlmBindingProperties bindingProperties = new ContexaLlmBindingProperties();
        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, properties, bindingProperties);

        Optional<ChatModel> resolved = catalog.resolvePrimaryChatModel("ollama,openai");

        assertThat(resolved).containsSame(ollamaChatModel);
        verify(applicationContext, never()).getBean("openAiChatModel", ChatModel.class);
    }

    /** A fixed provider is never replaced by another provider's chat model when it has no binding. */
    @Test
    @DisplayName("A fixed provider is never replaced by another provider")
    void theFixedProviderIsNeverReplacedByAnotherProvider() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition openAiDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("openAiChatModel")).thenReturn(openAiDefinition);
        when(openAiDefinition.isPrimary()).thenReturn(false);
        ChatModel openAiChatModel = mock(ChatModel.class);
        when(applicationContext.getBean("openAiChatModel", ChatModel.class)).thenReturn(openAiChatModel);
        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(),
                new ContexaLlmBindingProperties());

        assertThat(catalog.resolveProviderChatModel("anthropic")).isEmpty();
        assertThat(catalog.resolveProviderChatModel("openai")).containsSame(openAiChatModel);
    }

    /** An Ollama model's binding takes its model id from Spring AI's Ollama options, so its provider is known. */
    @Test
    @DisplayName("Spring AI's configured Ollama models are exposed as binding ids")
    void shouldExposeSpringOllamaConfiguredModelsAsBindingIds() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(applicationContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("spring.ai.ollama.chat.options.model", "qwen3:8b")
                .withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"));
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"ollamaChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[]{"ollamaEmbeddingModel"});
        Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType("ollamaChatModel", false);
        Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType("ollamaEmbeddingModel", false);
        when(beanFactory.containsBeanDefinition("ollamaChatModel")).thenReturn(false);
        when(beanFactory.containsBeanDefinition("ollamaEmbeddingModel")).thenReturn(false);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(
                applicationContext,
                new ContexaProperties(),
                new ContexaLlmBindingProperties());

        LlmRuntimeBinding chatBinding = catalog.findChatBinding("qwen3:8b").orElseThrow();
        LlmRuntimeBinding embeddingBinding = catalog.findEmbeddingBinding("nomic-embed-text").orElseThrow();

        assertThat(chatBinding.getProvider()).isEqualTo("ollama");
        assertThat(embeddingBinding.getProvider()).isEqualTo("ollama");
    }

    @Test
    @DisplayName("Spring AI's configured OpenAI models are exposed as binding ids")
    void shouldExposeSpringOpenAiConfiguredModelsAsBindingIds() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(applicationContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.options.model", "gpt-5-nano")
                .withProperty("spring.ai.openai.embedding.options.model", "text-embedding-3-small"));
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[]{"openAiEmbeddingModel"});
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiEmbeddingModel", false);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(false);
        when(beanFactory.containsBeanDefinition("openAiEmbeddingModel")).thenReturn(false);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(
                applicationContext,
                new ContexaProperties(),
                new ContexaLlmBindingProperties());

        LlmRuntimeBinding chatBinding = catalog.findChatBinding("gpt-5-nano").orElseThrow();
        LlmRuntimeBinding embeddingBinding = catalog.findEmbeddingBinding("text-embedding-3-small").orElseThrow();

        assertThat(chatBinding.getProvider()).isEqualTo("openai");
        assertThat(chatBinding.getModelId()).isEqualTo("gpt-5-nano");
        assertThat(embeddingBinding.getProvider()).isEqualTo("openai");
        assertThat(embeddingBinding.getModelId()).isEqualTo("text-embedding-3-small");
    }
    @Test
    @DisplayName("A configured alias binding is exposed")
    void shouldExposeConfiguredAliasBinding() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition geminiDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"geminiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) ChatModel.class).when(beanFactory).getType("geminiChatModel", false);
        when(beanFactory.containsBeanDefinition("geminiChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("geminiChatModel")).thenReturn(geminiDefinition);
        when(geminiDefinition.isPrimary()).thenReturn(true);

        ContexaProperties properties = new ContexaProperties();
        ContexaLlmBindingProperties bindingProperties = new ContexaLlmBindingProperties();
        ContexaLlmBindingProperties.Binding binding = new ContexaLlmBindingProperties.Binding();
        binding.setBeanName("geminiChatModel");
        binding.setProvider("gemini");
        binding.setModelId("gemini-2.5-pro");
        binding.setAliases(List.of("gemini-pro", "gemini-main"));
        bindingProperties.getChat().put("geminiMain", binding);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, properties, bindingProperties);

        LlmRuntimeBinding resolved = catalog.findChatBinding("gemini-pro").orElseThrow();

        assertThat(resolved.getBeanName()).isEqualTo("geminiChatModel");
        assertThat(resolved.getProvider()).isEqualTo("gemini");
        assertThat(resolved.getModelId()).isEqualTo("gemini-2.5-pro");
        assertThat(resolved.isPrimary()).isTrue();
    }

    @Test
    @DisplayName("The start fails fast when chat selectors collide across bindings")
    void shouldFailFastWhenChatSelectorsCollideAcrossBindings() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition geminiDefinition = mock(BeanDefinition.class);
        BeanDefinition vertexDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"geminiChatModel", "vertexChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) GeminiRuntimeStub.class).when(beanFactory).getType("geminiChatModel", false);
        Mockito.doReturn((Class<?>) VertexRuntimeStub.class).when(beanFactory).getType("vertexChatModel", false);
        when(beanFactory.containsBeanDefinition("geminiChatModel")).thenReturn(true);
        when(beanFactory.containsBeanDefinition("vertexChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("geminiChatModel")).thenReturn(geminiDefinition);
        when(beanFactory.getBeanDefinition("vertexChatModel")).thenReturn(vertexDefinition);
        when(geminiDefinition.isPrimary()).thenReturn(false);
        when(vertexDefinition.isPrimary()).thenReturn(false);

        ContexaLlmBindingProperties bindingProperties = new ContexaLlmBindingProperties();
        ContexaLlmBindingProperties.Binding geminiBinding = new ContexaLlmBindingProperties.Binding();
        geminiBinding.setBeanName("geminiChatModel");
        geminiBinding.setProvider("gemini");
        geminiBinding.setAliases(List.of("shared-alias"));
        bindingProperties.getChat().put("geminiMain", geminiBinding);

        ContexaLlmBindingProperties.Binding vertexBinding = new ContexaLlmBindingProperties.Binding();
        vertexBinding.setBeanName("vertexChatModel");
        vertexBinding.setProvider("vertex");
        vertexBinding.setAliases(List.of("shared-alias"));
        bindingProperties.getChat().put("vertexMain", vertexBinding);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(), bindingProperties);

        assertThatThrownBy(catalog::getChatBindings)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate chat runtime selector 'shared-alias'");
    }

    @Test
    @DisplayName("Spring's primary chat model is resolved when exactly one binding is primary")
    void shouldResolveSpringPrimaryChatModelWhenExactlyOneBindingIsPrimary() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition ollamaDefinition = mock(BeanDefinition.class);
        BeanDefinition openAiDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"ollamaChatModel", "openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType("ollamaChatModel", false);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        when(beanFactory.containsBeanDefinition("ollamaChatModel")).thenReturn(true);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("ollamaChatModel")).thenReturn(ollamaDefinition);
        when(beanFactory.getBeanDefinition("openAiChatModel")).thenReturn(openAiDefinition);
        when(ollamaDefinition.isPrimary()).thenReturn(true);
        when(openAiDefinition.isPrimary()).thenReturn(false);

        ChatModel ollamaChatModel = mock(ChatModel.class);
        when(applicationContext.getBean("ollamaChatModel", ChatModel.class)).thenReturn(ollamaChatModel);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(), new ContexaLlmBindingProperties());

        assertThat(catalog.resolveSpringPrimaryChatModel()).containsSame(ollamaChatModel);
        verify(applicationContext, never()).getBean("openAiChatModel", ChatModel.class);
    }

    @Test
    @DisplayName("The start fails fast when Spring's primary chat selection is ambiguous")
    void shouldFailFastWhenSpringPrimaryChatSelectionIsAmbiguous() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        BeanDefinition ollamaDefinition = mock(BeanDefinition.class);
        BeanDefinition openAiDefinition = mock(BeanDefinition.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"ollamaChatModel", "openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType("ollamaChatModel", false);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        when(beanFactory.containsBeanDefinition("ollamaChatModel")).thenReturn(true);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(true);
        when(beanFactory.getBeanDefinition("ollamaChatModel")).thenReturn(ollamaDefinition);
        when(beanFactory.getBeanDefinition("openAiChatModel")).thenReturn(openAiDefinition);
        when(ollamaDefinition.isPrimary()).thenReturn(false);
        when(openAiDefinition.isPrimary()).thenReturn(false);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(), new ContexaLlmBindingProperties());

        assertThatThrownBy(catalog::resolveSpringPrimaryChatModel)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("none is marked primary")
                .hasMessageContaining("contexa.llm.selection.chat.mode=dynamic-priority");
    }

    // ----- the application's own Spring AI Ollama beans beside Contexa's -----

    private SpringLlmRuntimeCatalog catalogWith(String[] chatBeans, String[] embeddingBeans, MockEnvironment environment, ContexaProperties contexaProperties) {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(applicationContext.getEnvironment()).thenReturn(environment);
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(chatBeans);
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(embeddingBeans);
        for (String name : concat(chatBeans, embeddingBeans)) {
            Mockito.doReturn((Class<?>) OllamaRuntimeStub.class).when(beanFactory).getType(name, false);
            when(beanFactory.containsBeanDefinition(name)).thenReturn(false);
        }
        return new SpringLlmRuntimeCatalog(applicationContext, contexaProperties, new ContexaLlmBindingProperties());
    }

    private static String[] concat(String[] first, String[] second) {
        return Stream.concat(Arrays.stream(first), Arrays.stream(second)).toArray(String[]::new);
    }

    @Test
    @DisplayName("The application's Ollama embedding and Contexa's may run the same model, and the start does not stop")
    void theApplicationsOllamaEmbeddingAndContexasMayRunTheSameModelAndTheStartDoesNotStop() {
        ContexaProperties properties = new ContexaProperties();
        properties.getLlm().getEmbedding().getOllama().setModel("mxbai-embed-large");
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[0], new String[]{"contexaSharedOllamaEmbeddingModel", "ollamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.embedding.options.model", "mxbai-embed-large"), properties);

        assertThat(catalog.getEmbeddingBindings()).hasSize(2);
        assertThat(catalog.findEmbeddingBinding("mxbai-embed-large").orElseThrow().getBeanName()).isEqualTo("contexaSharedOllamaEmbeddingModel");
        assertThat(catalog.findEmbeddingBinding("ollamaEmbeddingModel").orElseThrow().getBeanName()).isEqualTo("ollamaEmbeddingModel");
        assertThat(catalog.findEmbeddingBinding("contexaSharedOllamaEmbeddingModel").orElseThrow().getBeanName()).isEqualTo("contexaSharedOllamaEmbeddingModel");
    }

    @Test
    @DisplayName("Contexa's own Ollama beans take their model from Contexa's setting, not from the application's Spring AI property")
    void contexasOwnOllamaBeansTakeTheirModelFromContexasSettingNotFromTheApplicationsSpringAiProperty() {
        ContexaProperties properties = new ContexaProperties();
        properties.getLlm().getEmbedding().getOllama().setModel("mxbai-embed-large");
        properties.getLlm().getChat().getOllama().setModel("qwen3:8b");
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[]{"contexaOllamaChatModel", "ollamaChatModel"},
                new String[]{"contexaSharedOllamaEmbeddingModel", "ollamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text")
                        .withProperty("spring.ai.ollama.chat.options.model", "llama3.2"), properties);

        assertThat(catalog.findEmbeddingBinding("contexaSharedOllamaEmbeddingModel").orElseThrow().getModelId()).isEqualTo("mxbai-embed-large");
        assertThat(catalog.findEmbeddingBinding("ollamaEmbeddingModel").orElseThrow().getModelId()).isEqualTo("nomic-embed-text");
        assertThat(catalog.findChatBinding("contexaOllamaChatModel").orElseThrow().getModelId()).isEqualTo("qwen3:8b");
        assertThat(catalog.findChatBinding("ollamaChatModel").orElseThrow().getModelId()).isEqualTo("llama3.2");
        assertThat(catalog.findEmbeddingBinding("nomic-embed-text").orElseThrow().getBeanName()).isEqualTo("ollamaEmbeddingModel");
        assertThat(catalog.findChatBinding("llama3.2").orElseThrow().getBeanName()).isEqualTo("ollamaChatModel");
    }

    @Test
    @DisplayName("When Contexa's setting names no model, its own default is the model id")
    void whenContexaSettingNamesNoModelItsOwnDefaultIsTheModelId() {
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[]{"contexaOllamaChatModel"}, new String[]{"contexaSharedOllamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"), new ContexaProperties());

        assertThat(catalog.findChatBinding("qwen3:8b").orElseThrow().getBeanName()).isEqualTo("contexaOllamaChatModel");
        assertThat(catalog.findEmbeddingBinding("mxbai-embed-large").orElseThrow().getBeanName()).isEqualTo("contexaSharedOllamaEmbeddingModel");
    }

    @Test
    @DisplayName("The application's chat model and Contexa's may run the same model too")
    void theApplicationsChatModelAndContexasMayRunTheSameModelToo() {
        ContexaProperties properties = new ContexaProperties();
        properties.getLlm().getChat().getOllama().setModel("qwen3:8b");
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[]{"contexaOllamaChatModel", "ollamaChatModel"}, new String[0],
                new MockEnvironment().withProperty("spring.ai.ollama.chat.options.model", "qwen3:8b"), properties);

        assertThat(catalog.getChatBindings()).hasSize(2);
        assertThat(catalog.findChatBinding("qwen3:8b").orElseThrow().getBeanName()).isEqualTo("contexaOllamaChatModel");
    }

    @Test
    @DisplayName("Two beans of the application that run one model start and are found by their names")
    void twoBeansOfTheApplicationThatRunOneModelStartAndAreFoundByTheirNames() {
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[0], new String[]{"ollamaEmbeddingModel", "otherOllamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"), new ContexaProperties());

        assertThat(catalog.getEmbeddingBindings()).hasSize(2);
        assertThat(catalog.findEmbeddingBinding("ollamaEmbeddingModel").orElseThrow().getBeanName()).isEqualTo("ollamaEmbeddingModel");
        assertThat(catalog.findEmbeddingBinding("otherOllamaEmbeddingModel").orElseThrow().getBeanName()).isEqualTo("otherOllamaEmbeddingModel");
    }

    @Test
    @DisplayName("Contexa asked for a model two beans of the application run stops with the reason")
    void contexaAskedForAModelTwoBeansOfTheApplicationRunStopsWithTheReason() {
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[0], new String[]{"ollamaEmbeddingModel", "otherOllamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.embedding.options.model", "nomic-embed-text"), new ContexaProperties());

        assertThatThrownBy(() -> catalog.findEmbeddingBinding("nomic-embed-text"))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Duplicate embedding runtime selector 'nomic-embed-text'")
                .hasMessageContaining("Name the one Contexa uses by its bean name or its runtime id");
    }

    /** Spring AI 2's keys, without ".options", name the application's Ollama models. */
    @Test
    @DisplayName("Spring AI 2's model keys name the application's Ollama models")
    void springAi2sModelKeysNameTheApplicationsOllamaModels() {
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[]{"ollamaChatModel"}, new String[]{"ollamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.chat.model", "llama3.2")
                        .withProperty("spring.ai.ollama.embedding.model", "nomic-embed-text"), new ContexaProperties());

        assertThat(catalog.findChatBinding("ollamaChatModel").orElseThrow().getModelId()).isEqualTo("llama3.2");
        assertThat(catalog.findEmbeddingBinding("ollamaEmbeddingModel").orElseThrow().getModelId())
                .isEqualTo("nomic-embed-text");
    }

    /** With both keys set, Spring AI 2's key is read before its deprecated alias. */
    @Test
    @DisplayName("Spring AI 2's model key wins over its deprecated alias with options")
    void springAi2sModelKeyWinsOverItsDeprecatedAlias() {
        SpringLlmRuntimeCatalog catalog = catalogWith(new String[]{"ollamaChatModel"}, new String[]{"ollamaEmbeddingModel"},
                new MockEnvironment().withProperty("spring.ai.ollama.chat.model", "llama3.2")
                        .withProperty("spring.ai.ollama.chat.options.model", "llama3.1")
                        .withProperty("spring.ai.ollama.embedding.model", "nomic-embed-text")
                        .withProperty("spring.ai.ollama.embedding.options.model", "mxbai-embed-large"),
                new ContexaProperties());

        assertThat(catalog.findChatBinding("ollamaChatModel").orElseThrow().getModelId()).isEqualTo("llama3.2");
        assertThat(catalog.findEmbeddingBinding("ollamaEmbeddingModel").orElseThrow().getModelId())
                .isEqualTo("nomic-embed-text");
    }

    /** The same for OpenAI's models. */
    @Test
    @DisplayName("Spring AI 2's model keys name the application's OpenAI models before their deprecated aliases")
    void springAi2sModelKeysNameTheApplicationsOpenAiModels() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(applicationContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.model", "gpt-6-luna")
                .withProperty("spring.ai.openai.chat.options.model", "gpt-5-nano")
                .withProperty("spring.ai.openai.embedding.model", "text-embedding-3-large"));
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[]{"openAiEmbeddingModel"});
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiEmbeddingModel", false);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(false);
        when(beanFactory.containsBeanDefinition("openAiEmbeddingModel")).thenReturn(false);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(),
                new ContexaLlmBindingProperties());

        assertThat(catalog.findChatBinding("openAiChatModel").orElseThrow().getModelId()).isEqualTo("gpt-6-luna");
        assertThat(catalog.findEmbeddingBinding("openAiEmbeddingModel").orElseThrow().getModelId())
                .isEqualTo("text-embedding-3-large");
    }

    /** An Azure OpenAI chat model is known by its deployment, which the application names. */
    @Test
    @DisplayName("An Azure OpenAI chat model is known by its deployment name")
    void anAzureOpenAiChatModelIsKnownByItsDeploymentName() {
        ConfigurableApplicationContext applicationContext = mock(ConfigurableApplicationContext.class);
        ConfigurableListableBeanFactory beanFactory = mock(ConfigurableListableBeanFactory.class);
        when(applicationContext.getBeanFactory()).thenReturn(beanFactory);
        when(applicationContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.deployment-name", "decisions-deployment")
                .withProperty("spring.ai.openai.chat.model", "gpt-6-luna"));
        when(beanFactory.getBeanNamesForType(ChatModel.class, true, false)).thenReturn(new String[]{"openAiChatModel"});
        when(beanFactory.getBeanNamesForType(EmbeddingModel.class, true, false)).thenReturn(new String[0]);
        Mockito.doReturn((Class<?>) OpenAiRuntimeStub.class).when(beanFactory).getType("openAiChatModel", false);
        when(beanFactory.containsBeanDefinition("openAiChatModel")).thenReturn(false);

        SpringLlmRuntimeCatalog catalog = new SpringLlmRuntimeCatalog(applicationContext, new ContexaProperties(),
                new ContexaLlmBindingProperties());

        assertThat(catalog.findChatBinding("openAiChatModel").orElseThrow().getModelId())
                .isEqualTo("decisions-deployment");
    }

    private static final class OllamaRuntimeStub {
    }

    private static final class OpenAiRuntimeStub {
    }

    private static final class GeminiRuntimeStub {
    }

    private static final class VertexRuntimeStub {
    }
}
