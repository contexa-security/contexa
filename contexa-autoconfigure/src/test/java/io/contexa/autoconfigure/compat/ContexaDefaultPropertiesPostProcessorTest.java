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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.mock.env.MockEnvironment;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ContexaDefaultPropertiesPostProcessorTest {

    private final ContexaDefaultPropertiesPostProcessor postProcessor = new ContexaDefaultPropertiesPostProcessor();

    @Test
    @DisplayName("is registered in the Spring Boot environment post-processor factory")
    void isRegisteredInSpringBootFactory() {
        var processorNames = SpringFactoriesLoader.loadFactoryNames(
                EnvironmentPostProcessor.class,
                getClass().getClassLoader());

        assertThat(processorNames)
                .contains(ContexaDefaultPropertiesPostProcessor.class.getName());
    }

    @Test
    @DisplayName("injects zero-configuration vector defaults and follows the application's OpenAI embedding model")
    void injectsZeroConfigurationDefaults() {
        MockEnvironment environment = activeEnvironment();

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("contexa.vectorstore.pgvector.dimensions")).isEqualTo("1536");
        assertThat(environment.getProperty("contexa.vectorstore.pgvector.initialize-schema")).isEqualTo("true");
        assertThat(environment.getProperty("contexa.vectorstore.pgvector.schema-name")).isEqualTo("public");
        assertThat(environment.getProperty("contexa.vectorstore.pgvector.table-name")).isEqualTo("ctxa_vector_store");
        assertThat(environment.containsProperty("spring.ai.vectorstore.pgvector.initialize-schema"))
                .as("Spring AI's keys belong to the application's own store").isFalse();
        assertThat(environment.containsProperty("spring.ai.openai.embedding.options.model"))
                .as("the application's embedding model is the application's").isFalse();
        assertThat(environment.containsProperty("spring.ai.openai.embedding.options.dimensions")).isFalse();
        assertThat(environment.getProperty("contexa.llm.selection.embedding.mode")).isNull();
        assertThat(environment.getProperty("contexa.llm.selection.embedding.priority")).isNull();
        assertThat(environment.getProperty("spring.ai.model.chat")).isNull();
        assertThat(environment.getProperty("spring.ai.model.embedding")).isNull();
    }

    @Test
    @DisplayName("does not override explicit user properties")
    void doesNotOverrideExplicitUserProperties() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.ai.vectorstore.pgvector.dimensions", "2048")
                .withProperty("spring.ai.openai.embedding.options.dimensions", "2048");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.ai.vectorstore.pgvector.dimensions")).isEqualTo("2048");
        assertThat(environment.getProperty("spring.ai.openai.embedding.options.dimensions")).isEqualTo("2048");
        assertThat(environment.getPropertySources().contains(ContexaDefaultPropertiesPostProcessor.SOURCE_NAME)).isTrue();
    }

    @Test
    @DisplayName("keeps explicit vector-store dimensions away from the application's OpenAI model")
    void keepsExplicitVectorStoreDimensionsAwayFromTheApplicationsModel() {
        MockEnvironment environment = activeEnvironment()
                .withProperty("contexa.vectorstore.pgvector.dimensions", "1536");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("contexa.vectorstore.pgvector.dimensions")).isEqualTo("1536");
        assertThat(environment.containsProperty("spring.ai.openai.embedding.options.dimensions")).isFalse();
    }

    @Test
    @DisplayName("keeps explicit Ollama embedding runtime on the 1024 product dimension")
    void keepsExplicitOllamaRuntimeOnProductDimension() {
        MockEnvironment environment = activeEnvironment()
                .withProperty("contexa.llm.selection.chat.priority", "ollama")
                .withProperty("contexa.llm.selection.embedding.priority", "ollama");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("contexa.vectorstore.pgvector.dimensions")).isEqualTo("1024");
        assertThat(environment.containsProperty("spring.ai.openai.embedding.options.dimensions")).isFalse();
        assertThat(environment.getProperty("spring.ai.model.chat")).isEqualTo("ollama");
        assertThat(environment.getProperty("spring.ai.model.embedding")).isEqualTo("ollama");
        assertThat(environment.getProperty("spring.ai.model.image")).isNull();
        assertThat(environment.getProperty("spring.ai.model.moderation")).isNull();
        assertThat(environment.getProperty("spring.ai.model.audio.speech")).isNull();
        assertThat(environment.getProperty("spring.ai.model.audio.transcription")).isNull();
    }

    @Test
    @DisplayName("keeps multi-provider chat dynamic while selecting the fixed embedding provider")
    void keepsMultiProviderChatDynamic() {
        MockEnvironment environment = activeEnvironment()
                .withProperty("contexa.llm.selection.chat.priority", "ollama,openai")
                .withProperty("contexa.llm.selection.embedding.priority", "ollama");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.ai.model.chat")).isNull();
        assertThat(environment.getProperty("spring.ai.model.embedding")).isEqualTo("ollama");
    }

    @Test
    @DisplayName("does not override explicit Spring AI model selectors")
    void doesNotOverrideExplicitSpringAiModelSelectors() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("contexa.llm.selection.chat.priority", "ollama")
                .withProperty("contexa.llm.selection.embedding.priority", "ollama")
                .withProperty("spring.ai.model.chat", "openai")
                .withProperty("spring.ai.model.embedding", "openai");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.ai.model.chat")).isEqualTo("openai");
        assertThat(environment.getProperty("spring.ai.model.embedding")).isEqualTo("openai");
    }

    @Test
    @DisplayName("keeps non-contexa defaults hidden in dependency-only applications until the platform is activated")
    void hidesNonContexaDefaultsWhilePlatformIsInactive() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("contexa.llm.selection.chat.priority", "ollama")
                .withProperty("contexa.llm.selection.embedding.priority", "ollama");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("contexa.vectorstore.pgvector.dimensions")).isEqualTo("1024");
        assertThat(environment.getProperty("spring.ai.vectorstore.pgvector.initialize-schema")).isNull();
        assertThat(environment.containsProperty("spring.ai.vectorstore.pgvector.initialize-schema")).isFalse();
        assertThat(environment.getProperty("spring.ai.vectorstore.pgvector.dimensions")).isNull();
        assertThat(environment.getProperty("spring.ai.openai.embedding.options.model")).isNull();
        assertThat(environment.getProperty("spring.ai.model.chat")).isNull();
        assertThat(environment.getProperty("spring.ai.model.embedding")).isNull();
        assertThat(environment.getProperty("management.prometheus.metrics.export.exemplars.enabled")).isNull();
        assertThat(environment.getProperty("management.metrics.enable.lettuce")).isNull();

        environment.getPropertySources().addFirst(new MapPropertySource(
                "contexaAiSecurityAnnotation", Map.of("contexa.ai.security.mode", "SANDBOX")));

        assertThat(environment.getProperty("contexa.vectorstore.pgvector.initialize-schema")).isEqualTo("true");
        assertThat(environment.getProperty("spring.ai.model.chat")).isEqualTo("ollama");
        assertThat(environment.getProperty("management.metrics.enable.lettuce")).isNull();
    }

    @Test
    @DisplayName("turns virtual threads on by default while the platform is active")
    void turnsVirtualThreadsOnByDefaultWhileThePlatformIsActive() {
        MockEnvironment environment = activeEnvironment();

        new ContexaDefaultPropertiesPostProcessor(false).postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.threads.virtual.enabled")).isEqualTo("true");
    }

    @Test
    @DisplayName("leaves virtual threads off on a JVM they can end, and every other default as it is")
    void leavesVirtualThreadsOffOnAJvmTheyCanEnd() {
        MockEnvironment environment = activeEnvironment();

        new ContexaDefaultPropertiesPostProcessor(true).postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.containsProperty("spring.threads.virtual.enabled")).isFalse();
        assertThat(environment.getProperty("contexa.vectorstore.pgvector.initialize-schema")).isEqualTo("true");
    }

    @Test
    @DisplayName("keeps virtual threads an application turned on itself, on a JVM they can end too")
    void keepsVirtualThreadsAnApplicationTurnedOnItself() {
        MockEnvironment environment = activeEnvironment().withProperty("spring.threads.virtual.enabled", "true");

        new ContexaDefaultPropertiesPostProcessor(true).postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.threads.virtual.enabled")).isEqualTo("true");
    }

    @Test
    @DisplayName("leaves the virtual threads key out while the platform is not active")
    void leavesTheVirtualThreadsKeyOutWhileThePlatformIsNotActive() {
        MockEnvironment environment = new MockEnvironment();

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.containsProperty("spring.threads.virtual.enabled")).isFalse();
    }

    @Test
    @DisplayName("keeps the application's own value of the virtual threads key")
    void keepsTheApplicationsOwnValueOfTheVirtualThreadsKey() {
        MockEnvironment environment = activeEnvironment().withProperty("spring.threads.virtual.enabled", "false");

        postProcessor.postProcessEnvironment(environment, new SpringApplication());

        assertThat(environment.getProperty("spring.threads.virtual.enabled")).isEqualTo("false");
    }

    private MockEnvironment activeEnvironment() {
        MockEnvironment environment = new MockEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource(
                "contexaAiSecurityAnnotation", Map.of("contexa.ai.security.mode", "SANDBOX")));
        return environment;
    }
}
