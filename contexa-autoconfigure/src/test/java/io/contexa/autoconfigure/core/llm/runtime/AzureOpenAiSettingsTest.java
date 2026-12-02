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

import io.contexa.contexacore.std.llm.gate.CallKind;
import io.contexa.contexacore.std.llm.gate.ModelServer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Spring AI 2 calls an Azure OpenAI deployment through its OpenAI module, which takes the
 * model for Microsoft Foundry when the microsoft-foundry flag is on, when the base URL is an Azure host, or when a
 * deployment name or service version is set. Contexa names the model server, the provider and the embedding model the
 * same way; an OpenAI model without any of these stays OpenAI's.
 */
class AzureOpenAiSettingsTest {

    /** A model of Spring AI's OpenAI module; the resolver tells its provider by its class. */
    private static final OpenAiChatModel OPENAI_MODEL = OpenAiChatModel.builder()
            .options(OpenAiChatOptions.builder().apiKey("test").model("gpt-5-nano").build())
            .build();

    @Test
    @DisplayName("An OpenAI model is Azure's for the microsoft-foundry flag, an Azure host, a deployment name or a service version")
    void anOpenAiModelIsAzuresForEachOfSpringAisSigns() {
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.microsoft-foundry", "true"), AzureOpenAiSettings.CHAT)).isTrue();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.base-url", "https://contexa.openai.azure.com"),
                AzureOpenAiSettings.CHAT)).isTrue();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.base-url", "https://contexa.cognitiveservices.azure.com/"),
                AzureOpenAiSettings.EMBEDDING)).isTrue();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.deployment-name", "decisions"), AzureOpenAiSettings.CHAT)).isTrue();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.options.deployment-name", "decisions"), AzureOpenAiSettings.CHAT))
                .isTrue();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.microsoft-foundry-service-version", "2024-10-21"),
                AzureOpenAiSettings.CHAT)).isTrue();
    }

    @Test
    @DisplayName("An OpenAI model without any of Spring AI's Azure signs stays OpenAI's")
    void anOpenAiModelWithoutAzureSignsStaysOpenAis() {
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment(), AzureOpenAiSettings.CHAT)).isFalse();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.base-url", "https://api.openai.com"), AzureOpenAiSettings.CHAT)).isFalse();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.deployment-name", "vectors"), AzureOpenAiSettings.CHAT))
                .as("an embedding deployment does not make the chat model Azure's").isFalse();
        assertThat(AzureOpenAiSettings.isAzure(new MockEnvironment()
                .withProperty("spring.ai.azure.openai.endpoint", "https://contexa.openai.azure.com"),
                AzureOpenAiSettings.CHAT)).as("Spring AI 1.1's Azure properties reach no model of Spring AI 2").isFalse();
    }

    @Test
    @DisplayName("An Azure OpenAI model's server is the Azure provider at the OpenAI base URL Spring AI reads")
    void anAzureModelsServerIsTheAzureProviderAtTheOpenAiBaseUrl() {
        SpringModelServerResolver resolver = new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.openai.chat.base-url", "https://contexa.openai.azure.com")
                .withProperty("spring.ai.openai.base-url", "https://elsewhere.example.com"));

        ModelServer server = resolver.resolve(OPENAI_MODEL, CallKind.CHAT);

        assertThat(server.provider()).isEqualTo("azure-openai");
        assertThat(server.address()).isEqualTo("https://contexa.openai.azure.com:443");
    }

    @Test
    @DisplayName("An OpenAI model without Azure signs keeps OpenAI's provider and endpoint")
    void anOpenAiModelKeepsOpenAisServer() {
        ModelServer server = new SpringModelServerResolver(new MockEnvironment()).resolve(OPENAI_MODEL, CallKind.CHAT);

        assertThat(server.provider()).isEqualTo("openai");
        assertThat(server.address()).isEqualTo("https://api.openai.com:443");
    }

    @Test
    @DisplayName("An Azure OpenAI embedding model is named by its deployment, an OpenAI one by its model, the new key first")
    void anEmbeddingModelIsNamedByItsDeploymentOnAzure() {
        SpringModelServerResolver azure = new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.deployment-name", "vectors-deployment")
                .withProperty("spring.ai.openai.embedding.model", "text-embedding-3-small"));
        SpringModelServerResolver openAi = new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.model", "text-embedding-3-large")
                .withProperty("spring.ai.openai.embedding.options.model", "text-embedding-3-small"));
        SpringModelServerResolver alias = new SpringModelServerResolver(new MockEnvironment()
                .withProperty("spring.ai.openai.embedding.options.model", "text-embedding-3-small"));

        assertThat(azure.embeddingModelName(OPENAI_MODEL)).isEqualTo("vectors-deployment");
        assertThat(openAi.embeddingModelName(OPENAI_MODEL)).isEqualTo("text-embedding-3-large");
        assertThat(alias.embeddingModelName(OPENAI_MODEL)).isEqualTo("text-embedding-3-small");
    }

    @Test
    @DisplayName("The deployment keys are the kind's own, its deprecated alias and the common one, in Spring AI's order")
    void theDeploymentKeysAreInSpringAisOrder() {
        assertThat(AzureOpenAiSettings.deploymentNameKeys(AzureOpenAiSettings.CHAT)).containsExactly(
                "spring.ai.openai.chat.deployment-name",
                "spring.ai.openai.chat.options.deployment-name",
                "spring.ai.openai.chat.microsoft-deployment-name",
                "spring.ai.openai.chat.options.microsoft-deployment-name",
                "spring.ai.openai.deployment-name",
                "spring.ai.openai.microsoft-deployment-name");
    }
}
