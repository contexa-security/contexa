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

import static org.assertj.core.api.Assertions.assertThat;

import io.contexa.contexacommon.annotation.AiSecurityImportSelector;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.ai.model.ollama.autoconfigure.OllamaApiAutoConfiguration;
import org.springframework.ai.model.ollama.autoconfigure.OllamaConnectionDetails;
import org.springframework.ai.model.ollama.autoconfigure.OllamaDecisionAutoConfiguration;
import org.springframework.ai.ollama.OllamaDecisionModel;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.ResolvableType;
import org.springframework.core.env.MapPropertySource;
import org.springframework.http.client.ReactorClientHttpRequestFactory;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriBuilderFactory;

class OllamaMultiRestClientBuilderAutoConfigurationTest {

    private static final ApplicationContextInitializer<ConfigurableApplicationContext> ACTIVATE_CONTEXA =
            context -> context.getEnvironment().getPropertySources()
                    .addFirst(new MapPropertySource(AiSecurityImportSelector.ACTIVATION_SOURCE, Map.of()));

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    OllamaChatModelOptionsAutoConfiguration.class,
                    OllamaApiAutoConfiguration.class,
                    OllamaDecisionAutoConfiguration.class));

    @Test
    void registersOllamaApiAndDecisionModelWithoutConflictWhenHostHasMultipleRestClientBuilders() {
        contextRunner
                .withInitializer(ACTIVATE_CONTEXA)
                .withPropertyValues("contexa.llm.chat.ollama.base-url=http://127.0.0.1:11434")
                .withUserConfiguration(TwoHostRestClientBuildersConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(OllamaApi.class);
                    assertThat(context).hasSingleBean(OllamaDecisionModel.class);
                    assertThat(context.getBeansOfType(RestClient.Builder.class))
                            .containsOnlyKeys("billingRestClientBuilder", "erpRestClientBuilder");
                });
    }

    @Test
    void registersOllamaApiWithoutConflictWhenHostHasMultipleWebClientBuilders() {
        contextRunner
                .withInitializer(ACTIVATE_CONTEXA)
                .withPropertyValues("contexa.llm.chat.ollama.base-url=http://127.0.0.1:11434")
                .withUserConfiguration(TwoHostWebClientBuildersConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(OllamaApi.class);
                    assertThat(context.getBeansOfType(WebClient.Builder.class))
                            .containsOnlyKeys("firstWebClientBuilder", "secondWebClientBuilder");
                });
    }

    @Test
    void honorsOllamaConnectionDetailsOverPropertiesInMultiBuilderHosts() {
        contextRunner
                .withInitializer(ACTIVATE_CONTEXA)
                .withPropertyValues("spring.ai.ollama.base-url=http://ignored-property:11434")
                .withUserConfiguration(
                        TwoHostRestClientBuildersConfiguration.class,
                        CustomOllamaConnectionDetailsConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(OllamaApi.class);
                    OllamaApi api = context.getBean(OllamaApi.class);
                    RestClient restClient = (RestClient) ReflectionTestUtils.getField(api, "restClient");
                    assertThat(restClient).isNotNull();
                    UriBuilderFactory uriBuilderFactory =
                            (UriBuilderFactory) ReflectionTestUtils.getField(restClient, "uriBuilderFactory");
                    assertThat(uriBuilderFactory).isNotNull();
                    assertThat(uriBuilderFactory.expand("/api/tags").toString())
                            .isEqualTo("http://service-connection-ollama:21434/api/tags");
                });
    }

    @Test
    void skipsMultiBuilderFallbackWhenSingleBuilderOrPrimaryBuilderExists() {
        contextRunner
                .withInitializer(ACTIVATE_CONTEXA)
                .withUserConfiguration(PrimaryHostRestClientBuilderConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(
                            OllamaChatModelOptionsAutoConfiguration.MultiHttpClientBuilderOllamaApiConfiguration.class);
                    assertThat(context).hasSingleBean(OllamaApi.class);
                });
    }

    @Test
    void detectsPrimaryBuilderDeclaredInParentContext() {
        try (AnnotationConfigApplicationContext parent = new AnnotationConfigApplicationContext(
                PrimaryParentBuilderConfiguration.class)) {
            contextRunner
                    .withParent(parent)
                    .withInitializer(ACTIVATE_CONTEXA)
                    .withUserConfiguration(SingleSecondaryBuilderConfiguration.class)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).doesNotHaveBean(
                                OllamaChatModelOptionsAutoConfiguration.MultiHttpClientBuilderOllamaApiConfiguration.class);
                    });
        }
    }

    @Test
    void avoidsCrashWhenOllamaModelsAreDisabledAndSkipsDecisionModelWhenDisabled() {
        contextRunner
                .withInitializer(ACTIVATE_CONTEXA)
                .withPropertyValues(
                        "spring.ai.model.chat=none",
                        "spring.ai.model.embedding=none",
                        "spring.ai.model.decision=none")
                .withUserConfiguration(TwoHostRestClientBuildersConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(OllamaApi.class);
                    assertThat(context).doesNotHaveBean(OllamaDecisionModel.class);
                });
    }

    @Test
    void doesNotRegisterFallbackOllamaBeansWhenContexaIsInactive() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(OllamaChatModelOptionsAutoConfiguration.class))
                .withUserConfiguration(TwoHostRestClientBuildersConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(OllamaApi.class);
                    assertThat(context).doesNotHaveBean(OllamaDecisionModel.class);
                });
    }

    @Test
    void modelCallRestClientDefaultsReadTimeoutToThreeMinutesAndHonorsExplicitHttpClientSettings() {
        StaticListableBeanFactory empty = new StaticListableBeanFactory();
        ObjectProvider<ClientHttpRequestFactoryBuilder<?>> emptyFactories =
                empty.getBeanProvider(ResolvableType.forRawClass(ClientHttpRequestFactoryBuilder.class));
        RestClient defaultClient = CoreLLMTieredAutoConfiguration.OllamaConfiguration.modelCallRestClient(
                        empty.getBeanProvider(RestClient.Builder.class),
                        emptyFactories,
                        empty.getBeanProvider(HttpClientSettings.class))
                .build();
        Object defaultFactory = ReflectionTestUtils.getField(defaultClient, "clientRequestFactory");
        assertThat(defaultFactory).isInstanceOf(ReactorClientHttpRequestFactory.class);
        assertThat(ReflectionTestUtils.getField(defaultFactory, "readTimeout"))
                .isEqualTo(Duration.ofMinutes(3));

        StaticListableBeanFactory custom = new StaticListableBeanFactory();
        custom.addBean("httpClientSettings", HttpClientSettings.defaults().withReadTimeout(Duration.ofSeconds(45)));
        ObjectProvider<ClientHttpRequestFactoryBuilder<?>> customFactories =
                custom.getBeanProvider(ResolvableType.forRawClass(ClientHttpRequestFactoryBuilder.class));
        RestClient customClient = CoreLLMTieredAutoConfiguration.OllamaConfiguration.modelCallRestClient(
                        custom.getBeanProvider(RestClient.Builder.class),
                        customFactories,
                        custom.getBeanProvider(HttpClientSettings.class))
                .build();
        Object customFactory = ReflectionTestUtils.getField(customClient, "clientRequestFactory");
        assertThat(customFactory).isInstanceOf(ReactorClientHttpRequestFactory.class);
        assertThat(ReflectionTestUtils.getField(customFactory, "readTimeout"))
                .isEqualTo(Duration.ofSeconds(45));
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoHostRestClientBuildersConfiguration {

        @Bean
        RestClient.Builder billingRestClientBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18081");
        }

        @Bean
        RestClient.Builder erpRestClientBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18082");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class TwoHostWebClientBuildersConfiguration {

        @Bean
        WebClient.Builder firstWebClientBuilder() {
            return WebClient.builder().baseUrl("http://127.0.0.1:18091");
        }

        @Bean
        WebClient.Builder secondWebClientBuilder() {
            return WebClient.builder().baseUrl("http://127.0.0.1:18092");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class PrimaryHostRestClientBuilderConfiguration {

        @Bean
        @Primary
        RestClient.Builder primaryBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18081");
        }

        @Bean
        RestClient.Builder secondaryBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18082");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class PrimaryParentBuilderConfiguration {

        @Bean
        @Primary
        RestClient.Builder parentPrimaryBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18081");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SingleSecondaryBuilderConfiguration {

        @Bean
        RestClient.Builder childSecondaryBuilder() {
            return RestClient.builder().baseUrl("http://127.0.0.1:18082");
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class CustomOllamaConnectionDetailsConfiguration {

        @Bean
        OllamaConnectionDetails customOllamaConnectionDetails() {
            return () -> "http://service-connection-ollama:21434";
        }
    }
}
