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

import io.contexa.autoconfigure.core.infra.ContexaPlatformActivation;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.micrometer.observation.ObservationRegistry;
import org.springframework.ai.decision.observation.DecisionModelObservationConvention;
import org.springframework.ai.model.ollama.autoconfigure.OllamaConnectionDetails;
import org.springframework.ai.model.ollama.autoconfigure.OllamaDecisionProperties;
import org.springframework.ai.ollama.OllamaDecisionModel;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.ai.ollama.decision.OllamaDecisionOptions;
import org.springframework.ai.systemone.api.SystemOneClient;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.ConfigurationCondition;
import org.springframework.core.env.Environment;
import org.springframework.core.type.AnnotatedTypeMetadata;
import org.springframework.util.ClassUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.client.ResponseErrorHandler;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * The Ollama chat options Contexa applies: the application configuration's models whose thinking is turned off
 * (contexa.llm.model-capabilities.ollama.disable-thinking-patterns) reach the options factory on an application that
 * runs Ollama without OpenAI. The bridge takes nothing and reads the environment through EnvironmentAware.
 */
@AutoConfiguration(
        afterName = {
                "org.springframework.boot.restclient.autoconfigure.RestClientAutoConfiguration",
                "org.springframework.boot.webclient.autoconfigure.WebClientAutoConfiguration"
        },
        beforeName = {
                "org.springframework.ai.model.ollama.autoconfigure.OllamaApiAutoConfiguration",
                "org.springframework.ai.model.ollama.autoconfigure.OllamaChatAutoConfiguration",
                "org.springframework.ai.model.ollama.autoconfigure.OllamaDecisionAutoConfiguration"
        }
)
@ConditionalOnClass(name = "org.springframework.ai.ollama.OllamaChatModel")
public class OllamaChatModelOptionsAutoConfiguration {

    static final String DISABLE_THINKING_PATTERNS = "contexa.llm.model-capabilities.ollama.disable-thinking-patterns";
    /** The largest context (num_ctx) an Ollama call asks for; without it 32,768 tokens. */
    static final String MAX_CONTEXT_LENGTH = "contexa.llm.model-capabilities.ollama.max-context-length";
    /** The context every Ollama call asks for unless its prompt needs more; without it 16,384 tokens. */
    static final String CONTEXT_LENGTH = "contexa.llm.model-capabilities.ollama.context-length";
    private static final String DEFAULT_OLLAMA_BASE_URL = "http://localhost:11434";

    @Bean(name = "contexaOllamaModelCapabilitiesEnvironmentBridge")
    public static CapabilitiesBridge ollamaModelCapabilitiesEnvironmentBridge() {
        return new CapabilitiesBridge();
    }

    /**
     * Spring AI's {@code OllamaApiAutoConfiguration} calls {@code ObjectProvider#getIfAvailable} on
     * {@code RestClient.Builder} and {@code WebClient.Builder}, which fails startup with
     * {@code NoUniqueBeanDefinitionException} in host applications that declare multiple non-{@code @Primary}
     * client builders. When Contexa is active and such ambiguous host builders exist, register {@code OllamaApi}
     * before Spring AI's {@code OllamaApiAutoConfiguration} (which unconditionally constructs {@code OllamaApi}
     * whenever {@code OllamaApi} is on the classpath) using Contexa's {@code modelCallRestClient} (preserving
     * {@code HttpClientSettings}, event-loop isolation, and 3-minute default read timeout) and honoring
     * {@code OllamaConnectionDetails} ({@code @ServiceConnection} / Docker Compose).
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({OllamaApi.class, OllamaConnectionDetails.class})
    @Conditional(NonUniqueHttpClientBuilderCondition.class)
    static class MultiHttpClientBuilderOllamaApiConfiguration {

        @Bean(name = "contexaMultiBuilderOllamaApi")
        @ConditionalOnMissingBean(OllamaApi.class)
        OllamaApi ollamaApi(
                Environment environment,
                ObjectProvider<OllamaConnectionDetails> connectionDetailsProvider,
                ObjectProvider<RestClient.Builder> restClientBuilderProvider,
                ObjectProvider<WebClient.Builder> webClientBuilderProvider,
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider,
                ObjectProvider<ResponseErrorHandler> responseErrorHandlerProvider) {
            RestClient.Builder restClientBuilder = CoreLLMTieredAutoConfiguration.OllamaConfiguration
                    .modelCallRestClient(restClientBuilderProvider, requestFactoryBuilderProvider,
                            requestFactorySettingsProvider);
            OllamaApi.Builder builder = OllamaApi.builder()
                    .baseUrl(resolveBaseUrl(connectionDetailsProvider, environment))
                    .restClientBuilder(restClientBuilder)
                    .webClientBuilder(webClientBuilderProvider.getIfUnique(WebClient::builder));
            ResponseErrorHandler errorHandler = responseErrorHandlerProvider.getIfUnique();
            if (errorHandler != null) {
                builder.responseErrorHandler(errorHandler);
            }
            return builder.build();
        }

        static String resolveBaseUrl(
                ObjectProvider<OllamaConnectionDetails> connectionDetailsProvider,
                Environment environment) {
            OllamaConnectionDetails details = connectionDetailsProvider != null
                    ? connectionDetailsProvider.getIfAvailable() : null;
            if (details != null && StringUtils.hasText(details.getBaseUrl())) {
                return details.getBaseUrl().trim();
            }
            if (environment != null) {
                String springAiUrl = environment.getProperty("spring.ai.ollama.base-url");
                if (StringUtils.hasText(springAiUrl)) {
                    return springAiUrl.trim();
                }
                String contexaUrl = environment.getProperty("contexa.llm.chat.ollama.base-url");
                if (StringUtils.hasText(contexaUrl)) {
                    return contexaUrl.trim();
                }
            }
            return DEFAULT_OLLAMA_BASE_URL;
        }
    }

    /**
     * Spring AI 2.1's {@code OllamaDecisionAutoConfiguration} also invokes
     * {@code ObjectProvider#getIfAvailable} on {@code RestClient.Builder}. When Contexa is active and a host
     * application declares multiple non-{@code @Primary} {@code RestClient.Builder} beans, build
     * {@code OllamaDecisionModel} honoring {@code OllamaConnectionDetails}, {@code OllamaDecisionProperties},
     * {@code HttpClientSettings}, and {@code DecisionModelObservationConvention}.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({OllamaDecisionModel.class, SystemOneClient.class, OllamaDecisionProperties.class})
    @ConditionalOnProperty(name = "spring.ai.model.decision", havingValue = "ollama", matchIfMissing = true)
    @Conditional(NonUniqueHttpClientBuilderCondition.class)
    @EnableConfigurationProperties(OllamaDecisionProperties.class)
    static class MultiHttpClientBuilderOllamaDecisionConfiguration {

        @Bean(name = "contexaMultiBuilderOllamaDecisionModel")
        @ConditionalOnMissingBean(OllamaDecisionModel.class)
        OllamaDecisionModel ollamaDecisionModel(
                OllamaApi ollamaApi,
                Environment environment,
                ObjectProvider<OllamaConnectionDetails> connectionDetailsProvider,
                ObjectProvider<OllamaDecisionProperties> decisionPropertiesProvider,
                ObjectProvider<RestClient.Builder> restClientBuilderProvider,
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider,
                ObjectProvider<ObservationRegistry> observationRegistryProvider,
                ObjectProvider<DecisionModelObservationConvention> observationConventionProvider) {
            String baseUrl = MultiHttpClientBuilderOllamaApiConfiguration.resolveBaseUrl(
                    connectionDetailsProvider, environment);
            RestClient.Builder restClientBuilder = CoreLLMTieredAutoConfiguration.OllamaConfiguration
                    .modelCallRestClient(restClientBuilderProvider, requestFactoryBuilderProvider,
                            requestFactorySettingsProvider);
            SystemOneClient systemOneClient = SystemOneClient.builder()
                    .baseUrl(baseUrl)
                    .apiKey("ollama")
                    .restClientBuilder(restClientBuilder)
                    .build();
            OllamaDecisionProperties properties = decisionPropertiesProvider.getIfAvailable();
            OllamaDecisionOptions options = properties != null && properties.toOptions() != null
                    ? properties.toOptions()
                    : OllamaDecisionOptions.builder().build();
            OllamaDecisionModel.Builder modelBuilder = OllamaDecisionModel.builder()
                    .ollamaApi(ollamaApi)
                    .systemOneClient(systemOneClient)
                    .decisionOptions(options)
                    .observationRegistry(observationRegistryProvider.getIfUnique(() -> ObservationRegistry.NOOP));
            observationConventionProvider.ifAvailable(modelBuilder::observationConvention);
            return modelBuilder.build();
        }
    }

    static final class NonUniqueHttpClientBuilderCondition implements ConfigurationCondition {

        @Override
        public ConfigurationPhase getConfigurationPhase() {
            return ConfigurationPhase.REGISTER_BEAN;
        }

        @Override
        public boolean matches(ConditionContext context, AnnotatedTypeMetadata metadata) {
            if (!ContexaPlatformActivation.isActive(context.getEnvironment())) {
                return false;
            }
            ConfigurableListableBeanFactory beanFactory = context.getBeanFactory();
            if (beanFactory == null) {
                return false;
            }
            ClassLoader classLoader = context.getClassLoader();
            return hasAmbiguousBeans(beanFactory, classLoader, "org.springframework.web.client.RestClient$Builder")
                    || hasAmbiguousBeans(beanFactory, classLoader, "org.springframework.web.reactive.function.client.WebClient$Builder");
        }

        private static boolean hasAmbiguousBeans(
                ConfigurableListableBeanFactory beanFactory,
                ClassLoader classLoader,
                String typeName) {
            if (!ClassUtils.isPresent(typeName, classLoader)) {
                return false;
            }
            Class<?> type = ClassUtils.resolveClassName(typeName, classLoader);
            String[] names = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(beanFactory, type, true, false);
            if (names.length < 2) {
                return false;
            }
            int primaryCount = 0;
            for (String name : names) {
                if (isPrimaryBean(beanFactory, name)) {
                    primaryCount++;
                }
            }
            return primaryCount != 1;
        }

        private static boolean isPrimaryBean(ConfigurableListableBeanFactory beanFactory, String beanName) {
            BeanFactory cursor = beanFactory;
            while (cursor instanceof ConfigurableListableBeanFactory configurable) {
                if (configurable.containsBeanDefinition(beanName)) {
                    BeanDefinition definition = configurable.getBeanDefinition(beanName);
                    return definition.isPrimary();
                }
                cursor = configurable.getParentBeanFactory();
            }
            return false;
        }
    }

    /** Hands the configured Ollama models whose thinking is turned off, and the largest context, to the options factory. */
    public static final class CapabilitiesBridge implements BeanFactoryPostProcessor, EnvironmentAware {

        private Environment environment;

        @Override
        public void setEnvironment(Environment environment) {
            this.environment = environment;
        }

        @Override
        public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) throws BeansException {
            if (environment != null) {
                ProviderAwareChatOptionsFactory.configureOllamaModelCapabilities(
                        environment.getProperty(DISABLE_THINKING_PATTERNS));
                ProviderAwareChatOptionsFactory.configureOllamaMaxContextLength(
                        environment.getProperty(MAX_CONTEXT_LENGTH, Integer.class));
                ProviderAwareChatOptionsFactory.configureOllamaContextLength(
                        environment.getProperty(CONTEXT_LENGTH, Integer.class));
            }
        }
    }
}
