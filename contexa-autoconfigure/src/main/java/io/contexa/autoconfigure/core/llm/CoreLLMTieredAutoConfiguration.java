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

import reactor.netty.resources.ConnectionProvider;
import reactor.netty.http.client.HttpClient;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.ReactorClientHttpRequestFactoryBuilder;
import io.contexa.contexacore.infra.ContexaReactorResources;
import io.contexa.autoconfigure.properties.ContexaLlmSelectionProperties;
import io.contexa.autoconfigure.properties.ContexaLlmBindingProperties;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.autoconfigure.core.llm.runtime.SpringLlmRuntimeCatalog;
import io.contexa.autoconfigure.core.llm.runtime.SpringModelServerResolver;
import io.contexa.contexacore.autonomous.agent.LlmBudgetGuard;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.ModelServerGateProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.client.provider.OpenAiModelClients;
import io.contexa.contexacore.std.llm.client.ThinkingGenerationAdvisor;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.llm.gate.ModelCallInterceptor;
import io.contexa.contexacore.std.llm.config.LLMClient;
import io.contexa.contexacore.std.llm.config.ToolCapableLLMClient;
import io.contexa.contexacore.std.llm.handler.DefaultStreamingHandler;
import io.contexa.contexacore.std.llm.handler.StreamingHandler;
import io.contexa.contexacore.std.llm.model.DynamicModelRegistry;
import io.contexa.contexacore.std.llm.model.TieredLayerModelVerifier;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeCatalog;
import io.contexa.contexacore.std.llm.gate.GatedEmbeddingModel;
import io.contexa.contexacore.std.llm.gate.ModelServerGates;
import io.contexa.contexacore.std.llm.strategy.DynamicModelSelectionStrategy;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.std.pipeline.streaming.JsonStreamingProcessor;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import jakarta.annotation.PostConstruct;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import lombok.RequiredArgsConstructor;
import org.springframework.ai.anthropic.http.okhttp.AnthropicHttpClientBuilderCustomizer;
import org.springframework.ai.chat.client.advisor.api.Advisor;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.model.openai.autoconfigure.OpenAiChatProperties;
import org.springframework.ai.model.openai.autoconfigure.OpenAiCommonProperties;
import org.springframework.ai.model.openai.autoconfigure.OpenAiConnectionDetails;
import org.springframework.ai.openai.http.okhttp.OpenAiHttpClientBuilderCustomizer;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.embedding.observation.EmbeddingModelObservationConvention;
import org.springframework.ai.ollama.api.OllamaApi;
import org.springframework.ai.ollama.api.OllamaChatOptions;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.ai.ollama.api.OllamaEmbeddingOptions;
import org.springframework.ai.ollama.OllamaChatModel;
import org.springframework.ai.ollama.OllamaEmbeddingModel;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.BeanFactoryAware;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.restclient.RestClientCustomizer;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.env.Environment;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.util.ClassUtils;
import org.springframework.util.StringUtils;
import org.springframework.web.client.DefaultResponseErrorHandler;
import org.springframework.web.client.ResponseErrorHandler;
import org.springframework.web.client.RestClient;
import org.springframework.web.reactive.function.client.WebClient;

@Slf4j
@Configuration
@RequiredArgsConstructor
@AutoConfigureAfter(name = {
        "io.contexa.autoconfigure.core.advisor.CoreAdvisorAutoConfiguration",
        "org.springframework.ai.model.ollama.autoconfigure.OllamaChatAutoConfiguration",
        "org.springframework.ai.model.ollama.autoconfigure.OllamaEmbeddingAutoConfiguration",
        "org.springframework.ai.model.openai.autoconfigure.OpenAiChatAutoConfiguration",
        "org.springframework.ai.model.openai.autoconfigure.OpenAiEmbeddingAutoConfiguration",
        "org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration"
})
@AutoConfigureBefore(name = {
        "org.springframework.ai.model.chat.client.autoconfigure.ChatClientAutoConfiguration",
        "org.springframework.ai.vectorstore.pgvector.autoconfigure.PgVectorStoreAutoConfiguration"
})
@ConditionalOnProperty(prefix = "contexa.llm", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties({TieredLLMProperties.class, ContexaLlmSelectionProperties.class, ContexaLlmBindingProperties.class, SecurityPlaneProperties.class,
        ModelServerGateProperties.class})
public class CoreLLMTieredAutoConfiguration {

    public static final String DEFAULT_OLLAMA_CHAT_MODEL = "qwen3:8b";
    private static final String DEFAULT_OLLAMA_EMBEDDING_MODEL = "mxbai-embed-large";

    @Autowired
    private ContexaProperties contexaProperties;

    @Autowired
    private TieredLLMProperties tieredLLMProperties;

    @Autowired
    private ContexaLlmSelectionProperties contexaLlmSelectionProperties;

    @Autowired
    private SecurityPlaneProperties securityPlaneProperties;

    @Autowired
    private ObjectProvider<ObservationRegistry> observationRegistryProvider;

    /**
     * The application's RestClient builders, the ones Spring AI builds the application's RestClient-based model clients
     * with (Ollama; the OpenAI and Anthropic clients of Spring AI 2 are their SDKs' OkHttp clients, which carry
     * {@code ModelCallInterceptor} instead), send Contexa's model calls over Reactor Netty on Contexa's event loop, with the application's settings
     * ({@code spring.http.clients.*}): a call cut at its time limit closes its connection, which a blocking client (Apache
     * HttpClient, Jetty) does not. Every other request keeps the application's request factory as it is. It runs first, so a
     * customizer of the application's that sets a factory of its own keeps that factory; an application whose factory is
     * Reactor Netty's is left as it is. Spring Boot 4 keeps {@link RestClientCustomizer} in its RestClient module, which
     * an application without RestClient builders does not have, so the customizer stands in a configuration of its own
     * that only such an application loads (Spring Boot reference, "Class Conditions").
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.boot.restclient.RestClientCustomizer")
    public static class ModelCallTransportConfiguration {

        @Bean(name = "contexaModelCallTransportCustomizer")
        @Order(Ordered.HIGHEST_PRECEDENCE)
        public RestClientCustomizer contexaModelCallTransportCustomizer(
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider) {
            return builder -> {
                ClientHttpRequestFactoryBuilder<?> application =
                        requestFactoryBuilderProvider.getIfAvailable(ClientHttpRequestFactoryBuilder::detect);
                if (application instanceof ReactorClientHttpRequestFactoryBuilder) {
                    return;
                }
                HttpClientSettings settings =
                        requestFactorySettingsProvider.getIfAvailable(HttpClientSettings::defaults);
                builder.requestFactory(new ModelCallRequestFactory(application.build(settings),
                        ContexaReactorResources.onContexaLoops(ClientHttpRequestFactoryBuilder.reactor()).build(settings)));
            };
        }
    }

    @Bean(name = "contexaLlmRuntimeCatalog")
    @ConditionalOnMissingBean
    public LlmRuntimeCatalog llmRuntimeCatalog(
            ApplicationContext applicationContext,
            ContexaProperties contexaProperties,
            ContexaLlmBindingProperties contexaLlmBindingProperties) {
        return new SpringLlmRuntimeCatalog((ConfigurableApplicationContext) applicationContext,
                contexaProperties, contexaLlmBindingProperties);
    }

    /** Which model server a chat or embedding model calls. */
    @Bean(name = "contexaModelServerResolver")
    @ConditionalOnMissingBean
    public SpringModelServerResolver modelServerResolver(Environment environment) {
        return new SpringModelServerResolver(environment);
    }

    /**
     * One gate per model server that every chat and embedding call passes. A call waits at most until its event's
     * deadline, and without one at most the event budget.
     */
    @Bean(name = "contexaModelServerGates")
    @ConditionalOnMissingBean
    public ModelServerGates modelServerGates(SpringModelServerResolver contexaModelServerResolver,
                                             ModelServerGateProperties modelServerGateProperties) {
        return new ModelServerGates(contexaModelServerResolver, modelServerGateProperties,
                securityPlaneProperties.getAgent().getEventTimeoutMs());
    }

    @Bean(name = "contexaDynamicModelRegistry")
    @ConditionalOnMissingBean
    public DynamicModelRegistry dynamicModelRegistry(
            ApplicationContext applicationContext,
            TieredLLMProperties tieredLLMProperties,
            LlmRuntimeCatalog contexaLlmRuntimeCatalog,
            @Qualifier("contexaPrimaryChatModel") ObjectProvider<ChatModel> primaryChatModel) {
        DynamicModelRegistry registry = new DynamicModelRegistry(applicationContext, tieredLLMProperties,
                contexaLlmRuntimeCatalog);
        // A layer model named in application.yml with no runtime binding runs on a copy of the primary chat model.
        registry.setVariantBase(primaryChatModel::getIfAvailable);
        return registry;
    }

    /** No condition on the primary chat model: this bean is read before that one, and would never be registered. */
    @Bean(name = "contexaTieredLayerModelVerifier")
    @ConditionalOnMissingBean
    public TieredLayerModelVerifier tieredLayerModelVerifier(
            DynamicModelRegistry contexaDynamicModelRegistry,
            TieredLLMProperties tieredLLMProperties,
            @Qualifier("contexaPrimaryChatModel") ObjectProvider<ChatModel> primaryChatModel,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
        // OBSERVE and DISABLED run no layer: the start says nothing of layer models no request reaches
        return new TieredLayerModelVerifier(contexaDynamicModelRegistry, tieredLLMProperties,
                primaryChatModel::getIfAvailable, () -> {
                    SecurityZeroTrustProperties zeroTrust = securityZeroTrustProperties.getIfAvailable();
                    return zeroTrust == null || zeroTrust.allowsLlmAnalysis();
                });
    }

    @Bean(name = "contexaPrimaryChatModel", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaPrimaryChatModel")
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.chat", name = "mode", havingValue = "dynamic-priority", matchIfMissing = true)
    public ChatModel dynamicPriorityPrimaryChatModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog) {
        return contexaLlmRuntimeCatalog.resolvePrimaryChatModel(resolveChatPriority())
                .orElseThrow(() -> new IllegalStateException(
                        "No chat runtime binding could be resolved from the available Spring AI ChatModel beans. "
                                + "Configure contexa.llm.selection.chat.priority or provide a ready chat runtime binding."));
    }

    @Bean(name = "contexaPrimaryChatModel", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaPrimaryChatModel")
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.chat", name = "mode", havingValue = "spring-primary")
    public ChatModel springPrimaryChatModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog) {
        return contexaLlmRuntimeCatalog.resolveSpringPrimaryChatModel()
                .orElseThrow(() -> new IllegalStateException(
                        "No chat runtime binding is available for spring-primary selection. Register a Spring AI ChatModel bean first."));
    }

    @Bean(name = "contexaPrimaryChatModel", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaPrimaryChatModel")
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.chat", name = "mode", havingValue = "fixed")
    public ChatModel fixedPrimaryChatModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog) {
        String provider = resolveFixedChatProvider();
        return contexaLlmRuntimeCatalog.resolveProviderChatModel(provider)
                .orElseThrow(() -> new IllegalStateException(
                        "No chat runtime binding could be resolved for fixed provider '" + provider + "'. "
                                + "Configure exactly one contexa.llm.selection.chat.priority value and the matching Spring AI chat runtime."));
    }

    @Bean(name = "contexaDynamicModelSelectionStrategy")
    @ConditionalOnMissingBean(ModelSelectionStrategy.class)
    @ConditionalOnBean(name = "contexaPrimaryChatModel")
    public DynamicModelSelectionStrategy dynamicModelSelectionStrategy(
            DynamicModelRegistry contexaDynamicModelRegistry,
            TieredLLMProperties tieredLLMProperties,
            @Qualifier("contexaPrimaryChatModel") ChatModel contexaPrimaryChatModel) {
        return new DynamicModelSelectionStrategy(contexaDynamicModelRegistry, tieredLLMProperties, contexaPrimaryChatModel);
    }

    @Bean(name = "contexaChatClientBuilder", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaChatClientBuilder")
    @ConditionalOnBean(name = "contexaPrimaryChatModel")
    public ChatClient.Builder contexaPrimaryChatClientBuilder(
            @Qualifier("contexaPrimaryChatModel") ChatModel contexaPrimaryChatModel) {
        // Spring AI's entity conversion and streamed content read the first generation, where Claude puts its thinking.
        return ChatClient.builder(contexaPrimaryChatModel, observationRegistry(), null, null)
                .defaultAdvisors(ThinkingGenerationAdvisor.INSTANCE);
    }

    @Bean(name = "contexaPrimaryChatClient", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaPrimaryChatClient")
    @ConditionalOnBean(name = "contexaPrimaryChatModel")
    public ChatClient primaryChatClient(@Qualifier("contexaPrimaryChatModel") ChatModel contexaPrimaryChatModel, AdvisorRegistry contexaAdvisorRegistry) {
        ChatClient.Builder builder = ChatClient.builder(contexaPrimaryChatModel, observationRegistry(), null, null)
                .defaultAdvisors(ThinkingGenerationAdvisor.INSTANCE);
        List<Advisor> advisors = contexaAdvisorRegistry.getEnabled();
        if (!advisors.isEmpty()) {
            builder = builder.defaultAdvisors(advisors.toArray(new Advisor[0]));
        }
        return builder.build();
    }

    @Bean(name = "contexaStreamingHandler")
    @ConditionalOnMissingBean(StreamingHandler.class)
    public StreamingHandler streamingHandler(JsonStreamingProcessor contexaJsonStreamingProcessor) {
        return new DefaultStreamingHandler(tieredLLMProperties, contexaJsonStreamingProcessor);
    }

    @Bean(name = "contexaUnifiedLLMOrchestrator")
    @Primary
    @ConditionalOnMissingBean(UnifiedLLMOrchestrator.class)
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnBean(
            value = {ModelSelectionStrategy.class, StreamingHandler.class, AdvisorRegistry.class},
            name = "contexaPrimaryChatClient"
    )
    public UnifiedLLMOrchestrator unifiedLLMOrchestrator(
            ObjectProvider<ModelSelectionStrategy> modelSelectionStrategyProvider,
            StreamingHandler contexaStreamingHandler,
            AdvisorRegistry contexaAdvisorRegistry,
            @Qualifier("contexaPrimaryChatClient") ObjectProvider<ChatClient> primaryChatClientProvider,
            ObjectProvider<ModelServerGates> modelServerGates) {

        ModelSelectionStrategy modelSelectionStrategy = modelSelectionStrategyProvider.getIfAvailable();
        if (modelSelectionStrategy == null) {
            throw new IllegalStateException(missingChatRuntimeConfigurationMessage());
        }
        if (primaryChatClientProvider.getIfAvailable() == null) {
            throw new IllegalStateException(missingChatRuntimeConfigurationMessage());
        }

        UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(modelSelectionStrategy, contexaStreamingHandler,
                tieredLLMProperties, contexaAdvisorRegistry, securityPlaneProperties);
        orchestrator.setObservationRegistry(observationRegistry());
        orchestrator.setModelServerGates(modelServerGates.getIfAvailable());
        return orchestrator;
    }

    /** Wires optional LlmBudgetGuard into UnifiedLLMOrchestrator without altering its bean factory signature. */
    @Bean(name = "contexaUnifiedLlmOrchestratorBudgetBinding")
    public SmartInitializingSingleton unifiedLlmOrchestratorBudgetBinding(
            ObjectProvider<UnifiedLLMOrchestrator> orchestratorProvider,
            ObjectProvider<LlmBudgetGuard> budgetGuardProvider,
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustPropertiesProvider) {
        return () -> orchestratorProvider.ifAvailable(orchestrator -> {
            LlmBudgetGuard guard = budgetGuardProvider.getIfAvailable();
            orchestrator.setLlmBudgetGuard(guard);
            SecurityZeroTrustProperties props = zeroTrustPropertiesProvider.getIfAvailable();
            if (props != null && props.getAgent() != null && props.getAgent().getLlmBudget() != null) {
                SecurityZeroTrustProperties.LlmBudget cfg = props.getAgent().getLlmBudget();
                orchestrator.setLlmBudgetDefaults(cfg.getDefaultEstimatedTokensPerCall(),
                        cfg.getDefaultEstimatedMicroDollarsPerCall());
            }
        });
    }

    /** The application's observation registry, or none when it has no single one. */
    private ObservationRegistry observationRegistry() {
        return observationRegistryProvider != null
                ? observationRegistryProvider.getIfUnique(() -> ObservationRegistry.NOOP) : ObservationRegistry.NOOP;
    }

    @Bean(name = "contexaLlmClient")
    @ConditionalOnMissingBean(LLMClient.class)
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnBean(UnifiedLLMOrchestrator.class)
    public LLMClient llmClient(UnifiedLLMOrchestrator contexaUnifiedLLMOrchestrator) {
        return contexaUnifiedLLMOrchestrator;
    }

    @Bean(name = "contexaToolCapableLLMClient")
    @ConditionalOnMissingBean(ToolCapableLLMClient.class)
    @Conditional(AnyChatModelAvailableCondition.class)
    @ConditionalOnBean(UnifiedLLMOrchestrator.class)
    public ToolCapableLLMClient toolCapableLLMClient(UnifiedLLMOrchestrator contexaUnifiedLLMOrchestrator) {
        return contexaUnifiedLLMOrchestrator;
    }

    @Bean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"}, defaultCandidate = false)
    @ConditionalOnMissingBean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"})
    @Conditional(AnyEmbeddingModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.embedding", name = "mode", havingValue = "fixed", matchIfMissing = true)
    public EmbeddingModel fixedPrimaryEmbeddingModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog,
                                                     ObjectProvider<ModelServerGates> modelServerGates) {
        String provider = resolveFixedEmbeddingProvider();
        return contexaLlmRuntimeCatalog.resolvePrimaryEmbeddingModel(provider)
                .map(model -> gated(model, modelServerGates))
                .orElseThrow(() -> new IllegalStateException(
                        "No embedding runtime binding could be resolved for fixed provider '" + provider + "'. "
                                + "Configure exactly one contexa.llm.selection.embedding.priority value and the matching Spring AI embedding runtime."));
    }

    @Bean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"}, defaultCandidate = false)
    @ConditionalOnMissingBean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"})
    @Conditional(AnyEmbeddingModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.embedding", name = "mode", havingValue = "dynamic-priority")
    public EmbeddingModel dynamicPriorityPrimaryEmbeddingModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog) {
        throw new IllegalStateException(
                "Dynamic priority embedding selection is not supported because RAG vectors require a fixed provider and dimension. "
                        + "Configure contexa.llm.selection.embedding.mode=fixed and exactly one contexa.llm.selection.embedding.priority value.");
    }

    @Bean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"}, defaultCandidate = false)
    @ConditionalOnMissingBean(name = {"contexaPrimaryEmbeddingModel", "contexaEmbeddingModel"})
    @Conditional(AnyEmbeddingModelAvailableCondition.class)
    @ConditionalOnProperty(prefix = "contexa.llm.selection.embedding", name = "mode", havingValue = "spring-primary")
    public EmbeddingModel springPrimaryEmbeddingModel(LlmRuntimeCatalog contexaLlmRuntimeCatalog,
                                                      ObjectProvider<ModelServerGates> modelServerGates) {
        return contexaLlmRuntimeCatalog.resolveSpringPrimaryEmbeddingModel()
                .map(model -> gated(model, modelServerGates))
                .orElseThrow(() -> new IllegalStateException(
                        "No embedding runtime binding is available for spring-primary selection. Register a Spring AI EmbeddingModel bean first."));
    }

    @PostConstruct
    public void init() {
    }

    /** Contexa's vector store embeds through the gate of the embedding model's server. */
    private static EmbeddingModel gated(EmbeddingModel model, ObjectProvider<ModelServerGates> modelServerGates) {
        ModelServerGates gates = modelServerGates.getIfAvailable();
        return gates != null && !(model instanceof GatedEmbeddingModel) ? new GatedEmbeddingModel(model, gates) : model;
    }

    private String resolveChatPriority() {
        if (StringUtils.hasText(contexaLlmSelectionProperties.getChat().getPriority())) {
            return contexaLlmSelectionProperties.getChat().getPriority().trim();
        }
        return contexaProperties.getLlm().getChatModelPriority();
    }

    private String resolveEmbeddingPriority() {
        if (StringUtils.hasText(contexaLlmSelectionProperties.getEmbedding().getPriority())) {
            return contexaLlmSelectionProperties.getEmbedding().getPriority().trim();
        }
        return contexaProperties.getLlm().getEmbeddingModelPriority();
    }

    private String resolveFixedChatProvider() {
        List<String> providers = Arrays.stream(resolveChatPriority().split(","))
                .map(String::trim)
                .filter(StringUtils::hasText)
                .distinct()
                .toList();
        if (providers.size() != 1) {
            throw new IllegalStateException(
                    "Fixed chat runtime selection requires exactly one provider. "
                            + "Configure contexa.llm.selection.chat.priority=openai, anthropic, or ollama.");
        }
        return providers.get(0);
    }

    private String resolveFixedEmbeddingProvider() {
        List<String> providers = Arrays.stream(resolveEmbeddingPriority().split(","))
                .map(String::trim)
                .filter(StringUtils::hasText)
                .distinct()
                .toList();
        if (providers.size() != 1) {
            throw new IllegalStateException(
                    "Embedding runtime must be fixed to exactly one provider because pgvector storage is dimension-bound. "
                            + "Configure contexa.llm.selection.embedding.priority=openai or contexa.llm.selection.embedding.priority=ollama.");
        }
        return providers.get(0);
    }

    private String missingChatRuntimeConfigurationMessage() {
        return "No Spring AI ChatModel is configured for CONTEXA. "
                + "Add at least one Spring AI chat provider starter to your application dependencies "
                + "(for example org.springframework.ai:spring-ai-starter-model-openai, "
                + "org.springframework.ai:spring-ai-starter-model-anthropic, or "
                + "org.springframework.ai:spring-ai-starter-model-ollama), "
                + "then configure the matching provider under spring.ai.* "
                + "(for example spring.ai.openai.*, spring.ai.anthropic.*, or spring.ai.ollama.*). "
                + "If the dependency is already present, verify that the corresponding API key or base URL is actually set. "
                + "After a ChatModel bean is available, you may optionally control CONTEXA selection with "
                + "contexa.llm.selection.chat.* and contexa.llm.bindings.chat.*.";
    }

    /**
     * A model call of Contexa does not wait through the model client's retry for a server that cannot be reached: a
     * stopped model server ends the call in seconds instead of minutes. The retry settings themselves are not changed.
     * Spring AI's Ollama model and its default retry template retry with Spring Framework's RetryTemplate.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"org.springframework.core.retry.RetryTemplate", "org.springframework.ai.retry.RetryUtils"})
    public static class ModelCallRetryConfiguration {

        @Bean
        public static BeanPostProcessor contexaModelCallRetryListenerRegistrar() {
            return new ModelCallRetryListenerRegistrar();
        }
    }

    /**
     * The Anthropic SDK retries a call itself and sends it over OkHttp, which no RestClient customizer reaches.
     * Contexa's interceptor on its HTTP clients (the application's model, through Spring AI's auto-configuration, and
     * Contexa's instance of it) ends the SDK's retry for a model call of Contexa whose server cannot be reached, and
     * closes the connection of a call cut at Contexa's time limit; the application's own calls pass unchanged.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.ai.anthropic.http.okhttp.AnthropicHttpClientBuilderCustomizer")
    public static class AnthropicModelCallConfiguration {

        private static final int OKHTTP_MAX_IDLE_CONNECTIONS = 32;
        private static final Duration OKHTTP_KEEP_ALIVE_DURATION = Duration.ofMinutes(5);

        @Bean(name = "contexaAnthropicModelCallCustomizer")
        public AnthropicHttpClientBuilderCustomizer contexaAnthropicModelCallCustomizer() {
            return builder -> builder
                    .interceptor(ModelCallInterceptor.INSTANCE)
                    .maxIdleConnections(OKHTTP_MAX_IDLE_CONNECTIONS)
                    .keepAliveDuration(OKHTTP_KEEP_ALIVE_DURATION);
        }
    }

    /** The OpenAI SDK's HTTP clients, as {@link AnthropicModelCallConfiguration} does for Anthropic's. */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = "org.springframework.ai.openai.http.okhttp.OpenAiHttpClientBuilderCustomizer")
    public static class OpenAiModelCallConfiguration {

        private static final int OKHTTP_MAX_IDLE_CONNECTIONS = 32;
        private static final Duration OKHTTP_KEEP_ALIVE_DURATION = Duration.ofMinutes(5);

        @Bean(name = "contexaOpenAiModelCallCustomizer")
        public OpenAiHttpClientBuilderCustomizer contexaOpenAiModelCallCustomizer() {
            return builder -> builder
                    .interceptor(ModelCallInterceptor.INSTANCE)
                    .maxIdleConnections(OKHTTP_MAX_IDLE_CONNECTIONS)
                    .keepAliveDuration(OKHTTP_KEEP_ALIVE_DURATION);
        }
    }

    /**
     * Contexa's own OpenAI SDK clients for the OpenAI chat model Spring AI's auto-configuration builds, from the
     * same connection properties and the application's HTTP client customizers, so Contexa's calls on that model run on a
     * connection pool and dispatcher of their own, as Spring AI 1.1's model, built on the application's RestClient
     * builder, sent them over Contexa's connection.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(name = {"org.springframework.ai.model.openai.autoconfigure.OpenAiAutoConfigurationUtil",
            "org.springframework.ai.openai.setup.OpenAiSetup"})
    public static class OpenAiModelClientsConfiguration {

        @Bean(name = "contexaOpenAiModelClients")
        public OpenAiModelClients contexaOpenAiModelClients(ConfigurableListableBeanFactory beanFactory,
                                                            ObjectProvider<OpenAiConnectionDetails> connectionDetails,
                                                            ObjectProvider<OpenAiCommonProperties> commonProperties,
                                                            ObjectProvider<OpenAiChatProperties> chatProperties,
                                                            ObjectProvider<ObservationRegistry> observationRegistry,
                                                            ObjectProvider<MeterRegistry> meterRegistry,
                                                            ObjectProvider<OpenAiHttpClientBuilderCustomizer> customizers) {
            return new ContexaOpenAiModelClients(beanFactory, connectionDetails, commonProperties, chatProperties,
                    observationRegistry, meterRegistry, customizers);
        }
    }

    @Configuration
    @ConditionalOnClass(name = "org.springframework.ai.ollama.OllamaChatModel")
    public static class OllamaConfiguration implements DisposableBean, BeanFactoryAware {

        private ConnectionProvider modelCallConnections;
        private ReactorClientHttpConnector modelCallConnector;
        private ConfigurableListableBeanFactory beanFactory;

        @Override
        public void setBeanFactory(BeanFactory beanFactory) {
            this.beanFactory = beanFactory instanceof ConfigurableListableBeanFactory listable ? listable : null;
        }

        @Bean(name = "contexaOllamaChatApi", defaultCandidate = false)
        @ConditionalOnProperty(prefix = "contexa.llm.chat.ollama", name = "base-url")
        @ConditionalOnMissingBean(name = "contexaOllamaChatApi")
        public OllamaApi contexaOllamaChatApi(
                ObjectProvider<RestClient.Builder> restClientBuilderProvider,
                ObjectProvider<WebClient.Builder> webClientBuilderProvider,
                ObjectProvider<ResponseErrorHandler> responseErrorHandlerProvider,
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider,
                ContexaProperties contexaProperties) {

            return buildOllamaApi(
                    resolveChatOllamaBaseUrl(contexaProperties),
                    modelCallRestClient(restClientBuilderProvider, requestFactoryBuilderProvider, requestFactorySettingsProvider),
                    webClientBuilderProvider,
                    responseErrorHandlerProvider.getIfUnique(DefaultResponseErrorHandler::new)
            );
        }

        @Bean(name = "contexaOllamaChatModel", defaultCandidate = false)
        @ConditionalOnBean(name = "contexaOllamaChatApi")
        @ConditionalOnMissingBean(name = "contexaOllamaChatModel")
        public OllamaChatModel contexaOllamaChatModel(
                @Qualifier("contexaOllamaChatApi") OllamaApi ollamaApi,
                ContexaProperties contexaProperties,
                ObjectProvider<SpringModelServerResolver> modelServerResolver) {

            OllamaChatOptions.Builder builder = OllamaChatOptions.builder();
            if (StringUtils.hasText(contexaProperties.getLlm().getChat().getOllama().getModel())) {
                builder.model(contexaProperties.getLlm().getChat().getOllama().getModel().trim());
            } else {
                builder.model(DEFAULT_OLLAMA_CHAT_MODEL);
            }
            if (StringUtils.hasText(contexaProperties.getLlm().getChat().getOllama().getKeepAlive())) {
                builder.keepAlive(contexaProperties.getLlm().getChat().getOllama().getKeepAlive().trim());
            }
            OllamaChatOptions options = builder.build();
            OllamaChatModel model = OllamaChatModel.builder()
                    .ollamaApi(ollamaApi)
                    .options(options)
                    .build();
            modelServerResolver.ifAvailable(resolver -> resolver.register(model, "ollama",
                    resolveChatOllamaBaseUrl(contexaProperties), options.getModel()));
            return model;
        }

        @Bean(name = "contexaDedicatedEmbeddingOllamaApi", defaultCandidate = false)
        @ConditionalOnProperty(prefix = "contexa.llm.embedding.ollama", name = "dedicated-runtime-enabled", havingValue = "true")
        @ConditionalOnMissingBean(name = "contexaDedicatedEmbeddingOllamaApi")
        public OllamaApi contexaDedicatedEmbeddingOllamaApi(
                ObjectProvider<RestClient.Builder> restClientBuilderProvider,
                ObjectProvider<WebClient.Builder> webClientBuilderProvider,
                ObjectProvider<ResponseErrorHandler> responseErrorHandlerProvider,
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider,
                ContexaProperties contexaProperties) {

            String baseUrl = resolveDedicatedEmbeddingOllamaBaseUrl(contexaProperties);
            return buildOllamaApi(baseUrl,
                    modelCallRestClient(restClientBuilderProvider, requestFactoryBuilderProvider, requestFactorySettingsProvider),
                    webClientBuilderProvider, responseErrorHandlerProvider.getIfUnique(DefaultResponseErrorHandler::new));
        }

        @Bean(name = "contexaDedicatedOllamaEmbeddingModel", defaultCandidate = false)
        @ConditionalOnProperty(prefix = "contexa.llm.embedding.ollama", name = "dedicated-runtime-enabled", havingValue = "true")
        @ConditionalOnMissingBean(name = "contexaDedicatedOllamaEmbeddingModel")
        public OllamaEmbeddingModel contexaDedicatedOllamaEmbeddingModel(
                @Qualifier("contexaDedicatedEmbeddingOllamaApi") OllamaApi ollamaApi,
                ObjectProvider<ObservationRegistry> observationRegistry,
                ObjectProvider<EmbeddingModelObservationConvention> observationConvention,
                ContexaProperties contexaProperties,
                ObjectProvider<SpringModelServerResolver> modelServerResolver) {

            OllamaEmbeddingModel model = buildOllamaEmbeddingModel(ollamaApi, observationRegistry, observationConvention,
                    resolveEmbeddingModel(contexaProperties));
            modelServerResolver.ifAvailable(resolver -> resolver.register(model, "ollama",
                    resolveDedicatedEmbeddingOllamaBaseUrl(contexaProperties), resolveEmbeddingModel(contexaProperties)));
            return model;
        }

        /**
         * The embedding model on the chat model's server, for a setup that names no server of its own for embeddings: beside
         * the dedicated one it would be a second bean of the same model, on the server the embeddings were moved away from.
         */
        @Bean(name = "contexaSharedOllamaEmbeddingModel", defaultCandidate = false)
        @ConditionalOnBean(name = "contexaOllamaChatApi")
        @ConditionalOnMissingBean(name = {"contexaSharedOllamaEmbeddingModel", "contexaDedicatedOllamaEmbeddingModel"})
        public OllamaEmbeddingModel contexaSharedOllamaEmbeddingModel(
                @Qualifier("contexaOllamaChatApi") OllamaApi ollamaApi,
                ObjectProvider<ObservationRegistry> observationRegistry,
                ObjectProvider<EmbeddingModelObservationConvention> observationConvention,
                ContexaProperties contexaProperties,
                ObjectProvider<SpringModelServerResolver> modelServerResolver) {

            OllamaEmbeddingModel model = buildOllamaEmbeddingModel(ollamaApi, observationRegistry, observationConvention,
                    resolveEmbeddingModel(contexaProperties));
            modelServerResolver.ifAvailable(resolver -> resolver.register(model, "ollama",
                    resolveChatOllamaBaseUrl(contexaProperties), resolveEmbeddingModel(contexaProperties)));
            return model;
        }

        /**
         * The streams start from a copy of the application's WebClient builder ({@link ApplicationWebClientBuilder}) with the
         * connector Contexa's model calls need; the application's own builder is left as it is.
         */
        private OllamaApi buildOllamaApi(
                String baseUrl,
                RestClient.Builder restClientBuilder,
                ObjectProvider<WebClient.Builder> webClientBuilderProvider,
                ResponseErrorHandler responseErrorHandler
        ) {
            return OllamaApi.builder()
                    .baseUrl(baseUrl)
                    .restClientBuilder(restClientBuilder)
                    .webClientBuilder(ApplicationWebClientBuilder.of(beanFactory, webClientBuilderProvider)
                            .clientConnector(modelCallConnector()))
                    .responseErrorHandler(responseErrorHandler)
                    .build();
        }

        /**
         * Model calls stream for minutes: a response timeout of three minutes and a pool of 50 connections, for Contexa's calls only,
         * on Contexa's event loop. One for the model clients of the application, closed with it.
         */
        private synchronized ReactorClientHttpConnector modelCallConnector() {
            if (modelCallConnector == null) {
                modelCallConnections = ContexaReactorResources.connections("contexa-ai-pool", 50);
                modelCallConnector = new ReactorClientHttpConnector(ContexaReactorResources.onContexaLoops(
                        HttpClient.create(modelCallConnections).responseTimeout(Duration.ofMinutes(3))));
            }
            return modelCallConnector;
        }

        @Override
        public synchronized void destroy() {
            if (modelCallConnections != null) {
                modelCallConnections.dispose();
            }
        }

        /**
         * The builder of Contexa's model calls that wait for their answer: a copy of the application's (its interceptors, default
         * headers and the rest kept), with a Reactor Netty request factory on Contexa's event loop made from the application's
         * settings ({@code spring.http.clients.*}: timeouts, redirects, SSL bundle), the application's own Reactor Netty factory
         * builder with its customizers when it has one. The application's other clients (Apache HttpClient, Jetty) are not
         * used for model calls: a model call cut at its time limit must close its connection, which their blocking read ignores.
         */
        static RestClient.Builder modelCallRestClient(
                ObjectProvider<RestClient.Builder> restClientBuilderProvider,
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider) {
            RestClient.Builder application = restClientBuilderProvider.getIfUnique();
            if (application == null) {
                return defaultModelCallRestClient(requestFactoryBuilderProvider, requestFactorySettingsProvider);
            }
            ClientHttpRequestFactoryBuilder<?> requestFactories =
                    requestFactoryBuilderProvider.getIfUnique(ClientHttpRequestFactoryBuilder::detect);
            ClientHttpRequestFactoryBuilder<?> reactor = requestFactories instanceof ReactorClientHttpRequestFactoryBuilder
                    ? requestFactories : ClientHttpRequestFactoryBuilder.reactor();
            return application.clone().requestFactory(ContexaReactorResources.onContexaLoops(reactor)
                    .build(requestFactorySettingsProvider.getIfUnique(HttpClientSettings::defaults)));
        }

        /**
         * RestClient.builder() as an application without a unique Boot builder has it, using Spring's Reactor Netty
         * factory builder on Contexa's event loops while preserving the application's {@link HttpClientSettings}
         * ({@code spring.http.clients.*}: SSL bundle, redirects, connectTimeout, explicit readTimeout). When no
         * readTimeout is configured, defaults to 3 minutes instead of Spring 7's 10-second socket default so model
         * calls are governed by Contexa's own {@code providerCallTimeoutMs}.
         */
        private static RestClient.Builder defaultModelCallRestClient(
                ObjectProvider<ClientHttpRequestFactoryBuilder<?>> requestFactoryBuilderProvider,
                ObjectProvider<HttpClientSettings> requestFactorySettingsProvider) {
            if (!ClassUtils.isPresent("reactor.netty.http.client.HttpClient", RestClient.class.getClassLoader())) {
                return RestClient.builder();
            }
            ClientHttpRequestFactoryBuilder<?> requestFactories = requestFactoryBuilderProvider != null
                    ? requestFactoryBuilderProvider.getIfUnique(ClientHttpRequestFactoryBuilder::detect)
                    : ClientHttpRequestFactoryBuilder.detect();
            ClientHttpRequestFactoryBuilder<?> reactor = requestFactories instanceof ReactorClientHttpRequestFactoryBuilder
                    ? requestFactories : ClientHttpRequestFactoryBuilder.reactor();
            HttpClientSettings baseSettings = requestFactorySettingsProvider != null
                    ? requestFactorySettingsProvider.getIfUnique(HttpClientSettings::defaults)
                    : HttpClientSettings.defaults();
            HttpClientSettings effectiveSettings = baseSettings.readTimeout() != null
                    ? baseSettings : baseSettings.withReadTimeout(Duration.ofMinutes(3));
            return RestClient.builder()
                    .requestFactory(ContexaReactorResources.onContexaLoops(reactor).build(effectiveSettings));
        }

        private OllamaEmbeddingModel buildOllamaEmbeddingModel(
                OllamaApi ollamaApi,
                ObjectProvider<ObservationRegistry> observationRegistry,
                ObjectProvider<EmbeddingModelObservationConvention> observationConvention,
                String model
        ) {
            OllamaEmbeddingOptions options = OllamaEmbeddingOptions.builder()
                    .model(model)
                    .build();

           OllamaEmbeddingModel embeddingModel = OllamaEmbeddingModel.builder()
                    .ollamaApi(ollamaApi)
                    .options(options)
                    .observationRegistry(observationRegistry.getIfUnique(() -> ObservationRegistry.NOOP))
                    .build();

            observationConvention.ifAvailable(embeddingModel::setObservationConvention);
            return embeddingModel;
        }

        private String resolveChatOllamaBaseUrl(ContexaProperties contexaProperties) {
            String baseUrl = contexaProperties.getLlm().getChat().getOllama().getBaseUrl();
            if (!StringUtils.hasText(baseUrl)) {
                throw new IllegalStateException("contexa.llm.chat.ollama.base-url must be configured when Ollama chat runtime is enabled");
            }
            return baseUrl.trim();
        }

        private String resolveDedicatedEmbeddingOllamaBaseUrl(ContexaProperties contexaProperties) {
            ContexaProperties.Llm.Embedding.Ollama ollama = contexaProperties.getLlm().getEmbedding().getOllama();
            if (!ollama.isDedicatedRuntimeEnabled()) {
                throw new IllegalStateException("Dedicated embedding runtime requested without contexa.llm.embedding.ollama.dedicated-runtime-enabled=true");
            }
            if (!StringUtils.hasText(ollama.getBaseUrl())) {
                throw new IllegalStateException("contexa.llm.embedding.ollama.base-url must be configured when dedicated embedding runtime is enabled");
            }
            return ollama.getBaseUrl().trim();
        }

        private String resolveEmbeddingModel(ContexaProperties contexaProperties) {
            String configuredModel = contexaProperties.getLlm().getEmbedding().getOllama().getModel();
            if (StringUtils.hasText(configuredModel)) {
                return configuredModel.trim();
            }
            return DEFAULT_OLLAMA_EMBEDDING_MODEL;
        }
    }
}

