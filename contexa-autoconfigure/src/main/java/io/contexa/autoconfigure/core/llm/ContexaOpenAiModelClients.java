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

import com.openai.client.OpenAIClient;
import com.openai.client.OpenAIClientAsync;
import io.contexa.contexacore.std.llm.client.provider.OpenAiModelClients;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.observation.ObservationRegistry;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.WeakHashMap;
import org.springframework.ai.model.openai.autoconfigure.OpenAiAutoConfigurationUtil;
import org.springframework.ai.model.openai.autoconfigure.OpenAiChatAutoConfiguration;
import org.springframework.ai.model.openai.autoconfigure.OpenAiChatProperties;
import org.springframework.ai.model.openai.autoconfigure.OpenAiCommonProperties;
import org.springframework.ai.model.openai.autoconfigure.OpenAiConnectionDetails;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.http.okhttp.OpenAiHttpClientBuilderCustomizer;
import org.springframework.ai.openai.setup.OpenAiSetup;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;

/**
 * Contexa's own OpenAI SDK clients for the OpenAI chat model Spring AI's auto-configuration builds: Spring AI 2
 * builds that model's clients from its connection properties ({@code spring.ai.openai.*}, the chat model's own before
 * the common ones) and keeps them out of the model's options, so Contexa resolves the same properties the same way
 * ({@link OpenAiAutoConfigurationUtil#resolveCommonProperties}) and builds clients of its own with them and the
 * application's HTTP client customizers ({@link OpenAiSetup}), on a connection pool and dispatcher of Contexa's own. Since
 * Spring AI 2.1 the auto-configuration takes the base URL and API key from the {@link OpenAiConnectionDetails} bean (the
 * common properties unless the application declares one of its own), and so does Contexa. Only the model that bean
 * method built gets them; a model the application built itself is not known here. Each model gets its clients once.
 */
public final class ContexaOpenAiModelClients implements OpenAiModelClients {

    /** The bean method of Spring AI's OpenAI chat model auto-configuration. */
    static final String SPRING_AI_CHAT_MODEL_METHOD = "openAiChatModel";

    /**
     * How often these clients retry a request again. Contexa retries a failed provider call itself (with its own limit and
     * waits); a retry of the client beneath it multiplied what a failing provider received for one call by the client's
     * tries, which the model of Spring AI 1.1 did not. The application's own model keeps the retries it set.
     */
    static final int OWN_CLIENT_MAX_RETRIES = 0;

    private final ConfigurableListableBeanFactory beanFactory;
    private final ObjectProvider<OpenAiConnectionDetails> connectionDetails;
    private final ObjectProvider<OpenAiCommonProperties> commonProperties;
    private final ObjectProvider<OpenAiChatProperties> chatProperties;
    private final ObjectProvider<ObservationRegistry> observationRegistry;
    private final ObjectProvider<MeterRegistry> meterRegistry;
    private final ObjectProvider<OpenAiHttpClientBuilderCustomizer> customizers;
    private final Map<OpenAiChatModel, Clients> made = Collections.synchronizedMap(new WeakHashMap<>());

    public ContexaOpenAiModelClients(ConfigurableListableBeanFactory beanFactory,
                                     ObjectProvider<OpenAiConnectionDetails> connectionDetails,
                                     ObjectProvider<OpenAiCommonProperties> commonProperties,
                                     ObjectProvider<OpenAiChatProperties> chatProperties,
                                     ObjectProvider<ObservationRegistry> observationRegistry,
                                     ObjectProvider<MeterRegistry> meterRegistry,
                                     ObjectProvider<OpenAiHttpClientBuilderCustomizer> customizers) {
        this.beanFactory = beanFactory;
        this.connectionDetails = connectionDetails;
        this.commonProperties = commonProperties;
        this.chatProperties = chatProperties;
        this.observationRegistry = observationRegistry;
        this.meterRegistry = meterRegistry;
        this.customizers = customizers;
    }

    @Override
    public Optional<Clients> clientsFor(OpenAiChatModel model) {
        if (model == null || !builtBySpringAi(model)) {
            return Optional.empty();
        }
        OpenAiCommonProperties common = commonProperties.getIfAvailable();
        OpenAiChatProperties chat = chatProperties.getIfAvailable();
        if (common == null || chat == null) {
            return Optional.empty();
        }
        return Optional.of(made.computeIfAbsent(model, ignored -> clients(common, chat)));
    }

    /** The clients as Spring AI's auto-configuration builds them, the same properties resolved the same way. */
    private Clients clients(OpenAiCommonProperties common, OpenAiChatProperties chat) {
        OpenAiConnectionDetails connection = connectionDetails.getIfAvailable();
        OpenAiAutoConfigurationUtil.ResolvedConnectionProperties resolved = connection != null
                ? OpenAiAutoConfigurationUtil.resolveCommonProperties(connection, common, chat)
                : OpenAiAutoConfigurationUtil.resolveCommonProperties(common, chat);
        MeterRegistry meters = resolved.isConnectionPoolMetricsEnabled() ? meterRegistry.getIfAvailable() : null;
        List<OpenAiHttpClientBuilderCustomizer> applied = customizers.orderedStream().toList();
        ObservationRegistry observations = observationRegistry.getIfUnique(() -> ObservationRegistry.NOOP);
        OpenAIClient sync = OpenAiSetup.setupSyncClient(resolved.getBaseUrl(), resolved.getApiKey(),
                resolved.getCredential(), resolved.getMicrosoftDeploymentName(),
                resolved.getMicrosoftFoundryServiceVersion(), resolved.getOrganizationId(), resolved.isMicrosoftFoundry(),
                resolved.isGitHubModels(), resolved.getModel(), resolved.getTimeout(), OWN_CLIENT_MAX_RETRIES,
                resolved.getProxy(), resolved.getCustomHeaders(), observations, meters, applied);
        OpenAIClientAsync async = OpenAiSetup.setupAsyncClient(resolved.getBaseUrl(), resolved.getApiKey(),
                resolved.getCredential(), resolved.getMicrosoftDeploymentName(),
                resolved.getMicrosoftFoundryServiceVersion(), resolved.getOrganizationId(), resolved.isMicrosoftFoundry(),
                resolved.isGitHubModels(), resolved.getModel(), resolved.getTimeout(), OWN_CLIENT_MAX_RETRIES,
                resolved.getProxy(), resolved.getCustomHeaders(), observations, meters, applied);
        return new Clients(sync, async);
    }

    /** Whether the model is the bean Spring AI's OpenAI chat model auto-configuration built. */
    private boolean builtBySpringAi(OpenAiChatModel model) {
        for (String name : beanFactory.getBeanNamesForType(OpenAiChatModel.class, false, false)) {
            if (!beanFactory.containsBeanDefinition(name)) {
                continue;
            }
            BeanDefinition definition = beanFactory.getMergedBeanDefinition(name);
            String factoryBean = definition.getFactoryBeanName();
            if (!SPRING_AI_CHAT_MODEL_METHOD.equals(definition.getFactoryMethodName()) || factoryBean == null) {
                continue;
            }
            Class<?> factoryType = beanFactory.getType(factoryBean, false);
            if (factoryType != null && OpenAiChatAutoConfiguration.class.isAssignableFrom(factoryType)
                    && beanFactory.getBean(name) == model) {
                return true;
            }
        }
        return false;
    }
}
