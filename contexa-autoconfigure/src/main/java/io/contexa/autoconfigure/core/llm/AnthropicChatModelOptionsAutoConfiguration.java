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

import io.contexa.autoconfigure.properties.AnthropicModelCapabilitiesProperties;
import io.contexa.contexacore.std.llm.client.AnthropicThinkingRules;
import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import org.springframework.beans.BeansException;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.EnvironmentAware;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;

/**
 * The Anthropic chat model options for the Claude models Contexa runs. Its post-processors take nothing and read the
 * environment through EnvironmentAware: a post-processor bean method that takes a bean by type makes Spring create
 * FactoryBeans and what they need while post-processors are being registered, and those beans then miss the
 * post-processors (the chat model among them). The default options of the chat models are set on Contexa's own
 * instances ({@link ContexaChatModelCopies}), not on the application's beans.
 */
@AutoConfiguration(beforeName = "org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration")
@ConditionalOnClass(name = "org.springframework.ai.anthropic.AnthropicChatModel")
public class AnthropicChatModelOptionsAutoConfiguration {

    @Bean(name = "contexaAnthropicModelCapabilitiesEnvironmentBridge")
    public static CapabilitiesBridge anthropicModelCapabilitiesEnvironmentBridge() {
        return new CapabilitiesBridge();
    }

    /** The start refuses the Anthropic thinking settings a layer model contradicts or Contexa does not send. */
    @Bean(name = "contexaAnthropicThinkingSettingsVerifier")
    public static AnthropicThinkingSettingsVerifier anthropicThinkingSettingsVerifier() {
        return new AnthropicThinkingSettingsVerifier();
    }

    static AnthropicModelCapabilitiesProperties capabilities(Environment environment) {
        return Binder.get(environment)
                .bind(AnthropicModelCapabilitiesProperties.PREFIX, Bindable.of(AnthropicModelCapabilitiesProperties.class))
                .orElseGet(AnthropicModelCapabilitiesProperties::new);
    }

    /**
     * Hands the thinking capability table to the options factory. No Anthropic request carries a sampling value whatever
     * anthropic-version header the application sets: Spring AI 2.1 discards every one, and Contexa's options leave them
     * out for every Claude model ({@link ProviderAwareChatOptionsFactory}).
     */
    public static final class CapabilitiesBridge implements BeanFactoryPostProcessor, EnvironmentAware {

        private Environment environment;

        @Override
        public void setEnvironment(Environment environment) {
            this.environment = environment;
        }

        @Override
        public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) throws BeansException {
            if (environment != null) {
                AnthropicModelCapabilitiesProperties capabilities = capabilities(environment);
                AnthropicThinkingRules.configureCapabilities(capabilities.getThinking());
            }
        }
    }
}
