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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.client.autoconfigure.HttpClientAutoConfiguration;
import org.springframework.boot.http.client.autoconfigure.reactive.ReactiveHttpClientAutoConfiguration;
import org.springframework.boot.test.context.assertj.AssertableApplicationContext;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.boot.webclient.autoconfigure.WebClientAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.client.reactive.ClientHttpConnector;
import org.springframework.web.reactive.function.client.WebClient;

import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The builder Contexa's model streams start from (ContexaModelCallThreadsTest measures the threads of the same choice in a
 * JVM of its own). The tests never take Boot's own builder bean: making it makes the application's connector, whose global
 * event loop would then run in this test JVM for good.
 */
class ApplicationWebClientBuilderTest {

    private final ApplicationContextRunner boot = new ApplicationContextRunner().withConfiguration(AutoConfigurations.of(
            HttpClientAutoConfiguration.class, ReactiveHttpClientAutoConfiguration.class, WebClientAutoConfiguration.class));

    @Test
    @DisplayName("Boot's builder: the copy carries the application's customizers and the application's connector is not made")
    void bootsBuilderIsMadeWithoutTheApplicationsConnector() {
        boot.withUserConfiguration(HeaderCustomizers.class).run(context -> {
            ConfigurableListableBeanFactory beanFactory = beanFactory(context);
            String[] connectors = beanFactory.getBeanNamesForType(ClientHttpConnector.class);
            assertThat(connectors).as("the application has a connector bean").isNotEmpty();

            WebClient.Builder copy = ApplicationWebClientBuilder.of(beanFactory, context.getBeanProvider(WebClient.Builder.class));

            assertThat(header(copy, "X-Application")).isEqualTo("second");
            for (String connector : connectors) {
                assertThat(beanFactory.containsSingleton(connector)).as("connector bean " + connector + " made").isFalse();
            }
        });
    }

    @Test
    @DisplayName("Boot's builder: the customizers are applied in their order, as Boot applies them")
    void theCustomizersAreAppliedInTheirOrder() {
        boot.withUserConfiguration(HeaderCustomizers.class).run(context -> {
            WebClient.Builder copy = ApplicationWebClientBuilder.of(beanFactory(context), context.getBeanProvider(WebClient.Builder.class));

            assertThat(header(copy, "X-Order")).isEqualTo("2");
        });
    }

    @Test
    @DisplayName("An application's own builder bean is copied as it is")
    void anApplicationsOwnBuilderIsCopied() {
        boot.withUserConfiguration(OwnBuilder.class).run(context -> {
            WebClient.Builder own = context.getBean(WebClient.Builder.class);

            WebClient.Builder copy = ApplicationWebClientBuilder.of(beanFactory(context), context.getBeanProvider(WebClient.Builder.class));

            assertThat(copy).isNotSameAs(own);
            assertThat(header(copy, "X-Own")).isEqualTo("yes");
        });
    }

    @Test
    @DisplayName("Without a builder bean, or without a bean factory, the copy is a plain builder")
    void withoutABuilderBeanTheCopyIsPlain() {
        new ApplicationContextRunner().run(context -> {
            WebClient.Builder copy = ApplicationWebClientBuilder.of(beanFactory(context), context.getBeanProvider(WebClient.Builder.class));
            assertThat(header(copy, "X-Application")).isNull();

            WebClient.Builder unbound = ApplicationWebClientBuilder.of(null, context.getBeanProvider(WebClient.Builder.class));
            assertThat(header(unbound, "X-Application")).isNull();
        });
    }

    private static ConfigurableListableBeanFactory beanFactory(AssertableApplicationContext context) {
        return context.getSourceApplicationContext().getBeanFactory();
    }

    private static String header(WebClient.Builder builder, String name) {
        AtomicReference<String> value = new AtomicReference<>();
        builder.defaultHeaders(headers -> value.set(headers.getFirst(name)));
        return value.get();
    }

    /** Declared out of order on purpose: the later order must be applied last. */
    @Configuration(proxyBeanMethods = false)
    static class HeaderCustomizers {

        @Bean
        @Order(2)
        WebClientCustomizer secondCustomizer() {
            return builder -> builder.defaultHeaders(headers -> {
                headers.set("X-Order", "2");
                headers.set("X-Application", "second");
            });
        }

        @Bean
        @Order(1)
        WebClientCustomizer firstCustomizer() {
            return builder -> builder.defaultHeaders(headers -> {
                headers.set("X-Order", "1");
                headers.set("X-Application", "first");
            });
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class OwnBuilder {

        @Bean
        WebClient.Builder ownWebClientBuilder() {
            return WebClient.builder().defaultHeader("X-Own", "yes");
        }
    }
}
