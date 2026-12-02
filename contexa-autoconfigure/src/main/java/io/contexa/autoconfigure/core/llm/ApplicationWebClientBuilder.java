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

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.AbstractBeanDefinition;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.webclient.WebClientCustomizer;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.http.client.reactive.ClientHttpConnector;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;
import org.springframework.web.reactive.function.client.WebClient;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

/**
 * The WebClient builder Contexa's model streams start from: a copy of the application's builder, with the application's
 * customizations, whose connector Contexa then replaces with its own (Contexa's event loop).
 * <p>
 * When the application's builder is Spring Boot's ({@code WebClientAutoConfiguration}: {@code WebClient.builder()} with
 * every {@link WebClientCustomizer} bean applied in their order), it is made here the same way, without Boot's customizer
 * that sets the application's {@link ClientHttpConnector} bean. That connector would be replaced anyway, and making it
 * creates it: Spring Boot 4.2 builds it on Reactor Netty's global resources at once, and Reactor Netty then starts every
 * thread of the JVM's global event loop ({@code reactor-http-nio-N}) for its name resolver, in an application that has
 * not made a call of its own. The customizations that reach the copy are the ones Boot's builder carries.
 * <p>
 * An application's own builder bean is copied as it is; without a builder bean the copy is a plain builder.
 */
final class ApplicationWebClientBuilder {

    private static final String BOOT_CUSTOMIZER = "org.springframework.boot.webclient.WebClientCustomizer";

    private static final String BOOT_CONFIGURATION = "org.springframework.boot.webclient.autoconfigure.WebClientAutoConfiguration";

    private ApplicationWebClientBuilder() {
    }

    /** The builder to start from; {@code beanFactory} may be absent (a configuration made outside a context). */
    static WebClient.Builder of(ConfigurableListableBeanFactory beanFactory, ObjectProvider<WebClient.Builder> builders) {
        if (beanFactory != null && ClassUtils.isPresent(BOOT_CUSTOMIZER, beanFactory.getBeanClassLoader())) {
            String[] names = beanFactory.getBeanNamesForType(WebClient.Builder.class);
            if (names.length == 1 && declaredBy(beanFactory, names[0], BOOT_CONFIGURATION)) {
                return BootCustomizers.applyTo(beanFactory, WebClient.builder());
            }
        }
        return builders.getIfAvailable(WebClient::builder).clone();
    }

    /** The class that declares the factory method of the bean, or null when the bean is not made by one. */
    static Class<?> factoryClass(ConfigurableListableBeanFactory beanFactory, String name) {
        BeanDefinition definition = beanFactory.getMergedBeanDefinition(name);
        if (definition.getFactoryMethodName() == null) {
            return null;
        }
        if (definition.getFactoryBeanName() != null) {
            Class<?> type = beanFactory.getType(definition.getFactoryBeanName());
            return type != null ? ClassUtils.getUserClass(type) : null;
        }
        return definition instanceof AbstractBeanDefinition bean && bean.hasBeanClass() ? bean.getBeanClass() : null;
    }

    private static boolean declaredBy(ConfigurableListableBeanFactory beanFactory, String name, String configuration) {
        Class<?> factory = factoryClass(beanFactory, name);
        return factory != null && configuration.equals(factory.getName());
    }

    /** Loaded only when Spring Boot's WebClient module is on the class path. */
    private static final class BootCustomizers {

        static WebClient.Builder applyTo(ConfigurableListableBeanFactory beanFactory, WebClient.Builder builder) {
            Map<Object, String> names = new IdentityHashMap<>();
            List<WebClientCustomizer> customizers = new ArrayList<>();
            for (String name : beanFactory.getBeanNamesForType(WebClientCustomizer.class)) {
                if (!setsBootsConnector(beanFactory, name)) {
                    WebClientCustomizer customizer = beanFactory.getBean(name, WebClientCustomizer.class);
                    names.put(customizer, name);
                    customizers.add(customizer);
                }
            }
            customizers.sort(AnnotationAwareOrderComparator.INSTANCE.withSourceProvider(
                    customizer -> orderSource(beanFactory, names.get(customizer), customizer)));
            customizers.forEach(customizer -> customizer.customize(builder));
            return builder;
        }

        /** Boot's customizer made from the application's connector bean: a factory method of its WebClient configuration that takes one. */
        private static boolean setsBootsConnector(ConfigurableListableBeanFactory beanFactory, String name) {
            Class<?> factory = factoryClass(beanFactory, name);
            if (factory == null || !BOOT_CONFIGURATION.equals(factory.getName())) {
                return false;
            }
            String method = beanFactory.getMergedBeanDefinition(name).getFactoryMethodName();
            return Arrays.stream(ReflectionUtils.getUniqueDeclaredMethods(factory))
                    .filter(candidate -> candidate.getName().equals(method))
                    .anyMatch(candidate -> Arrays.asList(candidate.getParameterTypes()).contains(ClientHttpConnector.class));
        }

        /** What Spring orders the beans of an ordered stream by: the factory method and the target type of each. */
        private static Object orderSource(ConfigurableListableBeanFactory beanFactory, String name, Object customizer) {
            if (name == null || !(beanFactory.getMergedBeanDefinition(name) instanceof RootBeanDefinition definition)) {
                return null;
            }
            List<Object> sources = new ArrayList<>(2);
            Method factoryMethod = definition.getResolvedFactoryMethod();
            if (factoryMethod != null) {
                sources.add(factoryMethod);
            }
            Class<?> targetType = definition.getTargetType();
            if (targetType != null && targetType != customizer.getClass()) {
                sources.add(targetType);
            }
            return sources.toArray();
        }
    }
}
