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
package io.contexa.contexacore.std.llm.client;

import io.micrometer.observation.ObservationRegistry;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;
import org.springframework.ai.chat.observation.ChatModelObservationConvention;
import org.springframework.beans.factory.BeanFactory;

/**
 * The application's beans a chat model instance of Contexa is built with, as Spring AI's own auto-configuration builds
 * the application's model: its observation registry and convention, and the beans of a type a provider takes (its HTTP
 * client customizers). Spring AI 2's chat models hand none of them out, so Contexa takes them from the application
 * context; each is read when an instance is built. Without an application context there are none and a model gets the
 * builder's defaults. A model's tool calling manager is not among them: Spring AI 2 removed the models' own tool
 * execution, the builder method is deprecated for removal in 3.0, and the default manager a model builds resolves a
 * request's tool definitions from its options alone, as the application's default manager does.
 */
public record ProviderCollaborators(
        Supplier<ObservationRegistry> observationRegistry,
        Supplier<ChatModelObservationConvention> observationConvention,
        Function<Class<?>, List<?>> beansOfType) {

    /** No application context: every model gets the builder's defaults. */
    public static final ProviderCollaborators NONE =
            new ProviderCollaborators(() -> null, () -> null, type -> List.of());

    /**
     * The application's beans of the given context, read from it each time an instance is built; none without one. Whoever
     * makes a model instance passes the collaborators of its own context, so that a JVM with several application contexts
     * (a test framework's context cache among them) builds each context's instances with that context's beans.
     */
    public static ProviderCollaborators of(BeanFactory beanFactory) {
        if (beanFactory == null) {
            return NONE;
        }
        return new ProviderCollaborators(
                () -> beanFactory.getBeanProvider(ObservationRegistry.class).getIfUnique(() -> ObservationRegistry.NOOP),
                () -> beanFactory.getBeanProvider(ChatModelObservationConvention.class).getIfAvailable(),
                type -> beanFactory.getBeanProvider(type).orderedStream().toList());
    }

    /** The beans of the type in the application's order; none without an application context. */
    @SuppressWarnings("unchecked")
    public <T> List<T> beans(Class<T> type) {
        List<?> beans = beansOfType != null ? beansOfType.apply(type) : null;
        return beans != null ? (List<T>) beans : List.of();
    }
}
