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
package io.contexa.autoconfigure.ai;

import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.Ordered;
import org.springframework.core.PriorityOrdered;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;

/**
 * Contexa reads the signed-in user from the {@link SecurityContextHolder}. An application may declare its own
 * {@link SecurityContextHolderStrategy} as a bean and nothing more: Spring Security's filters and method security keep the
 * user there then, the holder stays empty, and every protected call of a signed-in user looked like one nobody signed in
 * to. This makes the application's bean the strategy of the holder as well, as soon as the bean exists, so the two are one
 * place.
 * <p>
 * It follows Spring Security, which uses such a bean only when there is exactly one. A bean that writes to the holder
 * itself, such as the one Spring Security offers for tests, needs nothing and is left alone: as the holder's strategy it
 * would call itself. What the holder had before is put back when the application stops.
 */
public class HostSecurityContextHolderStrategy
        implements BeanPostProcessor, PriorityOrdered, SmartInitializingSingleton, DisposableBean {

    private final ConfigurableListableBeanFactory beanFactory;
    private SecurityContextHolderStrategy before;
    private SecurityContextHolderStrategy installed;

    public HostSecurityContextHolderStrategy(ConfigurableListableBeanFactory beanFactory) {
        this.beanFactory = beanFactory;
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (bean instanceof SecurityContextHolderStrategy strategy && isTheOnlyOne()) {
            install(strategy);
        }
        return bean;
    }

    /** The bean as the application gets it: another post-processor may have put a proxy in its place. */
    @Override
    public void afterSingletonsInstantiated() {
        if (isTheOnlyOne()) {
            install(beanFactory.getBean(SecurityContextHolderStrategy.class));
        }
    }

    @Override
    public synchronized void destroy() {
        if (installed != null && SecurityContextHolder.getContextHolderStrategy() == installed) {
            SecurityContextHolder.setContextHolderStrategy(before);
        }
        installed = null;
    }

    private boolean isTheOnlyOne() {
        return beanFactory.getBeanNamesForType(SecurityContextHolderStrategy.class, true, false).length == 1;
    }

    private synchronized void install(SecurityContextHolderStrategy strategy) {
        SecurityContextHolderStrategy current = SecurityContextHolder.getContextHolderStrategy();
        if (strategy == current || writesToTheHolder(strategy, current)) {
            return;
        }
        if (installed == null) {
            before = current;
        }
        SecurityContextHolder.setContextHolderStrategy(strategy);
        installed = strategy;
    }

    /** Whether what is set through the strategy arrives in the holder. The contexts this thread had are put back. */
    private static boolean writesToTheHolder(SecurityContextHolderStrategy strategy, SecurityContextHolderStrategy holder) {
        SecurityContext ofTheHolder = holder.getContext();
        try {
            SecurityContext ofTheStrategy = strategy.getContext();
            SecurityContext probe = holder.createEmptyContext();
            strategy.setContext(probe);
            boolean arrived = holder.getContext() == probe;
            putBack(strategy, ofTheStrategy);
            return arrived;
        } catch (RuntimeException unavailable) {
            // a strategy that needs a request, which the start has not: it keeps the context in a place of its own
            return false;
        } finally {
            putBack(holder, ofTheHolder);
        }
    }

    private static void putBack(SecurityContextHolderStrategy strategy, SecurityContext context) {
        if (context != null && context.getAuthentication() != null) {
            strategy.setContext(context);
        } else {
            strategy.clearContext();
        }
    }
}
