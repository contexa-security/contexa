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
package io.contexa.contexaiam.resource.service;

import io.contexa.contexaiam.resource.util.ProtectableMethods;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Answers whether the running code intercepts a method for {@code @Protectable}, by the identifier a METHOD policy targets it with.
 * A policy on a method that is not intercepted guards nothing. Every bean counts, a controller and a bean outside the packages the
 * console scans included, and no bean is made to answer.
 */
public class ProtectableMethodCatalog {

    private final ConfigurableListableBeanFactory beanFactory;
    private volatile BeanTypes beanTypes;

    public ProtectableMethodCatalog(ConfigurableListableBeanFactory beanFactory) {
        this.beanFactory = beanFactory;
    }

    /** Whether every bean definition is known. Until then a negative answer may only mean that a bean is not registered yet. */
    public boolean isReady() {
        return beanFactory.isConfigurationFrozen();
    }

    /**
     * Whether a call of this method passes the {@code @Protectable} advisor under exactly this identifier
     * ({@code package.DeclaringClass.method(SimpleType,SimpleType)}). A method without the annotation, one no bean has and a text
     * that names no method are not intercepted.
     */
    public boolean isIntercepted(@Nullable String methodIdentifier) {
        Class<?> declaringClass = declaringClassOf(methodIdentifier);
        return declaringClass != null && currentBeanTypes().stream().anyMatch(bean -> bean.interceptedMethods(declaringClass).stream()
                .anyMatch(method -> ProtectableMethods.identifierOf(method).equals(methodIdentifier)));
    }

    @Nullable
    private Class<?> declaringClassOf(@Nullable String methodIdentifier) {
        int parameters = methodIdentifier == null ? -1 : methodIdentifier.indexOf('(');
        int name = parameters < 0 ? -1 : methodIdentifier.lastIndexOf('.', parameters);
        if (name <= 0) {
            return null;
        }
        try {
            // looks the class up without initializing it
            return ClassUtils.forName(methodIdentifier.substring(0, name), beanFactory.getBeanClassLoader());
        } catch (ClassNotFoundException | LinkageError e) {
            return null;
        }
    }

    /** Read again when a lazy bean was made since, as only then its own class is known. */
    private List<BeanType> currentBeanTypes() {
        BeanTypes known = beanTypes;
        int singletons = beanFactory.getSingletonCount();
        if (known == null || known.singletons() != singletons) {
            known = new BeanTypes(singletons, readBeanTypes());
            beanTypes = known;
        }
        return known.types();
    }

    private List<BeanType> readBeanTypes() {
        Set<String> beanNames = new LinkedHashSet<>(Arrays.asList(beanFactory.getBeanDefinitionNames()));
        beanNames.addAll(Arrays.asList(beanFactory.getSingletonNames()));
        List<BeanType> types = new ArrayList<>();
        for (String beanName : beanNames) {
            try {
                BeanType type = beanTypeOf(beanName);
                if (type != null) {
                    types.add(type);
                }
            } catch (RuntimeException | LinkageError unresolvable) {
                // a bean whose class cannot be told is no bean a policy can name
            }
        }
        return types;
    }

    @Nullable
    private BeanType beanTypeOf(String beanName) {
        Class<?> type = beanFactory.getType(beanName, false);
        if (type == null) {
            return null;
        }
        if (!Proxy.isProxyClass(type)) {
            return new BeanType(ClassUtils.getUserClass(type), null);
        }
        Object proxy = beanFactory.getSingleton(beanName);
        return proxy != null && Proxy.isProxyClass(proxy.getClass())
                ? new BeanType(AopProxyUtils.ultimateTargetClass(proxy), AopProxyUtils.proxiedUserInterfaces(proxy))
                : null;
    }

    private record BeanTypes(int singletons, List<BeanType> types) {
    }

    /** The class of a bean, and the interfaces it is called through when its proxy is one of its interfaces only. */
    private record BeanType(Class<?> beanClass, @Nullable Class<?>[] proxiedInterfaces) {

        Set<Method> interceptedMethods(Class<?> declaringClass) {
            if (declaringClass.isAssignableFrom(beanClass)) {
                return proxiedInterfaces == null ? ProtectableMethods.of(beanClass)
                        : ProtectableMethods.of(beanClass, proxiedInterfaces);
            }
            // a bean declared by an interface or an abstract class that is not made yet: the named class may be its class
            boolean ownClassUnknown = Modifier.isAbstract(beanClass.getModifiers());
            return ownClassUnknown && beanClass.isAssignableFrom(declaringClass)
                    ? ProtectableMethods.of(declaringClass) : Set.of();
        }
    }
}
