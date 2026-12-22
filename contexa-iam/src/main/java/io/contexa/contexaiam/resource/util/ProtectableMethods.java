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
package io.contexa.contexaiam.resource.util;

import io.contexa.contexacommon.annotation.Protectable;
import org.springframework.aop.Pointcut;
import org.springframework.aop.support.AopUtils;
import org.springframework.aop.support.Pointcuts;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.util.ClassUtils;
import org.springframework.util.ReflectionUtils;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * The methods of a bean the {@code @Protectable} advisor intercepts, and the identifier a policy targets each by. The list of
 * the console and the check of a policy's target both ask here, so that neither names a method in another way than the
 * enforcement does.
 */
public final class ProtectableMethods {

    /** The pointcut of the advisor: the annotation on the method or on its class, its superclasses and interfaces included. */
    private static final Pointcut PROTECTED = Pointcuts.union(
            new AnnotationMatchingPointcut(null, Protectable.class, true),
            new AnnotationMatchingPointcut(Protectable.class, true));

    private ProtectableMethods() {
    }

    /**
     * The intercepted methods of a bean behind a class proxy, as the class runs them: an inherited method is the one its
     * superclass declares, an overridden one the override. A private, static or final method is never intercepted.
     */
    public static Set<Method> of(Class<?> beanClass) {
        Class<?> userClass = ClassUtils.getUserClass(beanClass);
        Set<Method> intercepted = new LinkedHashSet<>();
        if (!PROTECTED.getClassFilter().matches(userClass)) {
            return intercepted;
        }
        for (Method method : ReflectionUtils.getUniqueDeclaredMethods(userClass)) {
            Method specific = AopUtils.getMostSpecificMethod(method, userClass);
            int modifiers = specific.getModifiers();
            if (!Modifier.isPrivate(modifiers) && !Modifier.isStatic(modifiers) && !Modifier.isFinal(modifiers)
                    && isProtected(specific, specific, userClass)) {
                intercepted.add(specific);
            }
        }
        return intercepted;
    }

    /** The intercepted methods of a bean behind a proxy of its interfaces: only what the interfaces declare is called through it. */
    public static Set<Method> of(Class<?> targetClass, Class<?>[] proxiedInterfaces) {
        Class<?> userClass = ClassUtils.getUserClass(targetClass);
        Set<Method> intercepted = new LinkedHashSet<>();
        if (!PROTECTED.getClassFilter().matches(userClass)) {
            return intercepted;
        }
        for (Class<?> proxiedInterface : proxiedInterfaces) {
            for (Method method : proxiedInterface.getMethods()) {
                Method specific = AopUtils.getMostSpecificMethod(method, userClass);
                if (!Modifier.isStatic(method.getModifiers()) && isProtected(method, specific, userClass)) {
                    intercepted.add(specific);
                }
            }
        }
        return intercepted;
    }

    /** The identifier the enforcement looks the policies of a method up by: declaring class, name and simple parameter types. */
    public static String identifierOf(Method method) {
        String params = Arrays.stream(method.getParameterTypes())
                .map(Class::getSimpleName).collect(Collectors.joining(","));
        return String.format("%s.%s(%s)", method.getDeclaringClass().getName(), method.getName(), params);
    }

    private static boolean isProtected(Method invoked, Method specific, Class<?> userClass) {
        return specific.getDeclaringClass() != Object.class
                && PROTECTED.getMethodMatcher().matches(invoked, userClass);
    }
}
