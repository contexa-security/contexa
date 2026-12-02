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

import io.contexa.contexacommon.operating.ContexaOperatingProfileException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.core.type.MethodMetadata;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;

import java.util.stream.Stream;
import java.util.Arrays;
import java.util.List;

/**
 * Reports an application in mode SANDBOX whose only Spring Security filter chains are the ones Spring Boot creates when no
 * SecurityFilterChain is declared. Contexa builds no main chain in SANDBOX: an application with neither a chain nor users of
 * its own gets Contexa's isolation chain in place of Spring Boot's default one ({@link SandboxIsolationAutoConfiguration}),
 * so what is reported here is an application with users of its own and no chain, which keeps Spring Boot's default
 * security: every request asks for a sign-in.
 */
@Slf4j
public class SandboxSecurityChainDiagnostics implements SmartInitializingSingleton {

    static final List<String> SPRING_BOOT_DEFAULT_CHAIN_SOURCES = List.of(
            "org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration",
            "org.springframework.boot.security.autoconfigure.actuate.web.servlet.ManagementWebSecurityAutoConfiguration");

    private final ConfigurableListableBeanFactory beanFactory;

    public SandboxSecurityChainDiagnostics(ConfigurableListableBeanFactory beanFactory) {
        this.beanFactory = beanFactory;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (onlySpringBootDefaultChains() && !applicationCanSignIn()) {
            throw new ContexaOperatingProfileException(
                    "SANDBOX keeps the application's sign-in, and this application has none: no SecurityFilterChain and no "
                            + "users of its own, so every request would ask for a sign-in that nobody can complete.",
                    "Declare the application's SecurityFilterChain or users, or use @EnableAISecurity(mode = SecurityMode.FULL) "
                            + "to let Contexa provide the sign-in.");
        }
        if (onlySpringBootDefaultChains()) {
            log.warn("[Contexa] SANDBOX mode: the application declares users of its own and no SecurityFilterChain, so Spring "
                    + "Boot's default security is active and every request requires authentication. Contexa builds no "
                    + "main chain in SANDBOX mode. Declare the application's own SecurityFilterChain (for example "
                    + "anyRequest().permitAll() to keep existing legacy access rules), or use "
                    + "@EnableAISecurity(mode = SecurityMode.FULL) to let Contexa provide the sign-in.");
        }
    }

    /** Users Spring Boot's default chain can sign in: anything of the application's own, Contexa's store is for its console. */
    boolean applicationCanSignIn() {
        return Stream.of(UserDetailsService.class, AuthenticationProvider.class, AuthenticationManager.class)
                .flatMap(type -> Arrays.stream(beanFactory.getBeanNamesForType(type, true, false)))
                .anyMatch(name -> !name.startsWith("contexa"));
    }

    boolean onlySpringBootDefaultChains() {
        // Contexa's own chains (the flow of its administrators, the isolation chain) are not the application's; their
        // bean names start with "contexa", as every bean of Contexa's does
        String[] chainNames = Arrays.stream(beanFactory.getBeanNamesForType(SecurityFilterChain.class, true, false))
                .filter(name -> !name.startsWith("contexa"))
                .toArray(String[]::new);
        return chainNames.length > 0 && Arrays.stream(chainNames).allMatch(this::isSpringBootDefaultChain);
    }

    private boolean isSpringBootDefaultChain(String beanName) {
        if (!beanFactory.containsBeanDefinition(beanName)) {
            return false;
        }
        BeanDefinition definition = beanFactory.getBeanDefinition(beanName);
        if (!(definition instanceof AnnotatedBeanDefinition annotated)) {
            return false;
        }
        MethodMetadata factoryMethod = annotated.getFactoryMethodMetadata();
        if (factoryMethod == null) {
            return false;
        }
        String declaringClass = factoryMethod.getDeclaringClassName();
        return SPRING_BOOT_DEFAULT_CHAIN_SOURCES.stream().anyMatch(declaringClass::startsWith);
    }
}
