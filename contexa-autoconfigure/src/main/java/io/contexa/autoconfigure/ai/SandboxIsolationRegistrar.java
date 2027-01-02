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

import io.contexa.autoconfigure.compat.BootDefaultUserPropertySource;
import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.beans.factory.support.AbstractBeanDefinition;
import org.springframework.beans.factory.support.BeanDefinitionRegistry;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.context.EnvironmentAware;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Environment;
import org.springframework.core.env.PropertySource;
import org.springframework.core.type.MethodMetadata;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/**
 * Puts the isolation chain in place of Spring Boot's default chains, once every bean definition of the application is
 * there. An application's security may come from anywhere: a chain it declares, a chain Spring Boot builds from its
 * settings ({@code spring.security.oauth2.resourceserver}, {@code spring.security.oauth2.client}, SAML, an authorization
 * server), or a chain of a library's auto-configuration. Auto-configurations are read in the order of their names unless
 * they ask for another, so a condition on one of them sees only those read before it: a chain registered there replaced
 * the application's own sign-in, or stood in front of it and failed the start. Here the order no longer matters.
 *
 * <p>The application is without security of its own when every chain that is not Contexa's is one of Spring Boot's
 * defaults, and the only user is the one Spring Boot makes with a password of its own. In every other case nothing is
 * touched.</p>
 */
class SandboxIsolationRegistrar implements BeanFactoryPostProcessor, EnvironmentAware, Ordered {

    private static final List<Class<?>> USERS = List.of(UserDetailsService.class, AuthenticationProvider.class,
            AuthenticationManager.class);
    private static final List<String> BOOT_USER = List.of("spring.security.user.name", "spring.security.user.password");
    private static final List<String> BOOT_USER_SOURCES = List.of(
            "org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration");

    private Environment environment;

    @Override
    public void setEnvironment(Environment environment) {
        this.environment = environment;
    }

    /** Ahead of the post-processors that read the definitions, so that they read the ones that stay. */
    @Override
    public int getOrder() {
        return HIGHEST_PRECEDENCE;
    }

    /** Called once every registrar has run, whatever its order, so a chain any of them registers is seen. */
    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
        if (!(beanFactory instanceof BeanDefinitionRegistry registry)
                || registry.containsBeanDefinition(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN)) {
            return;
        }
        List<String> chains = beansOfTheApplication(beanFactory, SecurityFilterChain.class).toList();
        if (!chains.stream().allMatch(chain -> SandboxSecurityChainDiagnostics.isSpringBootDefaultChain(beanFactory, chain))
                || hasUsersOfItsOwn(beanFactory)) {
            return;
        }
        chains.forEach(registry::removeBeanDefinition);
        RootBeanDefinition isolation = new RootBeanDefinition(SecurityFilterChain.class,
                () -> new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE));
        isolation.setAttribute(AbstractBeanDefinition.ORDER_ATTRIBUTE, LOWEST_PRECEDENCE);
        isolation.setResourceDescription(SandboxIsolationRegistrar.class.getName());
        registry.registerBeanDefinition(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN, isolation);
    }

    /**
     * Users of the application's own: its beans (a user store, a provider, a manager), or Spring Boot's user named by the
     * application's own settings. Spring Boot's user with neither, whose password Boot makes anew at each start, is not
     * taken for the application's way of signing in.
     */
    private boolean hasUsersOfItsOwn(ConfigurableListableBeanFactory beanFactory) {
        return bootUserNamedByTheApplication(environment) != null || USERS.stream()
                .flatMap(type -> beansOfTheApplication(beanFactory, type))
                .anyMatch(name -> !isDeclaredIn(beanFactory, name, BOOT_USER_SOURCES));
    }

    /** Every bean of Contexa's has a name that starts with "contexa". */
    private static Stream<String> beansOfTheApplication(ConfigurableListableBeanFactory beanFactory, Class<?> type) {
        return Arrays.stream(beanFactory.getBeanNamesForType(type, true, false))
                .filter(name -> !name.startsWith("contexa"));
    }

    /** Whether a factory method of one of the classes, or of a class nested in one, declares the bean. */
    static boolean isDeclaredIn(ConfigurableListableBeanFactory beanFactory, String beanName, List<String> classes) {
        if (!beanFactory.containsBeanDefinition(beanName)) {
            return false;
        }
        BeanDefinition definition = beanFactory.getBeanDefinition(beanName);
        MethodMetadata factoryMethod = definition instanceof AnnotatedBeanDefinition annotated
                ? annotated.getFactoryMethodMetadata() : null;
        return factoryMethod != null && classes.stream().anyMatch(factoryMethod.getDeclaringClassName()::startsWith);
    }

    /** The setting that names Spring Boot's user, past the source that names it for Contexa. */
    @Nullable
    static String bootUserNamedByTheApplication(@Nullable Environment environment) {
        if (!(environment instanceof ConfigurableEnvironment configurable)) {
            return null;
        }
        for (PropertySource<?> source : configurable.getPropertySources()) {
            if (BootDefaultUserPropertySource.SOURCE_NAME.equals(source.getName())
                    || ConfigurationPropertySources.isAttachedConfigurationPropertySource(source)) {
                continue;
            }
            for (String key : BOOT_USER) {
                if (source.containsProperty(key)) {
                    return key;
                }
            }
        }
        return null;
    }
}
