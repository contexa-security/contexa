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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * When the isolation chain is put in place: for an application without a chain, users or settings of its own, and for no
 * other. Spring Boot's user counts as the application's when the application's settings name it, and not when only
 * Contexa names it for Boot.
 */
@DisplayName("The SANDBOX isolation chain is put in place only for an application without security of its own")
class SandboxIsolationRegistrarTest {

    private static boolean isolated(DefaultListableBeanFactory beans, StandardEnvironment environment) {
        SandboxIsolationRegistrar registrar = new SandboxIsolationRegistrar();
        registrar.setEnvironment(environment);
        registrar.postProcessBeanFactory(beans);
        return beans.containsBeanDefinition(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
    }

    private static StandardEnvironment environment(MapPropertySource... sources) {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
        environment.getPropertySources().remove(StandardEnvironment.SYSTEM_PROPERTIES_PROPERTY_SOURCE_NAME);
        for (MapPropertySource source : sources) {
            environment.getPropertySources().addLast(source);
        }
        return environment;
    }

    private static DefaultListableBeanFactory beans(String name, Class<?> type) {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerBeanDefinition(name, new RootBeanDefinition(type));
        return beans;
    }

    @Test
    @DisplayName("An application whose settings name Boot's user gets no isolation chain")
    void anApplicationThatNamesBootsUserKeepsBootsChain() {
        StandardEnvironment environment = environment(
                new MapPropertySource("application", Map.of("spring.security.user.name", "ops")));

        assertThat(isolated(new DefaultListableBeanFactory(), environment)).isFalse();
    }

    @Test
    @DisplayName("A Boot user password set by an environment variable counts as an application user too")
    void aPasswordFromTheEnvironmentIsTheApplicationsToo() {
        StandardEnvironment environment = environment();
        environment.getPropertySources().addLast(new SystemEnvironmentPropertySource("environment",
                Map.of("SPRING_SECURITY_USER_PASSWORD", "secret")));

        assertThat(isolated(new DefaultListableBeanFactory(), environment)).isFalse();
    }

    @Test
    @DisplayName("Only the name Contexa gives Boot's user is no application user, so the isolation chain is put in place")
    void theNameContexaGivesBootsUserIsNotTheApplications() {
        StandardEnvironment environment = environment(new MapPropertySource(BootDefaultUserPropertySource.SOURCE_NAME,
                Map.of("spring.security.user.name", "user")));
        ConfigurationPropertySources.attach(environment);

        assertThat(isolated(new DefaultListableBeanFactory(), environment)).isTrue();
    }

    @Test
    @DisplayName("Without a chain, users or settings of its own, the application gets the isolation chain")
    void anApplicationWithoutSecurityOfItsOwnIsKeptApart() {
        assertThat(isolated(new DefaultListableBeanFactory(), environment())).isTrue();
    }

    @Test
    @DisplayName("A chain or a user store of the application's own keeps the isolation chain away, Contexa's beans do not")
    void beansOfTheApplicationsOwnKeepItAway() {
        assertThat(isolated(beans("companyChain", SecurityFilterChain.class), environment())).isFalse();
        assertThat(isolated(beans("companyUsers", UserDetailsService.class), environment())).isFalse();
        assertThat(isolated(beans("contexaAdminChain", SecurityFilterChain.class), environment())).isTrue();
        assertThat(isolated(beans("contexaUsers", UserDetailsService.class), environment())).isTrue();
    }
}
