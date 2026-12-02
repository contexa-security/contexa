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
import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.context.properties.source.ConfigurationPropertySources;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.type.AnnotatedTypeMetadata;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * An application with users of its own and no chain keeps Spring Boot's
 * default chain. Spring Boot's user named by the application's settings is such a user; the name Contexa gives Boot's user
 * so that Boot keeps it is not the application's.
 */
@DisplayName("The SANDBOX isolation chain counts the Boot user the application's settings name as an application user")
class SandboxIsolationConditionTest {

    private final SandboxIsolationAutoConfiguration.NoApplicationSecurityCondition condition =
            new SandboxIsolationAutoConfiguration.NoApplicationSecurityCondition();

    private ConditionOutcome outcome(StandardEnvironment environment) {
        ConditionContext context = mock(ConditionContext.class);
        when(context.getBeanFactory()).thenReturn(new DefaultListableBeanFactory());
        when(context.getEnvironment()).thenReturn(environment);
        return condition.getMatchOutcome(context, mock(AnnotatedTypeMetadata.class));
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

    @Test
    @DisplayName("An application whose settings name Boot's user gets no isolation chain")
    void anApplicationThatNamesBootsUserKeepsBootsChain() {
        StandardEnvironment environment = environment(
                new MapPropertySource("application", Map.of("spring.security.user.name", "ops")));

        assertThat(outcome(environment).isMatch()).isFalse();
    }

    @Test
    @DisplayName("A Boot user password set by an environment variable counts as an application user too")
    void aPasswordFromTheEnvironmentIsTheApplicationsToo() {
        StandardEnvironment environment = environment();
        environment.getPropertySources().addLast(new SystemEnvironmentPropertySource("environment",
                Map.of("SPRING_SECURITY_USER_PASSWORD", "secret")));

        assertThat(outcome(environment).isMatch()).isFalse();
    }

    @Test
    @DisplayName("Only the name Contexa gives Boot's user is no application user, so the isolation chain is put in place")
    void theNameContexaGivesBootsUserIsNotTheApplications() {
        StandardEnvironment environment = environment(new MapPropertySource(BootDefaultUserPropertySource.SOURCE_NAME,
                Map.of("spring.security.user.name", "user")));
        ConfigurationPropertySources.attach(environment);

        assertThat(outcome(environment).isMatch()).isTrue();
    }

    @Test
    @DisplayName("Without a chain, users or settings of its own, the application gets the isolation chain")
    void anApplicationWithoutSecurityOfItsOwnIsKeptApart() {
        assertThat(outcome(environment()).isMatch()).isTrue();
    }
}
