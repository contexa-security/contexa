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

import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;

/**
 * The isolation chain of {@link SandboxIsolationAutoConfiguration} for a SANDBOX application that starts without Contexa
 * because Contexa's database or Redis cannot be reached at start (finding D-44 of the Seumstone rehearsal). Contexa asks
 * the application to declare spring-boot-starter-security, so without this chain Spring Boot's default chain would ask
 * every request of an application with neither a chain nor users of its own for a sign-in nobody of it can complete,
 * which Contexa promises such an application will not happen. Nothing else of Contexa is imported on that path:
 * {@code AiSecurityImportSelector} imports this class alone. It is a deferred import selector, so this class is read
 * after the application's own configuration and before the auto-configurations, and the condition sees the
 * application's own chains and users as the auto-configuration's condition does.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(SecurityFilterChain.class)
public class SandboxIsolationWithoutContexaConfiguration {

    @Bean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN)
    @Order(Ordered.LOWEST_PRECEDENCE)
    @Conditional(SandboxIsolationAutoConfiguration.NoApplicationSecurityCondition.class)
    public SecurityFilterChain contexaSandboxIsolationChain() {
        return new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE);
    }
}
