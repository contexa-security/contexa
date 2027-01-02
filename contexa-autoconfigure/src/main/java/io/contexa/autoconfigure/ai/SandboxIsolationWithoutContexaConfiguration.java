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
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The isolation chain of {@link SandboxIsolationAutoConfiguration} for a SANDBOX application that starts without Contexa
 * because Contexa's database or Redis cannot be reached at start. Contexa asks
 * the application to declare spring-boot-starter-security, so without this chain Spring Boot's default chain would ask
 * every request of an application with neither a chain nor users of its own for a sign-in nobody of it can complete,
 * which Contexa promises such an application will not happen. Nothing else of Contexa is imported on that path:
 * {@code AiSecurityImportSelector} imports this class alone, so it puts the chain in place itself rather than through
 * a bean of its own. The chain is decided as with Contexa on, once every bean definition of the application is there.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(SecurityFilterChain.class)
public class SandboxIsolationWithoutContexaConfiguration extends SandboxIsolationRegistrar {
}
