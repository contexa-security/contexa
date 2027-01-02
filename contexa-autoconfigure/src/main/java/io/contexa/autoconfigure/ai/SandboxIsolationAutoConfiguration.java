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

import io.contexa.contexacommon.operating.ConditionalOnMode;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.security.web.SecurityFilterChain;

/**
 * The isolation of an existing application that has no Spring Security of its own. Contexa needs Spring Security on
 * the class path, and Spring Boot then gives an
 * application without a chain of its own a default chain that asks every request for a sign-in nobody of the application
 * can complete. With mode SANDBOX, an application that declares neither a chain nor users of its own gets this chain in
 * its place: every request is let through, as before Contexa came. The chain holds no filter at all, so none of what Spring
 * Security's default configuration adds to a chain touches the application's requests: no CSRF, CORS, headers or request
 * cache, no logout (an application's own {@code /logout} reaches the application), no servlet API wrapper (the
 * container's {@code getRemoteUser()}, {@code getUserPrincipal()} and {@code isUserInRole()} stay the container's), no
 * session management (URL rewriting of the session and the session id stay the application's), no security context
 * filter (a user the application put into the security context in front of the chains stays there), no anonymous user
 * and no exception translation (a {@code @Protectable} call refused for want of a user is answered by
 * {@code ProtectableRefusalFilter}, with 401). It stands last, so Contexa's own chains before it keep their paths; Contexa
 * enforces its decisions behind it, from servlet filters. Spring Security's firewall, which its filter chain proxy applies
 * to every request whatever the chains, stays Spring Security's standard. An application with users of its own but no
 * chain keeps Spring Boot's default chain, which is its security, and so does one whose chain Spring Boot builds from its
 * settings or a library brings ({@link SandboxIsolationRegistrar} decides once all of them are there).
 */
@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass(SecurityFilterChain.class)
@ConditionalOnMode(SecurityMode.SANDBOX)
public class SandboxIsolationAutoConfiguration {

    public static final String ISOLATION_CHAIN = "contexaSandboxIsolationChain";

    @Bean
    static SandboxIsolationRegistrar contexaSandboxIsolationRegistrar() {
        return new SandboxIsolationRegistrar();
    }
}
