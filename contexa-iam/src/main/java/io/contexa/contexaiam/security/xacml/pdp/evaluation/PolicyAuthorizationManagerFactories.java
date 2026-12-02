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
package io.contexa.contexaiam.security.xacml.pdp.evaluation;

import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.authorization.DefaultAuthorizationManagerFactory;

/**
 * Builds the authorization manager factory that the Contexa policy expression handlers and roots decide
 * {@code hasRole}, {@code hasAuthority}, {@code isAuthenticated} and the like with.
 *
 * <p>Spring Security 7 deprecates the trust resolver, role hierarchy and role prefix setters of the expression
 * handlers and roots: each of them only stores its value in the {@link DefaultAuthorizationManagerFactory} the
 * handler or root holds, and {@code setAuthorizationManagerFactory} takes their place. The factory built here holds
 * the values Contexa gave those setters: an {@link AuthenticationTrustResolverImpl}, the given role hierarchy (none
 * when it is {@code null}, as the deprecated setters ignored {@code null}) and the {@value #ROLE_PREFIX} prefix.</p>
 *
 * <p>The role hierarchy is kept as given, so a hierarchy the console reloads while the application runs is read at
 * every decision.</p>
 */
public final class PolicyAuthorizationManagerFactories {

    /** The role prefix of the Contexa policy expressions. */
    public static final String ROLE_PREFIX = "ROLE_";

    private PolicyAuthorizationManagerFactories() {
    }

    /**
     * A new factory with an {@link AuthenticationTrustResolverImpl}, the given role hierarchy and the
     * {@value #ROLE_PREFIX} prefix.
     *
     * @param roleHierarchy the role hierarchy the authorities are expanded with, or {@code null} for none
     * @param <T> the type of the object the managers of the factory decide on
     */
    public static <T> DefaultAuthorizationManagerFactory<T> create(RoleHierarchy roleHierarchy) {
        DefaultAuthorizationManagerFactory<T> factory = new DefaultAuthorizationManagerFactory<>();
        factory.setTrustResolver(new AuthenticationTrustResolverImpl());
        if (roleHierarchy != null) {
            factory.setRoleHierarchy(roleHierarchy);
        }
        factory.setRolePrefix(ROLE_PREFIX);
        return factory;
    }
}
