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
package io.contexa.contexacommon.security.bridge.web;

import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Where Contexa does not write the application's security context
 * (SANDBOX), the user the bridge resolves is Contexa's own identity of the request, kept in a request attribute; the
 * application's security context stays as the application left it. FULL keeps what it did.
 */
@DisplayName("The bridge identity is a request-scoped identity of Contexa's alone")
class BridgeResolutionFilterContexaIdentityTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    /**
     * A user object the legacy application keeps in its session names no user, whatever its attribute is called;
     * the earlier setting that named the attribute is gone, and the application
     * names its user through its resolver ({@code BridgeResolutionFilterSubjectTest}).
     */
    @Test
    @DisplayName("A user object the legacy application put in its session makes no Contexa identity by itself, and the application's security context stays as it is")
    void aSessionUserObjectNamesNoUser() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        MockHttpSession session = new MockHttpSession();
        session.setAttribute("loginUser", new LegacyUser("u-100", List.of("ROLE_STAFF")));
        request.setSession(session);

        filter(properties).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.of(request)).isNull();
        assertThat(ContexaIdentity.current(request).getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT)).isNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication())
                .as("the application's security context is not written")
                .isNull();
    }

    /**
     * The flat request attributes of earlier versions ({@code ctxa.auth.*}) name no user any more; the application
     * puts a {@code ContexaSubject} under {@code ctxa.subject} ({@code BridgeResolutionFilterSubjectTest}).
     */
    @Test
    @DisplayName("The flat request attributes of earlier versions (ctxa.auth.*) are no longer read")
    void theFlatV1RequestAttributesNameNoUser() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setAttribute("ctxa.auth.principalId", "bob");
        request.setAttribute("ctxa.auth.authorities", "ROLE_USER");

        filter(properties).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.of(request)).isNull();
        assertThat(ContexaIdentity.current(request).getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    @DisplayName("SANDBOX: an object found only by scanning unnamed attributes is no user and the request is left as it is")
    void anObjectOnlyDiscoveredByScanningIsNoUser() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders/42");
        MockHttpSession session = new MockHttpSession();
        session.setAttribute("cartSummary", new Cart("42"));
        request.setSession(session);
        request.setAttribute("pageInfo", new Cart("7"));

        filter(properties).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(request.getAttribute(BridgeRequestAttributes.IDENTITY)).isNull();
        assertThat(request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT)).isNull();
        assertThat(ContexaIdentity.of(request)).isNull();
    }

    @Test
    @DisplayName("FULL: a request without a Spring authentication is not resolved, as before")
    void fullKeepsWhatItDid() throws Exception {
        BridgeProperties properties = properties("FULL");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        MockHttpSession session = new MockHttpSession();
        session.setAttribute("loginUser", new LegacyUser("u-100", List.of("ROLE_STAFF")));
        request.setSession(session);

        filter(properties).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(request.getAttribute(BridgeRequestAttributes.IDENTITY)).isNull();
        assertThat(request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT)).isNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    /**
     * At the decision, an object of the application's under one of its own request attributes is
     * not guessed to be the user; a user named later through {@code ctxa.subject} is read
     * ({@code BridgeResolutionFilterSubjectTest}).
     */
    @Test
    @DisplayName("At the decision too, an object under the application's own request attribute is not guessed to be the user")
    void aLateObjectOfTheApplicationIsNotGuessedAtTheDecision() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        BridgeResolutionFilter filter = filter(properties);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        assertThat(ContexaIdentity.of(request)).isNull();

        request.setAttribute("currentUser", new LegacyUser("carol", List.of("ROLE_USER")));
        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.of(request)).isNull();
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
    }

    @Test
    @DisplayName("Late resolution at the decision: the stamp is resolved again from a Spring authentication the application made after the filters")
    void aSpringSignInAfterTheFiltersIsResolvedAtTheDecision() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        BridgeResolutionFilter filter = filter(properties);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        Authentication late = UsernamePasswordAuthenticationToken.authenticated("dave", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.getContext().setAuthentication(late);

        filter.resolveAtDecision(request);

        BridgeResolutionResult result = (BridgeResolutionResult) request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT);
        assertThat(result).isNotNull();
        assertThat(result.authenticationStamp().principalId()).isEqualTo("dave");
        assertThat(result.authenticationStamp().authenticationSource()).isEqualTo("SECURITY_CONTEXT");
        assertThat(ContexaIdentity.of(request)).isSameAs(late);
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isSameAs(late);
    }

    private static BridgeProperties properties(String mode) {
        BridgeProperties properties = new BridgeProperties();
        MockEnvironment environment = new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_MODE, mode);
        properties.setEnvironment(environment);
        return properties;
    }

    /** The stamp resolvers the auto-configuration registers (the Spring Security ones only). */
    private static BridgeResolutionFilter filter(BridgeProperties properties) {
        return new BridgeResolutionFilter(
                properties,
                new RequestContextCollector(),
                List.of(new SecurityContextAuthenticationStampResolver()),
                List.of(new SecurityContextAuthorizationStampResolver()),
                List.of(),
                new BridgeCoverageEvaluator(),
                null,
                new BridgeRuntimeSupport(properties, null),
                null);
    }

    /** A legacy application's user object, kept in its session or request. */
    public static final class LegacyUser {
        private final String userId;
        private final List<String> roles;

        LegacyUser(String userId, List<String> roles) {
            this.userId = userId;
            this.roles = roles;
        }

        public String getUserId() {
            return userId;
        }

        public List<String> getRoles() {
            return roles;
        }
    }

    /** An object of the application's that happens to carry an id; it names no user. */
    public static final class Cart {
        private final String id;

        Cart(String id) {
            this.id = id;
        }

        public String getId() {
            return id;
        }
    }
}
