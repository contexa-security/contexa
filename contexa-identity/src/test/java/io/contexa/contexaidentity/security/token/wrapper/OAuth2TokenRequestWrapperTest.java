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
package io.contexa.contexaidentity.security.token.wrapper;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.util.ServletRequestPathUtils;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.web.authentication.ClientSecretBasicAuthenticationConverter;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The internal token request authenticates Contexa's client the way Spring's token endpoint reads it (RFC 6749 2.3.1:
 * form-encoded, then Basic). A secret with '+', '/', '=' or '%', such as a Base64 value, was decoded by Spring into a
 * different secret, and every sign-in of an OAuth2 flow failed with invalid_client.
 */
class OAuth2TokenRequestWrapperTest {

    @Test
    @DisplayName("Spring reads the configured client id and secret of the internal token request")
    void springReadsTheConfiguredClientIdAndSecret() {
        String secret = "k+9/Qw==%2Fz &x";
        OAuth2TokenRequestWrapper request = OAuth2TokenRequestWrapper.authenticatedUser(new MockHttpServletRequest(),
                "alice", null, "internal client", secret, Set.of("openid"));

        OAuth2ClientAuthenticationToken client = (OAuth2ClientAuthenticationToken)
                new ClientSecretBasicAuthenticationConverter().convert(request);

        assertThat(client).isNotNull();
        assertThat(client.getPrincipal()).isEqualTo("internal client");
        assertThat(client.getCredentials()).isEqualTo(secret);
    }

    /**
     * Spring Security 7 matches the token endpoint by path pattern, and that matcher reads the request path a filter
     * parsed and cached on the request (Spring Security puts ServletRequestPathFilter in front of its chains). The
     * original request carries the path of the sign-in it served; the token request answers its own path, so the
     * in-process token request reaches the token endpoint.
     */
    @Test
    @DisplayName("The token request matches the token endpoint although the original request cached the path of its sign-in")
    void theTokenRequestMatchesTheTokenEndpointOverTheCachedPathOfTheSignIn() {
        MockHttpServletRequest signIn = new MockHttpServletRequest("POST", "/api/login");
        ServletRequestPathUtils.parseAndCache(signIn);
        OAuth2TokenRequestWrapper request = OAuth2TokenRequestWrapper.authenticatedUser(signIn,
                "alice", null, "internal client", "secret", Set.of("openid"));

        RequestMatcher tokenEndpoint = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/oauth2/token");

        assertThat(tokenEndpoint.matches(request)).isTrue();
        assertThat(ServletRequestPathUtils.getParsedRequestPath(signIn).value())
                .as("the sign-in's cached path is left as it was, for the rest of its chain").isEqualTo("/api/login");
    }

    @Test
    @DisplayName("The token request of an application under a context path is the token endpoint under that path")
    void theTokenRequestOfAnApplicationUnderAContextPathKeepsThatPath() {
        MockHttpServletRequest signIn = new MockHttpServletRequest("POST", "/shop/api/login");
        signIn.setContextPath("/shop");
        OAuth2TokenRequestWrapper request = OAuth2TokenRequestWrapper.authenticatedUser(signIn,
                "alice", null, "internal client", "secret", Set.of("openid"));

        RequestMatcher tokenEndpoint = PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, "/oauth2/token");

        assertThat(request.getRequestURI()).isEqualTo("/shop/oauth2/token");
        assertThat(request.getRequestURL().toString()).endsWith("/shop/oauth2/token");
        assertThat(tokenEndpoint.matches(request)).isTrue();
    }

    @Test
    @DisplayName("The token request isolates OncePerRequestFilter ALREADY_FILTERED markers from the outer request")
    void theTokenRequestIsolatesAlreadyFilteredMarkers() {
        String marker = "org.springframework.security.oauth2.server.authorization.web.OAuth2TokenEndpointFilter.FILTERED";
        MockHttpServletRequest outer = new MockHttpServletRequest("POST", "/api/custom");
        outer.setAttribute(marker, Boolean.TRUE);
        OAuth2TokenRequestWrapper request = OAuth2TokenRequestWrapper.authenticatedUser(outer,
                "alice", null, "internal client", "secret", Set.of("openid"));

        assertThat(request.getAttribute(marker)).isNull();
        request.setAttribute(marker, Boolean.TRUE);
        assertThat(request.getAttribute(marker)).isEqualTo(Boolean.TRUE);
        request.removeAttribute(marker);
        assertThat(request.getAttribute(marker)).isNull();
        assertThat(outer.getAttribute(marker)).isEqualTo(Boolean.TRUE);
    }
}
