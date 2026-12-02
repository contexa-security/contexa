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
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import io.contexa.contexaidentity.security.token.service.TokenService;
import jakarta.servlet.Filter;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.web.util.WebUtils;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The resource server of a chain with the cookie transport, built as {@link OAuth2StateConfigurer} builds it: the CSRF
 * filter and the exception translation see the Authorization header alone, the bearer token filter sees the cookie too.
 */
@DisplayName("The access token cookie is read by the bearer token filter alone")
class OAuth2CookieTokenWindowTest {

    private static final String ACCESS_COOKIE = "accessToken";
    private static final String COOKIE_TOKEN = "cookie-token";
    private static final String HEADER_TOKEN = "header-token";

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("A state-changing request carrying only the access token cookie is still checked for a CSRF token")
    void cookieRequestIsCheckedForCsrf() throws Exception {
        MockHttpServletRequest request = request("POST");
        request.setCookies(new Cookie(ACCESS_COOKIE, COOKIE_TOKEN));
        Application application = new Application();

        MockHttpServletResponse response = send(request, application);

        assertThat(response.getStatus()).isEqualTo(HttpServletResponse.SC_FORBIDDEN);
        assertThat(application.reached).isFalse();
    }

    @Test
    @DisplayName("A request carrying the access token cookie is authenticated with that token")
    void cookieTokenAuthenticates() throws Exception {
        MockHttpServletRequest request = request("GET");
        request.setCookies(new Cookie(ACCESS_COOKIE, COOKIE_TOKEN));
        Application application = new Application();

        MockHttpServletResponse response = send(request, application);

        assertThat(response.getStatus()).isEqualTo(HttpServletResponse.SC_OK);
        assertThat(application.reached).isTrue();
        assertThat(application.authentication).isInstanceOf(JwtAuthenticationToken.class);
        assertThat(((JwtAuthenticationToken) application.authentication).getToken().getTokenValue()).isEqualTo(COOKIE_TOKEN);
        assertThat(application.window).isNull();
    }

    @Test
    @DisplayName("A state-changing request with a bearer token in the Authorization header is exempt from the CSRF check")
    void headerTokenIsExemptFromCsrf() throws Exception {
        MockHttpServletRequest request = request("POST");
        request.addHeader("Authorization", "Bearer " + HEADER_TOKEN);
        Application application = new Application();

        MockHttpServletResponse response = send(request, application);

        assertThat(response.getStatus()).isEqualTo(HttpServletResponse.SC_OK);
        assertThat(application.reached).isTrue();
        assertThat(((JwtAuthenticationToken) application.authentication).getToken().getTokenValue()).isEqualTo(HEADER_TOKEN);
    }

    @Test
    @DisplayName("Outside the window the resolver reads the Authorization header alone")
    void outsideTheWindowOnlyTheHeaderIsRead() {
        BearerTokenResolver resolver = OAuth2CookieTokenWindow.windowed(new OAuth2AccessTokenResolver(cookieTokens()));
        MockHttpServletRequest request = request("GET");
        request.setCookies(new Cookie(ACCESS_COOKIE, COOKIE_TOKEN));

        assertThat(resolver.resolve(request)).isNull();
        request.setAttribute(OAuth2CookieTokenWindow.OPEN_ATTRIBUTE, Boolean.TRUE);
        assertThat(resolver.resolve(request)).isEqualTo(COOKIE_TOKEN);
    }

    @Test
    @DisplayName("A bearer token resolver bean of the application does not stop the chain, and the cookie is still read by the bearer token filter")
    void applicationResolverBeanLeavesTheWindowAsItIs() throws Exception {
        GenericApplicationContext context = new GenericApplicationContext();
        context.registerBean(BearerTokenResolver.class, () -> request -> null);
        context.refresh();
        MockHttpServletRequest request = request("GET");
        request.setCookies(new Cookie(ACCESS_COOKIE, COOKIE_TOKEN));
        Application application = new Application();

        MockHttpServletResponse response = send(request, application, chainFilters(context));

        assertThat(response.getStatus()).isEqualTo(HttpServletResponse.SC_OK);
        assertThat(application.authentication).isInstanceOf(JwtAuthenticationToken.class);
        assertThat(((JwtAuthenticationToken) application.authentication).getToken().getTokenValue()).isEqualTo(COOKIE_TOKEN);
    }

    private static MockHttpServletRequest request(String method) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/orders");
        request.setServletPath("/orders");
        return request;
    }

    private static MockHttpServletResponse send(MockHttpServletRequest request, Application application) throws Exception {
        GenericApplicationContext context = new GenericApplicationContext();
        context.refresh();
        return send(request, application, chainFilters(context));
    }

    private static MockHttpServletResponse send(MockHttpServletRequest request, Application application, List<Filter> filters)
            throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        new MockFilterChain(application, filters.toArray(Filter[]::new)).doFilter(request, response);
        return response;
    }

    private static List<Filter> chainFilters(GenericApplicationContext context) {
        HttpSecurity http = new HttpSecurity(ObjectPostProcessor.identity(),
                new AuthenticationManagerBuilder(ObjectPostProcessor.identity()),
                Map.of(ApplicationContext.class, context));
        http.csrf(Customizer.withDefaults())
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .oauth2ResourceServer(resourceServer -> {
                    resourceServer.jwt(jwt -> jwt.decoder(OAuth2CookieTokenWindowTest::decode));
                    OAuth2CookieTokenWindow.install(http, resourceServer, new OAuth2AccessTokenResolver(cookieTokens()),
                            (request, response, exception) -> response.sendError(HttpServletResponse.SC_UNAUTHORIZED));
                });
        return http.build().getFilters();
    }

    private static TokenService cookieTokens() {
        TokenService tokenService = mock(TokenService.class);
        when(tokenService.resolveAccessToken(any(HttpServletRequest.class))).thenAnswer(invocation -> {
            Cookie cookie = WebUtils.getCookie(invocation.getArgument(0), ACCESS_COOKIE);
            return cookie != null ? cookie.getValue() : null;
        });
        return tokenService;
    }

    private static Jwt decode(String token) {
        if (!COOKIE_TOKEN.equals(token) && !HEADER_TOKEN.equals(token)) {
            throw new BadJwtException("Unknown token");
        }
        Instant now = Instant.now();
        return Jwt.withTokenValue(token)
                .header("alg", "RS256")
                .subject("alice")
                .issuedAt(now.minusSeconds(60))
                .expiresAt(now.plusSeconds(600))
                .build();
    }

    /** The application behind the chain: what it saw of the request. */
    private static final class Application extends HttpServlet {

        private boolean reached;
        private Authentication authentication;
        private Object window;

        @Override
        protected void service(HttpServletRequest request, HttpServletResponse response) {
            reached = true;
            authentication = SecurityContextHolder.getContext().getAuthentication();
            window = request.getAttribute(OAuth2CookieTokenWindow.OPEN_ATTRIBUTE);
        }
    }
}
