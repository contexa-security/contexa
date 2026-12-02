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

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Lets only the bearer token filter of a chain read the access token cookie of the cookie transport, so that a request
 * the cookie authenticates stays subject to CSRF protection.
 *
 * <p>The resource server hands one token converter to its bearer token filter and to its matcher of bearer token
 * requests, the matcher that exempts those requests from CSRF protection and picks the entry point and the access denied
 * handler of bearer token requests. The converter given to the resource server here is that shared converter, and its
 * resolver therefore reads with the cookie resolver only while the request passes the bearer token filter: a filter just
 * before it opens that window and a filter just after it closes it. Everywhere else, the CSRF filter before and the
 * exception translation after among them, it reads the Authorization header alone, as the matcher did when it had a
 * resolver of its own.</p>
 */
final class OAuth2CookieTokenWindow {

    /** The request attribute that is set while the request passes the bearer token filter. */
    static final String OPEN_ATTRIBUTE = OAuth2CookieTokenWindow.class.getName() + ".OPEN";

    private OAuth2CookieTokenWindow() {
    }

    /**
     * Gives the resource server a token converter that reads with the windowed resolver, sets the failure handler on the
     * bearer token filter of the chain, and puts the window around that filter.
     *
     * @param http           the chain
     * @param resourceServer the chain's resource server
     * @param cookieResolver the resolver the bearer token filter reads with, the access token cookie included
     * @param failureHandler the failure handler of the bearer token filter
     */
    static void install(HttpSecurity http, OAuth2ResourceServerConfigurer<HttpSecurity> resourceServer,
                        BearerTokenResolver cookieResolver, AuthenticationFailureHandler failureHandler) {
        BearerTokenAuthenticationConverter converter = new BearerTokenAuthenticationConverter();
        converter.setBearerTokenResolver(windowed(cookieResolver));
        resourceServer.authenticationConverter(converter);
        resourceServer.withObjectPostProcessor(new ObjectPostProcessor<BearerTokenAuthenticationFilter>() {
            @Override
            public <O extends BearerTokenAuthenticationFilter> O postProcess(O filter) {
                filter.setAuthenticationFailureHandler(failureHandler);
                return filter;
            }
        });
        http.addFilterBefore(new Open(), BearerTokenAuthenticationFilter.class);
        http.addFilterAfter(new Close(), BearerTokenAuthenticationFilter.class);
    }

    /**
     * A resolver that reads with the given resolver inside the window and reads the Authorization header alone outside
     * it, with Spring's default header resolver.
     */
    static BearerTokenResolver windowed(BearerTokenResolver cookieResolver) {
        BearerTokenResolver headerResolver = new DefaultBearerTokenResolver();
        return request -> isOpen(request) ? cookieResolver.resolve(request) : headerResolver.resolve(request);
    }

    /** Whether the request is passing the bearer token filter. */
    static boolean isOpen(HttpServletRequest request) {
        return Boolean.TRUE.equals(request.getAttribute(OPEN_ATTRIBUTE));
    }

    /** Opens the window just before the bearer token filter, and closes it however the rest of the chain ends. */
    static final class Open extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                throws ServletException, IOException {
            request.setAttribute(OPEN_ATTRIBUTE, Boolean.TRUE);
            try {
                filterChain.doFilter(request, response);
            } finally {
                request.removeAttribute(OPEN_ATTRIBUTE);
            }
        }
    }

    /** Closes the window just after the bearer token filter, before the filters after it see the request. */
    static final class Close extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
                throws ServletException, IOException {
            request.removeAttribute(OPEN_ATTRIBUTE);
            filterChain.doFilter(request, response);
        }
    }
}
