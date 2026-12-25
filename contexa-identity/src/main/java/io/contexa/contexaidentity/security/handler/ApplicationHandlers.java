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
package io.contexa.contexaidentity.security.handler;

import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.aop.support.AopUtils;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

/**
 * The success and failure handlers an application gives a flow, reachable whichever of the two methods they implement.
 * {@link PlatformAuthenticationSuccessHandler} and {@link PlatformAuthenticationFailureHandler} each have Spring
 * Security's method, called in the session state, and Contexa's own with the tokens or the details of the failure, called
 * in the token state and in the MFA flows. Both are empty unless the application implements them, so a handler with only
 * one of them was passed over without a word wherever the other is called.
 */
public final class ApplicationHandlers {

    private static final String ON_SUCCESS = "onAuthenticationSuccess";
    private static final String ON_FAILURE = "onAuthenticationFailure";

    private ApplicationHandlers() {
    }

    /** The handler itself when it implements both methods (or neither), otherwise one whose other method leads to it. */
    @Nullable
    public static PlatformAuthenticationSuccessHandler reachable(@Nullable PlatformAuthenticationSuccessHandler handler) {
        if (handler == null) {
            return null;
        }
        boolean springs = implemented(handler, PlatformAuthenticationSuccessHandler.class, ON_SUCCESS,
                HttpServletRequest.class, HttpServletResponse.class, Authentication.class);
        boolean contexas = implemented(handler, PlatformAuthenticationSuccessHandler.class, ON_SUCCESS,
                HttpServletRequest.class, HttpServletResponse.class, Authentication.class, TokenTransportResult.class);
        return springs == contexas ? handler : new Success(handler, springs);
    }

    /** The counterpart of {@link #reachable(PlatformAuthenticationSuccessHandler)} for a failed sign-in. */
    @Nullable
    public static PlatformAuthenticationFailureHandler reachable(@Nullable PlatformAuthenticationFailureHandler handler) {
        if (handler == null) {
            return null;
        }
        boolean springs = implemented(handler, PlatformAuthenticationFailureHandler.class, ON_FAILURE,
                HttpServletRequest.class, HttpServletResponse.class, AuthenticationException.class);
        boolean contexas = implemented(handler, PlatformAuthenticationFailureHandler.class, ON_FAILURE,
                HttpServletRequest.class, HttpServletResponse.class, AuthenticationException.class, FactorContext.class,
                PlatformAuthenticationFailureHandler.FailureType.class, Map.class);
        return springs == contexas ? handler : new Failure(handler, springs);
    }

    private static boolean implemented(Object handler, Class<?> contract, String method, Class<?>... parameters) {
        try {
            // A class proxy declares every method: what the application wrote is read from the class behind it.
            return AopUtils.getTargetClass(handler).getMethod(method, parameters).getDeclaringClass() != contract;
        } catch (NoSuchMethodException e) {
            // Not visible to reflection: both answer the same, and the handler is called as it is.
            return true;
        }
    }

    private record Success(PlatformAuthenticationSuccessHandler handler, boolean springs)
            implements PlatformAuthenticationSuccessHandler {

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) throws IOException, ServletException {
            // No tokens are issued where Spring's method is called: the result is empty, not null.
            onAuthenticationSuccess(request, response, authentication,
                    TokenTransportResult.builder().body(new HashMap<>()).build());
        }

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication, TokenTransportResult result)
                throws IOException, ServletException {
            if (springs) {
                handler.onAuthenticationSuccess(request, response, authentication);
            } else {
                handler.onAuthenticationSuccess(request, response, authentication, result);
            }
        }

        @Override
        public void setDefaultTargetUrl(String defaultTargetUrl) {
            handler.setDefaultTargetUrl(defaultTargetUrl);
        }

        @Override
        public void setAlwaysUse(boolean alwaysUse) {
            handler.setAlwaysUse(alwaysUse);
        }
    }

    private record Failure(PlatformAuthenticationFailureHandler handler, boolean springs)
            implements PlatformAuthenticationFailureHandler {

        @Override
        public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                            AuthenticationException exception) throws IOException, ServletException {
            onAuthenticationFailure(request, response, exception, null, FailureType.PRIMARY_AUTH_FAILED, new HashMap<>());
        }

        @Override
        public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                            AuthenticationException exception, @Nullable FactorContext factorContext,
                                            FailureType failureType, Map<String, Object> errorDetails)
                throws IOException, ServletException {
            if (springs) {
                handler.onAuthenticationFailure(request, response, exception);
            } else {
                handler.onAuthenticationFailure(request, response, exception, factorContext, failureType, errorDetails);
            }
        }

        @Override
        public void setDefaultTargetUrl(String defaultTargetUrl) {
            handler.setDefaultTargetUrl(defaultTargetUrl);
        }
    }
}
