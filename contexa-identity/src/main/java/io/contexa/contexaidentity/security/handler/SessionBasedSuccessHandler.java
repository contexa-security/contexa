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

import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;

import java.io.IOException;

@Slf4j
public abstract class SessionBasedSuccessHandler implements PlatformAuthenticationSuccessHandler {

    protected final AuthResponseWriter responseWriter;
    protected final AuthContextProperties authContextProperties;
    protected volatile String defaultTargetUrl;
    protected volatile boolean alwaysUse;

    protected SessionBasedSuccessHandler(AuthResponseWriter responseWriter,
                                         AuthContextProperties authContextProperties) {
        this.responseWriter = responseWriter;
        this.authContextProperties = authContextProperties;
    }

    @Override
    public void setDefaultTargetUrl(String defaultTargetUrl) {
        this.defaultTargetUrl = defaultTargetUrl;
    }

    @Override
    public void setAlwaysUse(boolean alwaysUse) {
        this.alwaysUse = alwaysUse;
    }

    /** The default success address of the step being answered (see {@link StepScopedSuccessHandler}). */
    protected final String defaultTargetUrl(HttpServletRequest request) {
        StepScopedSuccessHandler.Settings step = StepScopedSuccessHandler.current(request);
        return step != null ? step.defaultTargetUrl() : defaultTargetUrl;
    }

    /** Whether the step being answered always goes to its default success address. */
    protected final boolean alwaysUse(HttpServletRequest request) {
        StepScopedSuccessHandler.Settings step = StepScopedSuccessHandler.current(request);
        return step != null ? step.alwaysUse() : alwaysUse;
    }

    /**
     * Calls the application's success handler of the step being answered, and tells whether it wrote the response.
     * As in a session form flow, where Spring Security calls that handler itself, what it throws is not held back.
     */
    protected final boolean answeredByApplication(HttpServletRequest request, HttpServletResponse response,
                                                  Authentication authentication) throws IOException, ServletException {
        StepScopedSuccessHandler.Settings step = StepScopedSuccessHandler.current(request);
        if (step == null || step.delegate() == null) {
            return false;
        }
        HandlerResponse handlerResponse = new HandlerResponse(response);
        step.delegate().onAuthenticationSuccess(request, handlerResponse, authentication);
        return handlerResponse.answered();
    }

    protected String determineTargetUrl(HttpServletRequest request, HttpServletResponse response) {
        // defaultSuccessUrl(url, true): always that address, whatever page the browser asked for before.
        String always = defaultTargetUrl(request);
        if (alwaysUse(request) && always != null) {
            return request.getContextPath() + always;
        }
        RequestCache localRequestCache = new HttpSessionRequestCache();
        SavedRequest savedRequest = localRequestCache.getRequest(request, response);

        if (savedRequest != null) {
            // The page the browser asked for before it was sent to sign in, by its path: see SavedRequestTarget.
            String askedFor = SavedRequestTarget.of(savedRequest);
            if (askedFor != null) {
                localRequestCache.removeRequest(request, response);
                return askedFor;
            }
            log.warn("Saved request ignored, it is no page to go back to: {}", savedRequest.getRedirectUrl());
        }

        return getDefaultTargetUrl(request);
    }

    protected abstract String getDefaultTargetUrl(HttpServletRequest request);

    /** Whether the address is a page of this site a browser can be sent to; a full address counts by its path. */
    protected boolean isValidRedirectUrl(String url) {
        return SavedRequestTarget.sameSite(url) != null;
    }

    protected boolean isApiRequest(HttpServletRequest request) {
        String acceptHeader = request.getHeader("Accept");
        if (acceptHeader != null && acceptHeader.contains("application/json")) {
            return true;
        }

        String contentType = request.getContentType();
        if (contentType != null && contentType.contains("application/json")) {
            return true;
        }

        String requestURI = request.getRequestURI();
        return requestURI != null && (requestURI.startsWith("/api/") || requestURI.contains("/api/"));
    }
}
