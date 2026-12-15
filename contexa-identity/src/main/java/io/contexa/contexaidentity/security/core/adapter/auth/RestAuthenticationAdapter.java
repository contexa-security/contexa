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
package io.contexa.contexaidentity.security.core.adapter.auth;

import java.util.Locale;
import io.contexa.contexaidentity.security.utils.UrlPrefixes;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.dsl.configurer.impl.RestAuthenticationConfigurer;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.filter.DefaultRestLoginPageGeneratingFilter;
import io.contexa.contexaidentity.security.filter.RestAuthenticationFilter;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import io.contexa.contexaidentity.security.handler.StepScopedFailureHandler;
import io.contexa.contexaidentity.security.handler.StepScopedSuccessHandler;
import java.util.Objects;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextRepository;

public final class RestAuthenticationAdapter extends BaseRestAuthenticationAdapter<RestAuthenticationConfigurer<HttpSecurity>> {

    @Override
    public String getId() {
        return AuthType.REST.name().toLowerCase(Locale.ROOT);
    }

    @Override
    protected RestAuthenticationConfigurer createConfigurer() {
        return new RestAuthenticationConfigurer();
    }

    @Override
    protected void configureRestAuthentication(RestAuthenticationConfigurer configurer,
                                               RestOptions opts,
                                               PlatformAuthenticationSuccessHandler successHandler,
                                               PlatformAuthenticationFailureHandler failureHandler) {

        configurer.loginProcessingUrl(opts.getLoginProcessingUrl());

        if (successHandler != null) {
            PlatformAuthenticationSuccessHandler effectiveSuccess =
                    StepScopedSuccessHandler.of(successHandler, opts.getSuccessHandler());
            configurer.successHandler(effectiveSuccess);
            effectiveSuccess.setDefaultTargetUrl(opts.getDefaultSuccessUrl());
            effectiveSuccess.setAlwaysUse(opts.isAlwaysUseDefaultSuccessUrl());
        } else if (opts.getSuccessHandler() != null) {
            configurer.successHandler(opts.getSuccessHandler());
        }
        if (failureHandler != null) {
            PlatformAuthenticationFailureHandler effectiveFailure =
                    StepScopedFailureHandler.of(failureHandler, opts.getFailureHandler());
            configurer.failureHandler(effectiveFailure);
            effectiveFailure.setDefaultTargetUrl(Objects.requireNonNullElse(opts.getFailureUrl(), "/login?error"));
        } else if (opts.getFailureHandler() != null) {
            configurer.failureHandler(opts.getFailureHandler());
        }
    }

    @Override
    protected void applySecurityContextRepository(RestAuthenticationConfigurer configurer,
                                                  SecurityContextRepository repository) {
        configurer.securityContextRepository(repository);
    }

    @Override
    protected void configureHttpSecurity(HttpSecurity http, RestOptions opts,
                                         AuthenticationFlowConfig currentFlow,
                                         PlatformAuthenticationSuccessHandler successHandler,
                                         PlatformAuthenticationFailureHandler failureHandler) throws Exception {
        super.configureHttpSecurity(http, opts, currentFlow, successHandler, failureHandler);

        // The generated page is at the address the sign-in is taken at: a GET there shows it, and it posts there. Fixed at
        // /api/login, the page stayed at the old address and posted to it once the flow took its sign-in elsewhere.
        String prefix = currentFlow.getUrlPrefix();
        String loginPageUrl = UrlPrefixes.apply(prefix, opts.getLoginProcessingUrl());
        DefaultRestLoginPageGeneratingFilter loginPageFilter = new DefaultRestLoginPageGeneratingFilter(loginPageUrl);
        loginPageFilter.setMessageSource(http.getSharedObject(ApplicationContext.class));
        loginPageFilter.setLocaleSource(http.getSharedObject(ApplicationContext.class));
        http.addFilterBefore(loginPageFilter, UsernamePasswordAuthenticationFilter.class);
    }
}