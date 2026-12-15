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
import java.util.Set;
import org.springframework.http.MediaType;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import io.contexa.contexaidentity.security.core.dsl.common.SafeHttpFormLoginCustomizer;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexaidentity.security.handler.StepScopedFailureHandler;
import io.contexa.contexaidentity.security.handler.StepScopedSuccessHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import io.contexa.contexaidentity.security.handler.login.LoginFactsRecorder;
import io.contexa.contexacommon.security.bridge.AuthenticationMethodReferences;
import org.springframework.context.ApplicationContext;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.FormLoginConfigurer;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.context.SecurityContextRepository;

import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;

public final class FormAuthenticationAdapter extends BaseFormAuthenticationAdapter<FormLoginConfigurer<HttpSecurity>> {

    /** The page Spring generates and posts to when the flow names no login page. */
    private static final String DEFAULT_LOGIN_PAGE = "/login";

    @Override
    public String getId() {
        return AuthType.FORM.name().toLowerCase(Locale.ROOT);
    }

    @Override
    protected FormLoginConfigurer<HttpSecurity> createConfigurer() {
        return new FormLoginConfigurer<>();
    }

    @Override
    protected void configureFormAuthentication(FormLoginConfigurer<HttpSecurity> configurer,
                                               FormOptions opts,
                                               PlatformAuthenticationSuccessHandler successHandler,
                                               PlatformAuthenticationFailureHandler failureHandler) {
        configurer
                .loginProcessingUrl(opts.getLoginProcessingUrl())
                .authenticationDetailsSource(LoginFactsRecorder.detailsSource(AuthenticationMethodReferences.PASSWORD));

        if (opts.getUsernameParameter() != null) {
            configurer.usernameParameter(opts.getUsernameParameter());
        }
        if (opts.getPasswordParameter() != null) {
            configurer.passwordParameter(opts.getPasswordParameter());
        }
        if (opts.isPermitAll()) {
            configurer.permitAll();
        }
        if (opts.hasExplicitCustomLoginPage() && opts.getLoginPage() != null) {
            configurer.loginPage(opts.getLoginPage());
        } else if (opts.getLoginPage() != null && opts.getDefaultLoginUrl() == null) {
            configurer.loginPage(opts.getLoginPage());
        }
        if (opts.getFailureUrl() != null) {
            configurer.failureUrl(opts.getFailureUrl());
        }

        if (opts.getDefaultSuccessUrl() != null) {
            configurer.defaultSuccessUrl(opts.getDefaultSuccessUrl());
        }

        if (opts.getDefaultSuccessUrl() != null && opts.isAlwaysUseDefaultSuccessUrl()) {
            configurer.defaultSuccessUrl(opts.getDefaultSuccessUrl(), true);
        }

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
            effectiveFailure.setDefaultTargetUrl(failureAddress(opts));
        } else if (opts.getFailureHandler() != null) {
            configurer.failureHandler(opts.getFailureHandler());
        }

        SafeHttpFormLoginCustomizer rawLogin = opts.getRawFormLoginCustomizer();
        if (rawLogin != null) {
            try {
                rawLogin.customize(configurer);
            } catch (Exception e) {
                throw new RuntimeException("Error customizing raw form login for " + getId(), e);
            }
        }
    }

    @Override
    protected void configureHttpSecurity(HttpSecurity http, FormOptions opts, AuthenticationFlowConfig currentFlow,
                                         PlatformAuthenticationSuccessHandler successHandler,
                                         PlatformAuthenticationFailureHandler failureHandler) throws Exception {
        super.configureHttpSecurity(http, opts, currentFlow, successHandler, failureHandler);
        if (!opts.hasExplicitCustomLoginPage() && opts.getDefaultLoginUrl() != null) {
            String defaultUrl = opts.getDefaultLoginUrl();
            String authUrl = opts.getLoginProcessingUrl() != null ? opts.getLoginProcessingUrl() : defaultUrl;
            String failureUrl = opts.getFailureUrl() != null ? opts.getFailureUrl() : defaultUrl + "?error";
            LoginPageErrorAddress.registerWithLoginUrl(http, defaultUrl, authUrl, failureUrl);
            // Register via defaultAuthenticationEntryPointFor so ExceptionHandlingConfigurer#getAuthenticationEntryPoint()
            // stays null and DefaultLoginPageConfigurer still installs DefaultLoginPageGeneratingFilter.
            MediaTypeRequestMatcher htmlMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
            htmlMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
            RequestMatcher notXhr = new NegatedRequestMatcher(
                    new RequestHeaderRequestMatcher("X-Requested-With", "XMLHttpRequest"));
            http.exceptionHandling(eh -> eh.defaultAuthenticationEntryPointFor(
                    new LoginUrlAuthenticationEntryPoint(defaultUrl), new AndRequestMatcher(notXhr, htmlMatcher)));
        } else if (opts.getFailureHandler() == null && failureHandler != null && opts.getLoginPage() == null) {
            // Contexa answers the failures (the token state) and sends a page to the generated login page's error
            // address, which that page knows only when it is told.
            LoginPageErrorAddress.register(http, failureAddress(opts));
        }
    }

    /** Where a failed page sign-in goes: the flow's failureUrl, else its login page with ?error, as in Spring. */
    private static String failureAddress(FormOptions opts) {
        if (opts.getFailureUrl() != null) {
            return opts.getFailureUrl();
        }
        String effective = opts.getEffectiveLoginPage();
        return (effective != null ? effective : DEFAULT_LOGIN_PAGE) + "?error";
    }

    @Override
    protected void applySecurityContextRepository(FormLoginConfigurer<HttpSecurity> configurer, SecurityContextRepository repository) {
        configurer.securityContextRepository(repository);
    }

    /**
     * Spring's form filter is handed the chain's manager when the configurer configures it; this hands it Contexa's own
     * before the filter is added. The post-processor is typed, so it touches the form filter and nothing else.
     */
    @Override
    protected void useContexaSignIn(FormLoginConfigurer<HttpSecurity> configurer, HttpSecurity http,
                                    ApplicationContext applicationContext) {
        AuthenticationManager contexaSignIn = ContexaPasswordSignIn.manager(http, applicationContext);
        if (contexaSignIn == null) {
            return;
        }
        configurer.withObjectPostProcessor(new ObjectPostProcessor<UsernamePasswordAuthenticationFilter>() {
            @Override
            public <O extends UsernamePasswordAuthenticationFilter> O postProcess(O filter) {
                filter.setAuthenticationManager(contexaSignIn);
                return filter;
            }
        });
    }
}
