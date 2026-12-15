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

import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.filter.DefaultPasskeyLoginPageGeneratingFilter;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import io.contexa.contexaidentity.security.utils.UrlPrefixes;
import org.springframework.beans.BeansException;
import org.springframework.context.ApplicationContext;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.AndRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.NegatedRequestMatcher;
import org.springframework.security.web.util.matcher.RequestHeaderRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.StringUtils;

import java.util.Locale;
import java.util.Set;

public class PasskeyAuthenticationAdapter extends BasePasskeyAuthenticationAdapter {

    @Override
    public String getId() {
        return AuthType.PASSKEY.name().toLowerCase(Locale.ROOT);
    }

    @Override
    public int getOrder() {
        return 400;
    }

    @Override
    protected void configureHttpSecurity(HttpSecurity http, PasskeyOptions opts,
                                         AuthenticationFlowConfig currentFlow,
                                         PlatformAuthenticationSuccessHandler successHandler,
                                         PlatformAuthenticationFailureHandler failureHandler) throws Exception {
        super.configureHttpSecurity(http, opts, currentFlow, successHandler, failureHandler);

        PlatformContext platformContext = http.getSharedObject(PlatformContext.class);
        ApplicationContext appContext = platformContext != null
                ? platformContext.applicationContext() : http.getSharedObject(ApplicationContext.class);
        String prefix = currentFlow != null ? currentFlow.getUrlPrefix() : null;
        String defaultLoginPage = "/login/webauthn";
        String defaultAssertionOptions = "/webauthn/authenticate/options";
        if (appContext != null) {
            try {
                AuthContextProperties authProps = appContext.getBean(AuthContextProperties.class);
                if (authProps != null && authProps.getUrls() != null
                        && authProps.getUrls().getSingle() != null
                        && authProps.getUrls().getSingle().getPasskey() != null) {
                    if (StringUtils.hasText(authProps.getUrls().getSingle().getPasskey().getLoginPage())) {
                        defaultLoginPage = authProps.getUrls().getSingle().getPasskey().getLoginPage();
                    }
                    if (StringUtils.hasText(authProps.getUrls().getSingle().getPasskey().getAssertionOptions())) {
                        defaultAssertionOptions = authProps.getUrls().getSingle().getPasskey().getAssertionOptions();
                    }
                }
            } catch (BeansException ignored) {
            }
        }
        String rawLoginProcessing = StringUtils.hasText(opts.getLoginProcessingUrl())
                ? opts.getLoginProcessingUrl() : defaultLoginPage;
        String rawAssertionOptions = StringUtils.hasText(opts.getAssertionOptionsEndpoint())
                ? opts.getAssertionOptionsEndpoint() : defaultAssertionOptions;
        String loginProcessingUrl = UrlPrefixes.apply(prefix, rawLoginProcessing);
        String assertionOptionsUrl = UrlPrefixes.apply(prefix, rawAssertionOptions);
        String loginPageUrl = UrlPrefixes.apply(prefix, rawLoginProcessing);

        DefaultPasskeyLoginPageGeneratingFilter loginPageFilter =
                new DefaultPasskeyLoginPageGeneratingFilter(loginPageUrl, assertionOptionsUrl, loginProcessingUrl);
        if (appContext != null) {
            loginPageFilter.setMessageSource(appContext);
            loginPageFilter.setLocaleSource(appContext);
        }
        http.addFilterBefore(loginPageFilter, UsernamePasswordAuthenticationFilter.class);

        MediaTypeRequestMatcher htmlMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
        htmlMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
        RequestMatcher notXhr = new NegatedRequestMatcher(
                new RequestHeaderRequestMatcher("X-Requested-With", "XMLHttpRequest"));
        RequestMatcher browserMatcher = new AndRequestMatcher(notXhr, htmlMatcher);
        http.exceptionHandling(eh -> eh.defaultAuthenticationEntryPointFor(
                new LoginUrlAuthenticationEntryPoint(loginPageUrl), browserMatcher));
    }

}

