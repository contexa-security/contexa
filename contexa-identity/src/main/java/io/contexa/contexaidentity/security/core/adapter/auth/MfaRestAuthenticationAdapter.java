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
import io.contexa.contexaidentity.security.core.dsl.configurer.impl.MfaRestAuthenticationConfigurer;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.context.SecurityContextRepository;

public final class MfaRestAuthenticationAdapter extends BaseRestAuthenticationAdapter<MfaRestAuthenticationConfigurer<HttpSecurity>> {

    @Override
    public String getId() {
        return AuthType.MFA_REST.name().toLowerCase(Locale.ROOT);
    }

    @Override
    protected MfaRestAuthenticationConfigurer createConfigurer() {
        return new MfaRestAuthenticationConfigurer();
    }

    @Override
    protected void configureRestAuthentication(MfaRestAuthenticationConfigurer configurer,
                                               RestOptions opts,
                                               PlatformAuthenticationSuccessHandler successHandler,
                                               PlatformAuthenticationFailureHandler failureHandler) {
        configurer.loginProcessingUrl(opts.getLoginProcessingUrl())
                .successHandler(successHandler)
                .failureHandler(failureHandler);
    }

    @Override
    protected void applySecurityContextRepository(MfaRestAuthenticationConfigurer configurer,
                                                  SecurityContextRepository repository) {
        configurer.securityContextRepository(repository);
    }
}