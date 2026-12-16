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
package io.contexa.contexaidentity.security.core.bootstrap;

import io.contexa.contexaidentity.security.core.bootstrap.customizer.*;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.lang.Nullable;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.context.SecurityContextRepository;

/**
 * Orchestrates post-build customization of SecurityFilterChain filters.
 * Delegates to specialized customizers for each filter type.
 *
 * Responsibilities:
 * 1. Apply per-flow URL prefix to all authentication filter RequestMatchers
 * 2. Replace WebAuthn handlers (success/failure)
 * 3. Replace DefaultWebAuthnRegistrationPageGeneratingFilter with Contexa version
 * 4. Inject per-flow AuthUrlProvider into DefaultMfaPageGeneratingFilter
 */
@Slf4j
public class SecurityFilterChainCustomizer {

    private final PrimaryAuthFilterCustomizer primaryAuthCustomizer = new PrimaryAuthFilterCustomizer();
    private final PasskeyFilterCustomizer passkeyCustomizer = new PasskeyFilterCustomizer();
    private final OttFilterCustomizer ottCustomizer = new OttFilterCustomizer();
    private final MfaPageFilterCustomizer pageCustomizer = new MfaPageFilterCustomizer();
    private final LogoutFilterCustomizer logoutCustomizer = new LogoutFilterCustomizer();

    public void customize(DefaultSecurityFilterChain builtChain,
                          AuthenticationFlowConfig flowConfig,
                          ApplicationContext appContext) {
        customize(builtChain, flowConfig, appContext, null);
    }

    /**
     * @param sessionStrategy the session strategy of the chain as its {@code HttpSecurity} shares it, for the filters
     *                        Spring Security's configurers build without it; {@code null} leaves them as they are
     */
    public void customize(DefaultSecurityFilterChain builtChain,
                          AuthenticationFlowConfig flowConfig,
                          ApplicationContext appContext,
                          @Nullable SessionAuthenticationStrategy sessionStrategy) {
        customize(builtChain, flowConfig, appContext, sessionStrategy, null);
    }

    /**
     * @param sessionStrategy the session strategy of the chain as its {@code HttpSecurity} shares it
     * @param chainRepository the {@link SecurityContextRepository} of the chain as its {@code HttpSecurity} shares it
     */
    public void customize(DefaultSecurityFilterChain builtChain,
                          AuthenticationFlowConfig flowConfig,
                          ApplicationContext appContext,
                          @Nullable SessionAuthenticationStrategy sessionStrategy,
                          @Nullable SecurityContextRepository chainRepository) {

        boolean isMfaFlow = MfaFlowTypeUtils.isMfaFlow(flowConfig.getTypeName());
        AuthUrlProvider flowUrlProvider = resolveFlowUrlProvider(flowConfig, appContext);

        AuthenticationStepConfig passkeyStep = findStep(flowConfig, AuthType.PASSKEY, AuthType.MFA_PASSKEY);
        if (passkeyStep != null) {
            passkeyCustomizer.replaceHandlers(builtChain, flowConfig, appContext, isMfaFlow, sessionStrategy, chainRepository);
            passkeyCustomizer.replaceRegistrationPage(builtChain, flowConfig, appContext);
            if (!isMfaFlow) {
                AuthContextProperties authProps = appContext.getBean(AuthContextProperties.class);
                PasskeyOptions passkeyOpts = extractPasskeyOptions(passkeyStep);
                passkeyCustomizer.customizeSingle(builtChain, passkeyOpts, authProps);
            }
        }

        if (isMfaFlow && flowUrlProvider != null) {
            primaryAuthCustomizer.customize(builtChain, flowUrlProvider, null);

            if (passkeyStep != null) {
                AuthContextProperties authProps = appContext.getBean(AuthContextProperties.class);
                PasskeyOptions passkeyOpts = extractPasskeyOptions(passkeyStep);
                passkeyCustomizer.customize(builtChain, flowUrlProvider,
                        new PasskeyFilterCustomizer.PasskeyCustomizerContext(passkeyOpts, authProps));
            }

            if (findStep(flowConfig, AuthType.OTT, AuthType.MFA_OTT) != null) {
                ottCustomizer.customize(builtChain, flowUrlProvider, null);
            }

            pageCustomizer.customize(builtChain, flowUrlProvider, null);
            logoutCustomizer.customize(builtChain, flowUrlProvider, null);
        }
    }

    private AuthenticationStepConfig findStep(AuthenticationFlowConfig flowConfig, AuthType... types) {
        return flowConfig.getStepConfigs().stream()
                .filter(step -> {
                    for (AuthType type : types) {
                        if (type.name().equalsIgnoreCase(step.getType())) return true;
                    }
                    return false;
                })
                .findFirst()
                .orElse(null);
    }

    private PasskeyOptions extractPasskeyOptions(AuthenticationStepConfig passkeyStep) {
        Object optionsObj = passkeyStep.getOptions().get(AuthenticationStepConfig.OPTIONS_KEY);
        return optionsObj instanceof PasskeyOptions opts ? opts : null;
    }

    private AuthUrlProvider resolveFlowUrlProvider(AuthenticationFlowConfig flowConfig, ApplicationContext appContext) {
        try {
            MfaFlowUrlRegistry registry = appContext.getBean(MfaFlowUrlRegistry.class);
            return registry.getProvider(flowConfig.getTypeName());
        } catch (Exception e) {
            return null;
        }
    }
}
