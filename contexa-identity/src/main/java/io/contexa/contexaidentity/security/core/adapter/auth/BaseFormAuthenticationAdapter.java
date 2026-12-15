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

import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacore.security.AISessionSecurityContextRepository;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;

@Slf4j
public abstract class BaseFormAuthenticationAdapter<T extends AbstractHttpConfigurer<T, HttpSecurity>>
        extends AbstractAuthenticationAdapter<FormOptions> {

    @Override
    public int getOrder() {
        return 100;
    }

    @Override
    protected void configureHttpSecurity(HttpSecurity http, FormOptions opts,
                                         AuthenticationFlowConfig currentFlow,
                                         PlatformAuthenticationSuccessHandler successHandler,
                                         PlatformAuthenticationFailureHandler failureHandler) throws Exception {

        T configurer = createConfigurer();
        StateType stateType = resolveStateType(http, currentFlow);
        ApplicationContext applicationContext = http.getSharedObject(PlatformContext.class).applicationContext();

        if (http.getConfigurer(configurer.getClass()) != null) {
            // Spring Security keeps one configurer of a kind: the one of this flow takes the place of the one applied
            // before it, which is the application's own formLogin(...) in the global customizer. Its settings were
            // dropped without a word, so the start says where they belong.
            log.warn("Flow '{}': the form login written in the global customizer (http.formLogin(...)) is replaced by "
                            + "this flow's own, and its settings are not used. Write them in the flow: "
                            + "form(form -> form.loginPage(...).failureUrl(...)) or form.rawFormLogin(...).",
                    currentFlow != null ? currentFlow.getTypeName() : "?");
        }

        http.with(configurer, config -> {
            configureFormAuthentication(config, opts, successHandler, failureHandler);
            configureSecurityContext(config, opts, http, stateType);
            useContexaSignIn(config, http, applicationContext);
        });
    }

    /**
     * Gives the configurer's filter Contexa's own password sign-in ({@link ContexaPasswordSignIn}) where its filter would
     * take the chain's manager. A configurer of Contexa's that already asks for it does nothing here.
     */
    protected void useContexaSignIn(T configurer, HttpSecurity http, ApplicationContext applicationContext) {
    }

    protected abstract T createConfigurer();

    protected abstract void configureFormAuthentication(T configurer, FormOptions opts,
                                                        PlatformAuthenticationSuccessHandler successHandler,
                                                        PlatformAuthenticationFailureHandler failureHandler);

    /**
     * Common security context configuration for all form-based adapters.
     * Subclasses can override applySecurityContextRepository to bridge different configurer APIs.
     */
    protected void configureSecurityContext(T configurer, FormOptions opts, HttpSecurity http, StateType stateType) {
        if (stateType != StateType.SESSION) {
            // A token state never stores the login in the HTTP session; during MFA the primary proof is
            // restored per request from the factor context, and the completed login travels as a token.
            applySecurityContextRepository(configurer, opts.getSecurityContextRepository() != null
                    ? opts.getSecurityContextRepository()
                    : new RequestAttributeSecurityContextRepository());
            return;
        }
        SecurityContextRepository existing = http.getSharedObject(SecurityContextRepository.class);
        if (existing instanceof AISessionSecurityContextRepository) {
            SecurityContextRepository requested = opts.getSecurityContextRepository();
            if (requested != null && requested != existing) {
                AuthenticationFlowConfig flow = http.getSharedObject(AuthenticationFlowConfig.class);
                log.warn("Flow '{}': custom securityContextRepository ({}) configured on adapter '{}' is ignored in "
                                + "SESSION state because AISessionSecurityContextRepository is active and must remain in place.",
                        flow != null ? flow.getTypeName() : "?",
                        requested.getClass().getName(),
                        getId());
            }
            applySecurityContextRepository(configurer, existing);
        } else if (opts.getSecurityContextRepository() != null) {
            applySecurityContextRepository(configurer, opts.getSecurityContextRepository());
        } else {
            applySecurityContextRepository(configurer, new HttpSessionSecurityContextRepository());
        }
    }

    protected abstract void applySecurityContextRepository(T configurer, SecurityContextRepository repository);
}
