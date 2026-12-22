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
package io.contexa.contexaidentity.security.core.bootstrap.customizer;

import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexacore.security.ContexaUserStore;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.zerotrust.stepup.ContexaPasskeyStores;
import io.contexa.contexaidentity.security.filter.ContexaWebAuthnRegistrationPageFilter;
import io.contexa.contexaidentity.security.filter.ContexaWebAuthnResourceFilter;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.handler.*;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import jakarta.servlet.Filter;
import java.util.List;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpMethod;
import org.springframework.lang.Nullable;
import io.contexa.contexaidentity.security.handler.login.LoginFactsSuccessHandler;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.AbstractAuthenticationProcessingFilter;
import org.springframework.security.web.authentication.HttpMessageConverterAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.session.NullAuthenticatedSessionStrategy;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.authentication.ui.DefaultResourcesFilter;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.webauthn.authentication.PublicKeyCredentialRequestOptionsFilter;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.registration.PublicKeyCredentialCreationOptionsFilter;
import org.springframework.security.web.webauthn.registration.WebAuthnRegistrationFilter;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.util.StringUtils;

/**
 * Applies per-flow URL prefix to WebAuthn (Passkey) filters.
 * Also handles WebAuthn handler replacement and registration page replacement.
 *
 * Targets: WebAuthnAuthenticationFilter, PublicKeyCredentialRequestOptionsFilter,
 *          PublicKeyCredentialCreationOptionsFilter, WebAuthnRegistrationFilter
 */
@Slf4j
public class PasskeyFilterCustomizer extends AbstractFilterCustomizer {

    /**
     * Apply per-flow URLs to all WebAuthn filters.
     *
     * @param context PasskeyCustomizerContext containing passkeyOpts and authProps
     */
    @Override
    public void customize(DefaultSecurityFilterChain builtChain, AuthUrlProvider flowUrlProvider, Object context) {
        PasskeyCustomizerContext ctx = (PasskeyCustomizerContext) context;

        for (Filter filter : getFilters(builtChain)) {

            if (filter instanceof AbstractAuthenticationProcessingFilter authFilter && isWebAuthnAuth(filter)) {
                setMatcherIfPresent(authFilter, resolveLoginProcessing(flowUrlProvider, ctx.passkeyOpts(), ctx.authProps()));
            }

            if (filter instanceof PublicKeyCredentialRequestOptionsFilter optionsFilter) {
                String url = resolveAssertionOptions(flowUrlProvider, ctx.passkeyOpts(), ctx.authProps());
                if (StringUtils.hasText(url)) {
                    optionsFilter.setRequestMatcher(createPostMatcher(url));
                }
            }

            if (filter instanceof PublicKeyCredentialCreationOptionsFilter creationFilter) {
                String url = flowUrlProvider.getPasskeyRegistrationOptions();
                if (StringUtils.hasText(url)) {
                    creationFilter.setRequestMatcher(createPostMatcher(url));
                }
            }

            if (filter instanceof WebAuthnRegistrationFilter regFilter) {
                String url = flowUrlProvider.getPasskeyRegistrationProcessing();
                if (StringUtils.hasText(url)) {
                    regFilter.setRegisterCredentialMatcher(createPostMatcher(url));
                    regFilter.setRemoveCredentialMatcher(
                            PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.DELETE, url + "/{id}"));
                }
            }

            if (filter instanceof ContexaWebAuthnRegistrationPageFilter pageFilter) {
                String pageUrl = flowUrlProvider.getPasskeyRegistrationPage();
                if (StringUtils.hasText(pageUrl)) {
                    pageFilter.setRequestMatcher(createGetMatcher(pageUrl));
                }
                String regUrl = flowUrlProvider.getPasskeyRegistrationProcessing();
                if (StringUtils.hasText(regUrl)) {
                    pageFilter.setDeleteActionBase(regUrl);
                    String jsPath = regUrl.replace("/webauthn/register", "/login/webauthn.js");
                    pageFilter.setWebauthnJsPath(jsPath);
                    String urlPrefix = regUrl.replace("/webauthn/register", "");
                    if (StringUtils.hasText(urlPrefix)) {
                        pageFilter.setWebauthnContextPath(urlPrefix);
                    }
                }
            }

            if (filter instanceof DefaultResourcesFilter resFilter
                    && resFilter.toString().contains("spring-security-webauthn.js")) {
                String regUrl = flowUrlProvider.getPasskeyRegistrationProcessing();
                if (StringUtils.hasText(regUrl)) {
                    String jsServingPath = regUrl.replace("/webauthn/register", "/login/webauthn.js");
                    int idx = getFilters(builtChain).indexOf(filter);
                    if (idx >= 0) {
                        getFilters(builtChain).set(idx, ContexaWebAuthnResourceFilter.create(jsServingPath));
                    }
                }
            }
        }
    }

    /**
     * Apply per-flow authentication and assertion options URLs for a standalone (non-MFA) passkey flow.
     */
    public void customizeSingle(DefaultSecurityFilterChain builtChain,
                                @Nullable PasskeyOptions passkeyOpts,
                                AuthContextProperties authProps) {
        String loginUrl = (passkeyOpts != null && StringUtils.hasText(passkeyOpts.getLoginProcessingUrl()))
                ? passkeyOpts.getLoginProcessingUrl()
                : authProps.getUrls().getSingle().getPasskey().getLoginProcessing();
        String assertionUrl = (passkeyOpts != null && StringUtils.hasText(passkeyOpts.getAssertionOptionsEndpoint()))
                ? passkeyOpts.getAssertionOptionsEndpoint()
                : authProps.getUrls().getSingle().getPasskey().getAssertionOptions();

        for (Filter filter : getFilters(builtChain)) {
            if (filter instanceof AbstractAuthenticationProcessingFilter authFilter && isWebAuthnAuth(filter)) {
                setMatcherIfPresent(authFilter, loginUrl);
            }
            if (filter instanceof PublicKeyCredentialRequestOptionsFilter optionsFilter && StringUtils.hasText(assertionUrl)) {
                optionsFilter.setRequestMatcher(createPostMatcher(assertionUrl));
            }
        }
    }

    /**
     * Replace WebAuthn authentication handlers (success/failure).
     */
    public void replaceHandlers(DefaultSecurityFilterChain builtChain,
                                 AuthenticationFlowConfig flowConfig,
                                 ApplicationContext appContext,
                                 boolean isMfaFlow) {
        replaceHandlers(builtChain, flowConfig, appContext, isMfaFlow, null);
    }

    /**
     * Replace WebAuthn authentication handlers (success/failure), and give the filter the session strategy of its
     * chain where the flow keeps its sign-in in the session.
     *
     * @param sessionStrategy the session strategy of the chain; {@code null} leaves the filter's own
     */
    public void replaceHandlers(DefaultSecurityFilterChain builtChain,
                                 AuthenticationFlowConfig flowConfig,
                                 ApplicationContext appContext,
                                 boolean isMfaFlow,
                                 @Nullable SessionAuthenticationStrategy sessionStrategy) {
        replaceHandlers(builtChain, flowConfig, appContext, isMfaFlow, sessionStrategy, null);
    }

    /**
     * Replace WebAuthn authentication handlers (success/failure), and bind the chain's session strategy and
     * {@link SecurityContextRepository} for {@link StateType#SESSION} flows so {@code WebAuthnAuthenticationFilter}
     * never falls back to a default {@code HttpSessionSecurityContextRepository} writing {@code SPRING_SECURITY_CONTEXT}.
     */
    public void replaceHandlers(DefaultSecurityFilterChain builtChain,
                                 AuthenticationFlowConfig flowConfig,
                                 ApplicationContext appContext,
                                 boolean isMfaFlow,
                                 @Nullable SessionAuthenticationStrategy sessionStrategy,
                                 @Nullable SecurityContextRepository chainRepository) {

        for (Filter filter : getFilters(builtChain)) {
            if (filter instanceof AbstractAuthenticationProcessingFilter authFilter && isWebAuthnAuth(filter)) {
                try {
                    AuthContextProperties authProps = appContext.getBean(AuthContextProperties.class);
                    StateType stateType = (flowConfig.getStateConfig() != null && flowConfig.getStateConfig().stateType() != null) ?
                            flowConfig.getStateConfig().stateType() : authProps.getStateType();

                    PlatformAuthenticationSuccessHandler successHandler;
                    PlatformAuthenticationFailureHandler failureHandler;

                    if (isMfaFlow) {
                        successHandler = appContext.getBean(MfaFactorProcessingSuccessHandler.class);
                        failureHandler = appContext.getBean(UnifiedAuthenticationFailureHandler.class);
                    } else {
                        if (stateType == StateType.SESSION) {
                            successHandler = null;
                            failureHandler = null;
                        } else {
                            successHandler = appContext.getBean(OAuth2SingleAuthSuccessHandler.class);
                            failureHandler = appContext.getBean(OAuth2SingleAuthFailureHandler.class);
                        }
                    }
                    // The passkey step's own handlers of the application, for its requests only (as the other steps).
                    PasskeyOptions passkeyOptions = passkeyOptionsOf(flowConfig);
                    PlatformAuthenticationFailureHandler failureDelegate =
                            passkeyOptions != null ? passkeyOptions.getFailureHandler() : null;
                    if (failureDelegate == null
                            && isMfaFlow
                            && flowConfig.getMfaFailureHandler() instanceof PlatformAuthenticationFailureHandler flowFailure) {
                        failureDelegate = flowFailure;
                    }
                    successHandler = StepScopedSuccessHandler.of(successHandler,
                            passkeyOptions != null ? passkeyOptions.getSuccessHandler() : null);
                    failureHandler = StepScopedFailureHandler.of(failureHandler, failureDelegate);

                    boolean contexaAccounts = ContexaSignInRealm.signsInContexaAccounts(flowConfig, appContext);
                    SessionAuthenticationStrategy strategy = null;
                    if (stateType != StateType.SESSION) {
                        authFilter.setSecurityContextRepository(new RequestAttributeSecurityContextRepository());
                    } else {
                        if (chainRepository != null) {
                            authFilter.setSecurityContextRepository(chainRepository);
                        }
                        if (sessionStrategy != null) {
                            // Spring Security's passkey configurer builds its filter without the session strategy its other
                            // sign-in filters get: a passkey sign-in kept the session id the browser came with, and the
                            // limit of sessions did not count it.
                            UserDetailsService realmStore = contexaAccounts
                                    ? ContexaUserStore.forSignIn(appContext)
                                    : ContexaUserStore.of(appContext);
                            strategy = new PasskeySessionAuthenticationStrategy(sessionStrategy, realmStore);
                        }
                    }
                    if (isMfaFlow) {
                        strategy = new PasskeyStepUserSessionStrategy(appContext.getBean(MfaStateMachineIntegrator.class),
                                strategy != null ? strategy : new NullAuthenticatedSessionStrategy());
                    }
                    if (strategy != null) {
                        authFilter.setSessionAuthenticationStrategy(strategy);
                    }
                    if (isMfaFlow) {
                        authFilter.setAuthenticationSuccessHandler(successHandler);
                    } else {
                        // Single-factor session passkey login keeps Spring's default response; the passkey filter
                        // builds its own provider, so the login facts are recorded in front of that handler. Only flows
                        // signing in Contexa's own accounts convert the principal to UnifiedCustomUserDetails.
                        SecurityContextRepository persistRepository = stateType == StateType.SESSION ? chainRepository : null;
                        authFilter.setAuthenticationSuccessHandler(PasskeyAuthentications.asContexaAccountFirst(
                                successHandler != null ? successHandler
                                        : new LoginFactsSuccessHandler(new HttpMessageConverterAuthenticationSuccessHandler()),
                                contexaAccounts,
                                persistRepository));
                    }
                    if (failureHandler != null) {
                        authFilter.setAuthenticationFailureHandler(failureHandler);
                    }
                    return;

                } catch (Exception e) {
                    throw new IllegalStateException(
                            "Failed to replace WebAuthn handlers for flow: " + flowConfig.getTypeName(), e);
                }
            }
        }

        log.error("WebAuthnAuthenticationFilter not found in filter chain for flow: {}. " +
                        "Passkey authentication may not work properly without custom handlers.",
                flowConfig.getTypeName());
    }

    /**
     * Replace DefaultWebAuthnRegistrationPageGeneratingFilter with Contexa version, reading the passkeys the flow's
     * {@code webAuthn()} was given: Contexa's held ones on a flow of Contexa's accounts, else the only beans of their types.
     * Without either, Spring Security's page stays, on the repositories its configurer made.
     */
    public void replaceRegistrationPage(DefaultSecurityFilterChain builtChain, AuthenticationFlowConfig flowConfig,
                                        ApplicationContext appContext) {
        try {
            ContexaPasskeyStores stores = passkeyStoresOf(flowConfig, appContext);
            if (stores == null) {
                log.error("No passkey repositories for the registration page of flow {}; Spring Security's page is kept",
                        flowConfig.getTypeName());
                return;
            }
            ContexaWebAuthnRegistrationPageFilter contexaFilter =
                    new ContexaWebAuthnRegistrationPageFilter(stores.userEntities(), stores.userCredentials());
            contexaFilter.setMessageSource(appContext);

            List<Filter> filters = builtChain.getFilters();
            for (int i = 0; i < filters.size(); i++) {
                if (filters.get(i).getClass().getSimpleName().equals("DefaultWebAuthnRegistrationPageGeneratingFilter")) {
                    filters.set(i, contexaFilter);
                    return;
                }
            }
        } catch (Exception e) {
            log.error("Failed to replace DefaultWebAuthnRegistrationPageGeneratingFilter with Contexa version", e);
        }
    }

    /** The rule {@code BasePasskeyAuthenticationAdapter} hands the flow's {@code webAuthn()} its passkeys by. */
    @Nullable
    private static ContexaPasskeyStores passkeyStoresOf(AuthenticationFlowConfig flowConfig, ApplicationContext appContext) {
        if (ContexaSignInRealm.signsInContexaAccounts(flowConfig, appContext)
                && appContext.containsBean(ContexaPasskeyStores.BEAN_NAME)
                && appContext.getBean(ContexaPasskeyStores.BEAN_NAME) instanceof ContexaPasskeyStores held) {
            return held;
        }
        PublicKeyCredentialUserEntityRepository userEntities =
                appContext.getBeanProvider(PublicKeyCredentialUserEntityRepository.class).getIfUnique();
        UserCredentialRepository userCredentials = appContext.getBeanProvider(UserCredentialRepository.class).getIfUnique();
        return userEntities != null && userCredentials != null ? new ContexaPasskeyStores(userEntities, userCredentials) : null;
    }

    @Nullable
    private static PasskeyOptions passkeyOptionsOf(AuthenticationFlowConfig flowConfig) {
        for (AuthenticationStepConfig step : flowConfig.getStepConfigs()) {
            if (step.getOption(AuthenticationStepConfig.OPTIONS_KEY) instanceof PasskeyOptions options) {
                return options;
            }
        }
        return null;
    }

    private boolean isWebAuthnAuth(Filter filter) {
        String name = filter.getClass().getSimpleName();
        return name.contains("WebAuthn") && !name.contains("Registration");
    }

    private String resolveLoginProcessing(AuthUrlProvider flowProvider, PasskeyOptions opts, AuthContextProperties props) {
        if (flowProvider != null) return flowProvider.getPasskeyLoginProcessing();
        if (opts != null && StringUtils.hasText(opts.getLoginProcessingUrl())) return opts.getLoginProcessingUrl();
        return props.getUrls().getFactors().getPasskey().getLoginProcessing();
    }

    private String resolveAssertionOptions(AuthUrlProvider flowProvider, PasskeyOptions opts, AuthContextProperties props) {
        if (flowProvider != null) return flowProvider.getPasskeyAssertionOptions();
        if (opts != null && StringUtils.hasText(opts.getAssertionOptionsEndpoint())) return opts.getAssertionOptionsEndpoint();
        return props.getUrls().getFactors().getPasskey().getAssertionOptions();
    }

    public record PasskeyCustomizerContext(PasskeyOptions passkeyOpts, AuthContextProperties authProps) {}
}
