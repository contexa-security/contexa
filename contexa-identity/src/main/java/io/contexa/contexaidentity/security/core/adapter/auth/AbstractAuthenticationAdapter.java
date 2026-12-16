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

import io.contexa.contexacore.security.AISessionSecurityContextRepository;
import io.contexa.contexaidentity.security.handler.StepScopedFailureHandler;
import io.contexa.contexaidentity.security.handler.StepScopedSuccessHandler;
import io.contexa.contexaidentity.security.core.adapter.AuthenticationAdapter;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.config.StateConfig;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.option.AuthenticationProcessingOptions;
import io.contexa.contexaidentity.security.core.dsl.option.OttOptions;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexaidentity.security.handler.*;
import io.contexa.contexacommon.properties.AuthContextProperties;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.context.ApplicationContext;
import org.springframework.lang.Nullable;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.ExceptionHandlingConfigurer;
import org.springframework.security.config.annotation.web.configurers.WebAuthnConfigurer;
import org.springframework.security.config.annotation.web.configurers.ott.OneTimeTokenLoginConfigurer;
import org.springframework.security.web.authentication.ott.OneTimeTokenGenerationSuccessHandler;
import io.contexa.contexacommon.security.HeldBean;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.util.Assert;
import org.springframework.util.CollectionUtils;

import java.util.List;

@Slf4j
public abstract class AbstractAuthenticationAdapter<O extends AuthenticationProcessingOptions> implements AuthenticationAdapter {

    private static final SecurityContextRepository SESSION_CONTEXT_REPOSITORY = new HttpSessionSecurityContextRepository();
    /** The flow of Contexa's administrators keeps every step of its sign-in under a key of its own, apart from the application's. */
    private static final SecurityContextRepository ADMIN_SESSION_CONTEXT_REPOSITORY = adminSessionContextRepository();

    private static SecurityContextRepository adminSessionContextRepository() {
        HttpSessionSecurityContextRepository repository = new HttpSessionSecurityContextRepository();
        repository.setSpringSecurityContextKey(ContexaAdminRealm.CONTEXT_KEY);
        return repository;
    }

    private static SecurityContextRepository sessionContextRepository(@Nullable AuthenticationFlowConfig flow) {
        return ContexaSignInRealm.isAdminFlow(flow) ? ADMIN_SESSION_CONTEXT_REPOSITORY : SESSION_CONTEXT_REPOSITORY;
    }

    protected abstract void configureHttpSecurity(HttpSecurity http, O options,
                                                  AuthenticationFlowConfig currentFlow,
                                                  PlatformAuthenticationSuccessHandler successHandler,
                                                  PlatformAuthenticationFailureHandler failureHandler) throws Exception;

    protected void configureHttpSecurityForOtt(HttpSecurity http, OttOptions options,
                                               OneTimeTokenGenerationSuccessHandler ottSuccessHandler,
                                               PlatformAuthenticationSuccessHandler successHandler,
                                               PlatformAuthenticationFailureHandler failureHandler) throws Exception {
        if (!(this instanceof OttAuthenticationAdapter)) {
            throw new UnsupportedOperationException(
                    String.format("Feature %s is not an OTT feature and should not call configureHttpSecurityForOtt. " +
                            "This method must be overridden by OttAuthenticationAdapter.", getId())
            );
        }
    }

    @Override
    public void apply(HttpSecurity http, List<AuthenticationStepConfig> allStepsInCurrentFlow, StateConfig stateConfig) throws Exception {
        Assert.notNull(http, "HttpSecurity cannot be null");

        AuthenticationStepConfig myRelevantStepConfig = null;
        if (!CollectionUtils.isEmpty(allStepsInCurrentFlow)) {
            for (AuthenticationStepConfig step : allStepsInCurrentFlow) {
                if (getId().equalsIgnoreCase(step.getType())) {
                    myRelevantStepConfig = step;
                    break;
                }
            }
        }

        if (myRelevantStepConfig == null) {
            return;
        }
        AuthenticationFlowConfig currentFlow = http.getSharedObject(AuthenticationFlowConfig.class);
        O options = (O) myRelevantStepConfig.getOptions().get(AuthenticationStepConfig.OPTIONS_KEY);
        Assert.state(options != null,
                String.format("AuthenticationFeature [%s]: Options not found in AuthenticationStepConfig for type '%s'. " +
                        "Ensure XxxDslConfigurerImpl correctly builds and stores options.", getId(), myRelevantStepConfig.getType()));

        PlatformContext platformContext = http.getSharedObject(PlatformContext.class);
        Assert.state(platformContext != null, "PlatformContext not found in HttpSecurity shared objects. It must be set by the orchestrator.");
        ApplicationContext appContext = platformContext.applicationContext();
        Assert.notNull(appContext, "ApplicationContext from PlatformContext cannot be null");

        StateConfig resolvedStateConfig = (stateConfig != null) ? stateConfig :
                (currentFlow != null && currentFlow.getStateConfig() != null) ? currentFlow.getStateConfig() : null;

        StateType stateType = determineStateType(resolvedStateConfig, appContext);

        SecurityContextRepository securityContextRepository = resolveSecurityContextRepository(
                stateType, currentFlow, myRelevantStepConfig, allStepsInCurrentFlow, options
        );

        // For a token state the chain repository is decided once by the state adapter, which runs after every
        // authentication adapter; letting each factor overwrite it made the result depend on the factor order.
        if (stateType == StateType.SESSION) {
            if (http.getSharedObject(SecurityContextRepository.class) instanceof AISessionSecurityContextRepository) {
            } else if (securityContextRepository instanceof HttpSessionSecurityContextRepository) {
                http.setSharedObject(SecurityContextRepository.class, securityContextRepository);
            } else if (!(securityContextRepository instanceof NullSecurityContextRepository)) {
                http.setSharedObject(SecurityContextRepository.class, securityContextRepository);
            }
        }

        PlatformAuthenticationSuccessHandler successHandler = resolveSuccessHandler(options, currentFlow, myRelevantStepConfig, allStepsInCurrentFlow, resolvedStateConfig, appContext);
        PlatformAuthenticationFailureHandler failureHandler = resolveFailureHandler(options, currentFlow, resolvedStateConfig, appContext);

        // The shared handlers serve every flow and every step: what this step sets on them (the application's
        // handlers, the default addresses) goes on a step scope around them, not on the shared beans, where the
        // step configured last decided for all.
        PlatformAuthenticationFailureHandler failureDelegate = options.getFailureHandler();
        if (failureDelegate == null
                && currentFlow != null
                && MfaFlowTypeUtils.isMfaFlow(currentFlow.getTypeName())
                && currentFlow.getMfaFailureHandler() instanceof PlatformAuthenticationFailureHandler flowFailure) {
            failureDelegate = flowFailure;
        }
        successHandler = StepScopedSuccessHandler.of(successHandler, options.getSuccessHandler());
        failureHandler = StepScopedFailureHandler.of(failureHandler, failureDelegate);

        OneTimeTokenGenerationSuccessHandler generationSuccessHandler;

        if (this instanceof BaseOttAuthenticationAdapter ottAdapter) {
            generationSuccessHandler = determineDefaultOttGenerationSuccessHandler(appContext);

            if (generationSuccessHandler == null) {
                log.error("AuthenticationFeature [{}]: CRITICAL - determineDefaultOttSuccessHandler returned null. This should not happen. Review BaseOttAuthenticationAdapter.determineDefaultOttSuccessHandler.", getId());
                throw new IllegalStateException("Unable to determine a valid OneTimeTokenGenerationSuccessHandler for OTT feature " + getId() +
                        ". Resolved successHandler was: " + (successHandler != null ? successHandler.getClass().getName() : "null") +
                        " and determineDefaultOttSuccessHandler also returned null.");
            }
            ottAdapter.configureHttpSecurityForOtt(http, (OttOptions) options, generationSuccessHandler, successHandler, failureHandler);
        } else {
            configureHttpSecurity(http, options, currentFlow, successHandler, failureHandler);
        }
        boolean passkeySignInBefore = http.getConfigurer(WebAuthnConfigurer.class) != null;
        boolean codeSignInBefore = http.getConfigurer(OneTimeTokenLoginConfigurer.class) != null;
        boolean exceptionHandlingBefore = http.getConfigurer(ExceptionHandlingConfigurer.class) != null;
        SecurityContextRepository repoBefore = stateType == StateType.SESSION
                ? http.getSharedObject(SecurityContextRepository.class) : null;
        options.applyCommonSecurityConfigs(http);
        if (repoBefore instanceof AISessionSecurityContextRepository aiRepo) {
            SecurityContextRepository repoAfter = http.getSharedObject(SecurityContextRepository.class);
            if (repoAfter != aiRepo) {
                log.warn("Flow '{}': rawHttp(...) on adapter '{}' attempted to replace AISessionSecurityContextRepository "
                                + "with {}; restoring AISessionSecurityContextRepository.",
                        currentFlow != null ? currentFlow.getTypeName() : "?",
                        getId(),
                        repoAfter != null ? repoAfter.getClass().getName() : "null");
                http.securityContext(sc -> sc.securityContextRepository(aiRepo));
                http.setSharedObject(SecurityContextRepository.class, aiRepo);
            }
        }
        if (currentFlow != null && MfaFlowTypeUtils.isMfaFlow(currentFlow.getTypeName())) {
            refuseASignInOfItsOwnInAnMfaStep(currentFlow,
                    !passkeySignInBefore && http.getConfigurer(WebAuthnConfigurer.class) != null,
                    !codeSignInBefore && http.getConfigurer(OneTimeTokenLoginConfigurer.class) != null);
            if (exceptionHandlingBefore && http.getConfigurer(ExceptionHandlingConfigurer.class) == null) {
                throw new IllegalStateException("rawHttp(...) of a step of MFA flow '" + currentFlow.getTypeName()
                        + "' cannot disable http.exceptionHandling(...): MFA flows require ExceptionHandlingConfigurer "
                        + "for entry points and access-denied routing.");
            }
        }

    }

    /**
     * Spring Security's passkey or one-time code sign-in written in the {@code rawHttp} of an MFA step is a sign-in of
     * its own at Spring's addresses: it lets a person in with the passkey or the mail code alone, past the password and
     * the factors of the flow.
     */
    private static void refuseASignInOfItsOwnInAnMfaStep(AuthenticationFlowConfig flow, boolean passkey, boolean code) {
        if (passkey || code) {
            throw new IllegalStateException("rawHttp(...) of a step of MFA flow '" + flow.getTypeName() + "' cannot add "
                    + (passkey ? "http.webAuthn(...)" : "http.oneTimeTokenLogin(...)") + ": that sign-in lets a person "
                    + "in with the " + (passkey ? "passkey" : "mail code") + " alone, without the factors of the flow. "
                    + "Use the flow's " + (passkey ? "passkey(...)" : "ott(...)") + " factor, or a single "
                    + (passkey ? "passkey" : "ott") + " flow for that sign-in.");
        }
    }

    protected PlatformAuthenticationSuccessHandler resolveSuccessHandler(
            O options, @Nullable AuthenticationFlowConfig currentFlow,
            AuthenticationStepConfig myStepConfig, @Nullable List<AuthenticationStepConfig> allSteps,
            @Nullable StateConfig stateConfig,
            ApplicationContext appContext) {

        boolean isMfaFlow = (currentFlow != null && MfaFlowTypeUtils.isMfaFlow(currentFlow.getTypeName()));

        if (isMfaFlow) {
            if (allSteps != null) {
                int currentStepIndex = allSteps.indexOf(myStepConfig);
                Assert.state(currentStepIndex >= 0,
                        String.format("AuthenticationFeature [%s]: Step config not found in allSteps list. This indicates a configuration mismatch.", getId()));
                boolean isFirstStepInMfaFlow = (currentStepIndex == 0);

                if (isFirstStepInMfaFlow) {
                    return appContext.getBean(PrimaryAuthenticationSuccessHandler.class);
                } else {
                    return appContext.getBean(MfaFactorProcessingSuccessHandler.class);
                }
            }
            log.error("AuthenticationFeature [{}]: MFA flow detected but allSteps is null, returning PrimaryAuthenticationSuccessHandler as fallback", getId());
            return appContext.getBean(PrimaryAuthenticationSuccessHandler.class);
        } else {
            return resolveNonMfaSuccessHandler(determineStateType(stateConfig, appContext), appContext);
        }
    }

    protected PlatformAuthenticationSuccessHandler resolveNonMfaSuccessHandler(StateType stateType, ApplicationContext appContext) {
        if (stateType == StateType.SESSION) {
            return null;
        }
        return appContext.getBean(OAuth2SingleAuthSuccessHandler.class);
    }

    protected PlatformAuthenticationFailureHandler resolveFailureHandler(
            O options, @Nullable AuthenticationFlowConfig currentFlow,
            @Nullable StateConfig stateConfig,
            ApplicationContext appContext) {

        boolean isMfaFlow = (currentFlow != null && MfaFlowTypeUtils.isMfaFlow(currentFlow.getTypeName()));

        if (isMfaFlow) {
            return appContext.getBean(UnifiedAuthenticationFailureHandler.class);
        } else {
            return resolveNonMfaFailureHandler(determineStateType(stateConfig, appContext), appContext);
        }
    }

    protected PlatformAuthenticationFailureHandler resolveNonMfaFailureHandler(StateType stateType, ApplicationContext appContext) {
        if (stateType == StateType.SESSION) {
            return null;
        }
        return appContext.getBean(OAuth2SingleAuthFailureHandler.class);
    }

    /**
     * Resolves the state type of the flow that is being configured on the given chain.
     */
    protected StateType resolveStateType(HttpSecurity http, @Nullable AuthenticationFlowConfig currentFlow) {
        PlatformContext platformContext = http.getSharedObject(PlatformContext.class);
        Assert.state(platformContext != null, "PlatformContext not found in HttpSecurity shared objects.");
        return determineStateType(currentFlow != null ? currentFlow.getStateConfig() : null,
                platformContext.applicationContext());
    }

    protected StateType determineStateType(@Nullable StateConfig stateConfig, ApplicationContext appContext) {

        if (stateConfig != null && stateConfig.stateType() != null) {
            return stateConfig.stateType();
        }

        try {
            AuthContextProperties properties = appContext.getBean(AuthContextProperties.class);
            return properties.getStateType();
        } catch (Exception e) {
            log.error("Failed to get AuthContextProperties, using JWT as default StateType", e);
            return StateType.OAUTH2;
        }
    }

    protected SecurityContextRepository resolveSecurityContextRepository(
            StateType stateType,
            @Nullable AuthenticationFlowConfig currentFlow,
            AuthenticationStepConfig myStepConfig,
            @Nullable List<AuthenticationStepConfig> allSteps, O options) {

        boolean isMfaFlow = (currentFlow != null && MfaFlowTypeUtils.isMfaFlow(currentFlow.getTypeName()));

        if (isMfaFlow) {
            if (allSteps != null) {
                int currentStepIndex = allSteps.indexOf(myStepConfig);
                Assert.state(currentStepIndex >= 0,
                        String.format("AuthenticationFeature [%s]: Step config not found in allSteps list for security context resolution.", getId()));
                boolean isFinalStepInMfaFlow = (currentStepIndex == allSteps.size() - 1);

                if (isFinalStepInMfaFlow) {
                    return getSecurityContextRepository(stateType, options, currentFlow);
                } else {
                    if (options.getSecurityContextRepository() != null) {
                        return options.getSecurityContextRepository();
                    }
                    return sessionContextRepository(currentFlow);
                }
            }

            log.error("AuthenticationFeature [{}]: MFA flow detected but allSteps is null, using HttpSessionSecurityContextRepository as fallback", getId());
            return sessionContextRepository(currentFlow);
        } else {
            return getSecurityContextRepository(stateType, options, currentFlow);
        }
    }

    private static <O extends AuthenticationProcessingOptions> @NonNull SecurityContextRepository getSecurityContextRepository(StateType stateType, O options,
                                                                                                                        @Nullable AuthenticationFlowConfig flow) {
        if (options.getSecurityContextRepository() != null) {
            return options.getSecurityContextRepository();
        }
        if (stateType == StateType.SESSION) {
            return sessionContextRepository(flow);
        } else {
            return new NullSecurityContextRepository();
        }
    }

    protected OneTimeTokenGenerationSuccessHandler determineDefaultOttGenerationSuccessHandler(ApplicationContext appContext) {
        try {
            // held where Spring's one-time token login of the application must not find it by type
            Object handler = appContext.getBean("contexaOneTimeTokenCreationSuccessHandler");
            if (handler instanceof HeldBean<?> holder && holder.get() instanceof OneTimeTokenGenerationSuccessHandler held) {
                return held;
            }
            return (OneTimeTokenGenerationSuccessHandler) handler;
        } catch (Exception e) {
            String errorMessage = String.format("Default OneTimeTokenGenerationSuccessHandler bean ('contexaOneTimeTokenCreationSuccessHandler' or specific OTT handler) not found for OTT feature: %s. This is a critical configuration error.", getId());
            log.error(errorMessage, e);
            throw new IllegalStateException(errorMessage, e);
        }
    }
}
