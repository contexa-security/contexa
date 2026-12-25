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

import java.util.Locale;
import io.contexa.contexacommon.domain.EventTimeZone;
import java.time.Instant;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPasskeyRegistrationIntent;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPendingSessionMarker;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.security.AISessionSecurityContextRepository;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaOwnObjects;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexacore.security.zerotrust.ZeroTrustAuthenticationToken;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import org.springframework.beans.factory.ObjectProvider;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContextAttributes;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.handler.login.LoginFactsDetails;
import io.contexa.contexaidentity.security.handler.login.LoginFactsRecorder;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.token.dto.TokenPair;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.zerotrust.ChallengeResolution;
import io.contexa.contexaidentity.security.zerotrust.SignInDecision;
import io.contexa.contexaidentity.security.zerotrust.ZeroTrustAccessControlFilter;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.slf4j.helpers.MessageFormatter;
import io.contexa.contexacommon.security.MfaPendingSession;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;

import java.io.IOException;
import java.time.LocalTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

@Slf4j
public abstract class AbstractMfaAuthenticationSuccessHandler extends AbstractTokenBasedSuccessHandler {

    public static final String NEXT_ACTION_PASSKEY_REGISTRATION = "PASSKEY_REGISTRATION";

    private final MfaSessionRepository sessionRepository;
    private final MfaStateMachineIntegrator stateMachineIntegrator;
    private final ZeroTrustEventPublisher zeroTrustEventPublisher;
    private final ZeroTrustActionRepository actionRedisRepository;
    private final SecurityLearningService securityLearningService;
    private final ApplicationContext applicationContext;
    private final AuthUrlProvider authUrlProvider;
    private final MfaFlowUrlRegistry mfaFlowUrlRegistry;
    private final IBlockedUserRecorder blockedUserRecorder;
    private final BlockMfaStateStore blockMfaStateStore;
    private final CentralAuditFacade centralAuditFacade;
    private final BlockingSignalBroadcaster blockingSignalBroadcaster;

    protected AbstractMfaAuthenticationSuccessHandler(TokenService tokenService,
                                                      AuthResponseWriter responseWriter,
                                                      MfaSessionRepository sessionRepository,
                                                      MfaStateMachineIntegrator stateMachineIntegrator,
                                                      AuthContextProperties authContextProperties,
                                                      ZeroTrustEventPublisher zeroTrustEventPublisher,
                                                      ZeroTrustActionRepository actionRedisRepository,
                                                      SecurityLearningService securityLearningService,
                                                      ApplicationContext applicationContext,
                                                      AuthUrlProvider authUrlProvider,
                                                      MfaFlowUrlRegistry mfaFlowUrlRegistry,
                                                      IBlockedUserRecorder blockedUserRecorder,
                                                      BlockMfaStateStore blockMfaStateStore,
                                                      CentralAuditFacade centralAuditFacade,
                                                      BlockingSignalBroadcaster blockingSignalBroadcaster) {
        super(tokenService, responseWriter, authContextProperties);
        this.sessionRepository = sessionRepository;
        this.stateMachineIntegrator = stateMachineIntegrator;
        this.zeroTrustEventPublisher = zeroTrustEventPublisher;
        this.actionRedisRepository = actionRedisRepository;
        this.securityLearningService = securityLearningService;
        this.applicationContext = applicationContext;
        this.authUrlProvider = authUrlProvider;
        this.mfaFlowUrlRegistry = mfaFlowUrlRegistry;
        this.blockedUserRecorder = blockedUserRecorder;
        this.blockMfaStateStore = blockMfaStateStore;
        this.centralAuditFacade = centralAuditFacade;
        this.blockingSignalBroadcaster = blockingSignalBroadcaster;
    }

    protected final void handleFinalAuthenticationSuccess(HttpServletRequest request,
                                                          HttpServletResponse response,
                                                          Authentication finalAuthentication,
                                                          @Nullable FactorContext factorContext) throws IOException {

        if (response.isCommitted()) {
            log.error("Response already committed for user: {}", finalAuthentication.getName());
            return;
        }

        // The login facts go on the final authentication before a token is issued or the session stores it.
        LoginFactsRecorder.recordFinal(finalAuthentication, request, factorContext);

        StateType stateType = determineStateType(factorContext);
        TokenTransportResult transportResult = null;

        if (stateType == StateType.OAUTH2) {
            String deviceId = factorContext != null
                    ? (String) factorContext.getAttribute(FactorContextAttributes.DeviceAndSession.DEVICE_ID)
                    : null;
            TokenPair tokenPair = createTokenPair(finalAuthentication, deviceId, request, response);
            String accessToken = tokenPair.getAccessToken();
            String refreshToken = tokenPair.getRefreshToken();
            transportResult = prepareTokenTransport(accessToken, refreshToken);
        }

        persistSessionAuthentication(finalAuthentication, request, response, stateType);

        // Final success (including MFA not required): tokens are issued and the final authentication
        // is persisted, so the session no longer has to be restricted to MFA progress requests.
        MfaPendingSessionMarker.clear(request);

        // The success URL follows the settings of this flow; the state machine is released below, so the
        // request keeps the context the handler was given for the flow lookup.
        if (factorContext != null && request.getAttribute("io.contexa.mfa.FactorContext") == null) {
            request.setAttribute("io.contexa.mfa.FactorContext", factorContext);
        }

        String successStage = "releaseStateMachine";
        try {
            if (factorContext != null && factorContext.getMfaSessionId() != null) {
                stateMachineIntegrator.releaseStateMachine(factorContext.getMfaSessionId());
                sessionRepository.removeSession(factorContext.getMfaSessionId(), request, response);
                request.setAttribute("mfaSessionReleased", true);
            }

            boolean console = ConsoleSession.of(request)
                    || (factorContext != null && ContexaSignInRealm.isAdminFlowType(factorContext.getFlowTypeName()));
            String person = ZeroTrustUserKey.person(finalAuthentication.getName());
            String userId = console ? ZeroTrustSubject.CONSOLE_KEY + person : person;
            if (factorContext != null && factorContext.isCompleted()) {
                Boolean blockMfaFlow = (Boolean) factorContext.getAttribute(ZeroTrustAccessControlFilter.BLOCK_MFA_FLOW_ATTRIBUTE);
                if (Boolean.TRUE.equals(blockMfaFlow)) {
                    handleBlockMfaSuccess(userId, request, response, stateType, finalAuthentication);
                    return;
                }
                boolean challengeFlow = isChallengeFlow(factorContext);
                successStage = "markMfaVerifiedOnChallengeSuccess";
                markMfaVerifiedOnChallengeSuccess(userId, request);
                if (challengeFlow) {
                    successStage = "resetActionOnMfaSuccess";
                    resetActionOnMfaSuccess(userId, request, factorContext, stateType, finalAuthentication);
                } else if (answersAStoredChallenge(userId, factorContext)) {
                    // A sign-in completed with its factors after a CHALLENGE was decided is the verification the
                    // challenge asks for: the person signing in was asked for the code once more on the next page.
                    // The session it opens is released as a step-up releases it; the user's other sessions stay
                    // challenged.
                    successStage = "releaseChallengeOnFactorSignIn";
                    resetActionOnMfaSuccess(userId, request, factorContext, stateType, finalAuthentication);
                }
                successStage = "recordMfaCompletionInSession";
                recordMfaCompletionInSession(request, factorContext, challengeFlow, stateType, finalAuthentication);
            }

            if (!isChallengeFlow(factorContext)) {
                // A completed sign-in is decided as the application's own is in mode SANDBOX, and sent before
                // the response leaves so the next request meets what it brings. A step-up that answers a CHALLENGE or
                // releases a BLOCK is no sign-in.
                successStage = "sendSignIn";
                sendSignIn(request, finalAuthentication, factorContext, stateType);
            }

            successStage = "resolvePasskeyRegistrationIntent";
            String passkeyRegistrationUrl = resolvePasskeyRegistrationRedirect(request, response, factorContext);

            successStage = "buildResponseData";
            Map<String, Object> responseData = buildResponseData(
                    stateType, transportResult, request, response, passkeyRegistrationUrl);
            TokenTransportResult finalResult = TokenTransportResult.builder()
                    .body(responseData)
                    .cookiesToSet(transportResult != null ? transportResult.getCookiesToSet() : null)
                    .cookiesToRemove(transportResult != null ? transportResult.getCookiesToRemove() : null)
                    .headers(transportResult != null ? transportResult.getHeaders() : null)
                    .build();

            successStage = "executeDelegateHandler";
            HandlerResponse handlerResponse = new HandlerResponse(response);
            boolean delegateHandled = executeDelegateHandler(request, handlerResponse, finalAuthentication, finalResult);
            if (!delegateHandled && !handlerResponse.answered()) {
                invokeFlowFinalSuccessHandler(request, handlerResponse, finalAuthentication, finalResult);
            }

            successStage = "onFinalAuthenticationSuccess";
            if (!handlerResponse.answered()) {
                onFinalAuthenticationSuccess(request, handlerResponse, finalAuthentication, finalResult);
            }

            successStage = "processDefaultResponse";
            if (!handlerResponse.answered()) {
                processDefaultResponse(request, response, stateType, finalResult, passkeyRegistrationUrl);
            }

            successStage = "auditAuthenticationSuccess";
            if (factorContext != null && factorContext.isCompleted()) {
                auditAuthenticationSuccess(request, finalAuthentication, factorContext);
            }
        } catch (Throwable throwable) {
            handlePostSuccessPipelineFailure(request, response, finalAuthentication, factorContext, successStage, throwable);
        }
    }

    private void handlePostSuccessPipelineFailure(HttpServletRequest request,
                                                  HttpServletResponse response,
                                                  Authentication finalAuthentication,
                                                  @Nullable FactorContext factorContext,
                                                  String failedStage,
                                                  Throwable throwable) throws IOException {
        if (response.isCommitted()) {
            safeLogError("MFA post-success pipeline failed after response commit at stage {} for user {}",
                    throwable,
                    failedStage,
                    finalAuthentication.getName());
            return;
        }

        safeLogError("MFA post-success pipeline failed at stage {} for user {} (MFA session {}, state {})",
                throwable,
                failedStage,
                finalAuthentication.getName(),
                factorContext != null ? factorContext.getMfaSessionId() : null,
                factorContext != null ? factorContext.getCurrentState() : null);

        HandlerResponse.discard(response);
        // The client learns that the sign-in could not be completed and no more: the person, the failing step, the
        // exception and the MFA session are the operators', in the log above.
        Map<String, Object> errorDetails = new LinkedHashMap<>();
        errorDetails.put("status", "MFA_POST_SUCCESS_PIPELINE_FAILED");

        if (isApiRequest(request)) {
            responseWriter.writeErrorResponse(
                    response,
                    HttpServletResponse.SC_INTERNAL_SERVER_ERROR,
                    "MFA_POST_SUCCESS_PIPELINE_FAILED",
                    "The sign-in could not be completed. Please try again, or contact the administrator if it keeps failing.",
                    request.getRequestURI(),
                    errorDetails);
            return;
        }

        response.sendRedirect(request.getContextPath() + resolveProvider(request).getMfaFailure() + "?error=post_success_pipeline");
    }

    private void safeLogError(String template, Throwable throwable, Object... args) {
        String rendered = MessageFormatter.arrayFormat(template, args).getMessage();
        if (throwable == null) {
            log.error(rendered);
            return;
        }
        log.error("{} | cause={} | message={}",
                rendered,
                throwable.getClass().getName(),
                throwable.getMessage());
    }

    protected final ApplicationContext getApplicationContext() {
        return applicationContext;
    }

    private void persistSessionAuthentication(Authentication finalAuthentication,
                                              HttpServletRequest request,
                                              HttpServletResponse response,
                                              StateType stateType) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(finalAuthentication);
        SecurityContextHolder.setContext(context);

        if (stateType != StateType.SESSION) {
            return;
        }

        try {
            // The chain of Contexa's administrators names its own repository, which keeps their context apart from the
            // application's; every other flow keeps it in the repository of the application's users' flows.
            SecurityContextRepository repository = request.getAttribute(ContexaAdminRealm.CONTEXT_REPOSITORY_ATTRIBUTE)
                    instanceof SecurityContextRepository chainRepository ? chainRepository
                    : ContexaOwnObjects.find(applicationContext, AISessionSecurityContextRepository.BEAN_NAME,
                    SecurityContextRepository.class);

            if (repository != null) {
                request.setAttribute(MfaPendingSession.FINALIZING_ATTRIBUTE, Boolean.TRUE);
                try {
                    repository.saveContext(context, request, response);
                } finally {
                    request.removeAttribute(MfaPendingSession.FINALIZING_ATTRIBUTE);
                }
                return;
            }

            log.warn("No SecurityContextRepository bean ('{}') found when persisting MFA session authentication "
                            + "for user '{}'; falling back to HttpSessionSecurityContextRepository.",
                    AISessionSecurityContextRepository.BEAN_NAME, finalAuthentication.getName());
            HttpSessionSecurityContextRepository fallbackRepository = new HttpSessionSecurityContextRepository();
            fallbackRepository.saveContext(context, request, response);
        } catch (Exception e) {
            safeLogError("Failed to persist session SecurityContext after MFA success for user: {}", e, finalAuthentication.getName());
        }
    }

    protected void onFinalAuthenticationSuccess(HttpServletRequest request,
                                                HttpServletResponse response,
                                                Authentication authentication,
                                                TokenTransportResult transportResult) throws IOException {

    }

    /**
     * Consumes the passkey registration intent recorded for the completed MFA session. When it is
     * present, the regular post-login target is kept as the return URL of the passkey registration
     * page, and the passkey registration page becomes the target of this response.
     *
     * @return the passkey registration page URL, or {@code null} to keep the regular target
     */
    @Nullable
    private String resolvePasskeyRegistrationRedirect(HttpServletRequest request,
                                                      HttpServletResponse response,
                                                      @Nullable FactorContext factorContext) {
        String mfaSessionId = factorContext != null ? factorContext.getMfaSessionId() : null;
        if (!MfaPasskeyRegistrationIntent.consume(request, mfaSessionId)) {
            return null;
        }
        MfaPasskeyRegistrationIntent.storeReturnUrl(request, determineTargetUrl(request, response));
        return request.getContextPath() + resolveProvider(request, factorContext).getPasskeyRegistrationPage();
    }

    private void processDefaultResponse(HttpServletRequest request, HttpServletResponse response, StateType stateType,
                                        TokenTransportResult result,
                                        @Nullable String targetUrlOverride) throws IOException {

        setCookies(response, result);
        if (stateType == StateType.SESSION && !isApiRequest(request)) {
            Object redirectUrl = result.getBody() != null ? result.getBody().get("redirectUrl") : null;
            String targetUrl = redirectUrl != null ? redirectUrl.toString()
                    : (targetUrlOverride != null ? targetUrlOverride : determineTargetUrl(request, response));
            response.sendRedirect(targetUrl);
        } else if (stateType == StateType.OAUTH2 && !isApiRequest(request)) {
            // A plain form submission of a browser follows a redirect, as the single-factor OAuth2 login does.
            // The target was resolved once for the response body; resolving it again would consume the
            // saved request a second time.
            Object redirectUrl = result.getBody() != null ? result.getBody().get("redirectUrl") : null;
            response.sendRedirect(redirectUrl != null ? redirectUrl.toString()
                    : (targetUrlOverride != null ? targetUrlOverride : determineTargetUrl(request, response)));
        } else {
            writeJsonResponse(response, result.getBody());
        }
    }

    private boolean isApiRequest(HttpServletRequest request) {
        String acceptHeader = request.getHeader("Accept");
        if (acceptHeader != null && acceptHeader.contains("application/json")) {
            return true;
        }
        String contentType = request.getContentType();
        if (contentType != null && contentType.contains("application/json")) {
            return true;
        }
        String requestURI = request.getRequestURI();
        return requestURI != null && requestURI.contains("/api/");
    }

    protected String determineTargetUrl(HttpServletRequest request, HttpServletResponse response) {

        String defaultTargetUrl = defaultTargetUrl(request);
        if (alwaysUse(request) && defaultTargetUrl != null) {
            return request.getContextPath() + defaultTargetUrl;
        }

        String dslDefaultSuccessUrl = getDslDefaultSuccessUrl(request);
        boolean alwaysUseDslUrl = isDslAlwaysUseDefaultSuccessUrl(request);

        if (alwaysUseDslUrl && dslDefaultSuccessUrl != null) {
            return request.getContextPath() + dslDefaultSuccessUrl;
        }

        HttpSessionRequestCache requestCache = new HttpSessionRequestCache();
        if (ConsoleSession.of(request)) {
            requestCache.setSessionAttrName(ContexaAdminRealm.SAVED_REQUEST_KEY);
        }
        SavedRequest savedRequest = requestCache.getRequest(request, response);
        if (savedRequest != null) {
            requestCache.removeRequest(request, response);
            // The page the browser asked for before it was sent to sign in, by its path: see SavedRequestTarget.
            String askedFor = SavedRequestTarget.of(savedRequest);
            if (askedFor != null) {
                return askedFor;
            }
        }

        if (dslDefaultSuccessUrl != null) {
            return request.getContextPath() + dslDefaultSuccessUrl;
        }
        return request.getContextPath() + resolveProvider(request).getMfaSuccess();
    }

    private void invokeFlowFinalSuccessHandler(HttpServletRequest request,
                                               HttpServletResponse response,
                                               Authentication finalAuthentication,
                                               TokenTransportResult finalResult) throws IOException, ServletException {
        if (applicationContext == null) {
            return;
        }
        var provider = applicationContext.getBeanProvider(PlatformConfig.class);
        PlatformConfig platformConfig = provider != null ? provider.getIfAvailable() : null;
        if (platformConfig == null) {
            try {
                platformConfig = applicationContext.getBean(PlatformConfig.class);
            } catch (Exception ignored) {
                return;
            }
        }
        if (platformConfig == null) {
            return;
        }
        AuthenticationFlowConfig mfaFlow = findCurrentMfaFlow(platformConfig, request);
        if (mfaFlow == null || mfaFlow.getFinalSuccessHandler() == null) {
            return;
        }
        var flowHandler = mfaFlow.getFinalSuccessHandler();
        if (flowHandler instanceof PlatformAuthenticationSuccessHandler platformHandler) {
            platformHandler.onAuthenticationSuccess(request, response, finalAuthentication, finalResult);
        } else {
            flowHandler.onAuthenticationSuccess(request, response, finalAuthentication);
        }
    }

    private String getDslDefaultSuccessUrl(HttpServletRequest request) {
        try {
            PlatformConfig platformConfig = applicationContext.getBean(PlatformConfig.class);
            AuthenticationFlowConfig mfaFlow = findCurrentMfaFlow(platformConfig, request);

            if (mfaFlow != null && mfaFlow.getPrimaryAuthenticationOptions() != null) {
                var formOptions = mfaFlow.getPrimaryAuthenticationOptions().getFormOptions();
                if (formOptions != null) {
                    return formOptions.getDefaultSuccessUrl();
                }
                var restOptions = mfaFlow.getPrimaryAuthenticationOptions().getRestOptions();
                if (restOptions != null) {
                    return restOptions.getDefaultSuccessUrl();
                }
            }
        } catch (Exception e) {
            log.error("Failed to get DSL defaultSuccessUrl: {}", e.getMessage());
        }
        return null;
    }

    private boolean isDslAlwaysUseDefaultSuccessUrl(HttpServletRequest request) {
        try {
            PlatformConfig platformConfig = applicationContext.getBean(PlatformConfig.class);
            AuthenticationFlowConfig mfaFlow = findCurrentMfaFlow(platformConfig, request);

            if (mfaFlow != null && mfaFlow.getPrimaryAuthenticationOptions() != null) {
                var formOptions = mfaFlow.getPrimaryAuthenticationOptions().getFormOptions();
                if (formOptions != null) {
                    return formOptions.isAlwaysUseDefaultSuccessUrl();
                }
                var restOptions = mfaFlow.getPrimaryAuthenticationOptions().getRestOptions();
                if (restOptions != null) {
                    return restOptions.isAlwaysUseDefaultSuccessUrl();
                }
            }
        } catch (Exception e) {
            log.error("Failed to get DSL alwaysUseDefaultSuccessUrl: {}", e.getMessage());
        }
        return false;
    }

    private AuthenticationFlowConfig findCurrentMfaFlow(PlatformConfig platformConfig, HttpServletRequest request) {
        FactorContext ctx = (FactorContext) request.getAttribute("io.contexa.mfa.FactorContext");
        if (ctx == null) {
            ctx = stateMachineIntegrator.loadFactorContextFromRequest(request);
        }
        if (ctx != null && ctx.getFlowTypeName() != null) {
            String targetFlowTypeName = ctx.getFlowTypeName();
            AuthenticationFlowConfig specificFlow = platformConfig.getFlows().stream()
                    .filter(f -> f.getTypeName().equalsIgnoreCase(targetFlowTypeName))
                    .findFirst()
                    .orElse(null);
            if (specificFlow != null) {
                return specificFlow;
            }
        }
        log.error("findCurrentMfaFlow: flowTypeName not available from FactorContext, falling back to first MFA flow");
        return platformConfig.getFlows().stream()
                .filter(f -> MfaFlowTypeUtils.isMfaFlow(f.getTypeName()))
                .findFirst()
                .orElse(null);
    }

    @Override
    protected Map<String, Object> buildResponseData(TokenTransportResult transportResult,
                                                    Authentication authentication,
                                                    HttpServletRequest request,
                                                    HttpServletResponse response) {

        return new HashMap<>();
    }

    private StateType determineStateType(@Nullable FactorContext factorContext) {

        if (factorContext != null && factorContext.getStateConfig() != null) {
            return factorContext.getStateConfig().stateType();
        }

        return authContextProperties.getStateType();
    }

    private Map<String, Object> buildResponseData(
            StateType stateType,
            @Nullable TokenTransportResult transportResult,
            HttpServletRequest request,
            HttpServletResponse response,
            @Nullable String targetUrlOverride) {

        Map<String, Object> responseData = new HashMap<>();

        if (stateType == StateType.OAUTH2) {
            if (transportResult != null && transportResult.getBody() != null) {
                responseData.putAll(transportResult.getBody());
            }
        }

        responseData.put("authenticated", true);
        responseData.put("status", "MFA_COMPLETED");
        responseData.put("message", "Authentication completed.");
        CsrfTokenAnswer.put(responseData, request);
        responseData.put("redirectUrl",
                targetUrlOverride != null ? targetUrlOverride : determineTargetUrl(request, response));
        responseData.put("stateType", stateType.name());
        if (targetUrlOverride != null) {
            // Lets a SPA, which receives this JSON instead of following the redirect, open its own
            // passkey registration view.
            responseData.put("nextAction", NEXT_ACTION_PASSKEY_REGISTRATION);
        }

        return responseData;
    }

    /** The sign-in this success completed, with what the flow knows of it, to the engine. */
    private void sendSignIn(HttpServletRequest request, Authentication authentication,
                            @Nullable FactorContext factorContext, StateType stateType) {
        Map<String, Object> signIn = new HashMap<>();
        putIfPresent(signIn, ZeroTrustEventPublisher.TOKEN_SESSION_ID, tokenSessionOf(stateType, authentication));
        boolean mfaCompleted = factorContext != null && factorContext.isCompleted();
        signIn.put("authenticationType", mfaCompleted ? "MFA" : "PRIMARY");
        if (factorContext != null) {
            signIn.put("mfaCompleted", mfaCompleted);
            putIfPresent(signIn, "deviceId", factorContext.getAttribute(FactorContextAttributes.DeviceAndSession.DEVICE_ID));
            if (factorContext.getCurrentProcessingFactor() != null) {
                signIn.put("mfaMethod", factorContext.getCurrentProcessingFactor().toString());
            }
            putIfPresent(signIn, "signInFlow", factorContext.getFlowTypeName());
        }
        SignInDecision.send(zeroTrustEventPublisher, authentication, request, signIn);
    }

    private static void putIfPresent(Map<String, Object> target, String key, @Nullable Object value) {
        if (value != null) {
            target.put(key, value);
        }
    }

    private void auditAuthenticationSuccess(HttpServletRequest request,
                                               Authentication authentication,
                                               @Nullable FactorContext factorContext) {
        if (centralAuditFacade == null) {
            return;
        }
        try {
            String authType = (factorContext != null && factorContext.isCompleted()) ? "MFA" : "PRIMARY";

            Map<String, Object> details = new HashMap<>();
            details.put("authenticationType", authType);
            if (factorContext != null && factorContext.getCurrentProcessingFactor() != null) {
                details.put("mfaMethod", factorContext.getCurrentProcessingFactor().toString());
            }

            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(AuditEventCategory.AUTHENTICATION_SUCCESS)
                    .principalName(authentication.getName())
                    .resourceIdentifier(authentication.getName())
                    .eventSource("IDENTITY")
                    .clientIp(extractClientIp(request))
                    .sessionId(request.getSession(false) != null ? request.getSession(false).getId() : null)
                    .userAgent(request.getHeader("User-Agent"))
                    .resourceUri(request.getRequestURI())
                    .requestUri(request.getRequestURI())
                    .httpMethod(request.getMethod())
                    .action("AUTHENTICATION")
                    .decision("SUCCESS")
                    .outcome("SUCCESS")
                    .reason("Authentication completed: " + authType)
                    .details(details)
                    .build());
        } catch (Exception e) {
            safeLogError("Failed to audit authentication success", e);
        }
    }

    private AuthUrlProvider resolveProvider(HttpServletRequest request, @Nullable FactorContext factorContext) {
        if (factorContext != null && factorContext.getFlowTypeName() != null && mfaFlowUrlRegistry != null) {
            AuthUrlProvider flowProvider = mfaFlowUrlRegistry.getProvider(factorContext.getFlowTypeName());
            if (flowProvider != null) {
                return flowProvider;
            }
        }
        return resolveProvider(request);
    }

    private AuthUrlProvider resolveProvider(HttpServletRequest request) {
        FactorContext ctx = stateMachineIntegrator.loadFactorContextFromRequest(request);
        if (ctx != null && ctx.getFlowTypeName() != null && mfaFlowUrlRegistry != null) {
            AuthUrlProvider flowProvider = mfaFlowUrlRegistry.getProvider(ctx.getFlowTypeName());
            if (flowProvider != null) {
                return flowProvider;
            }
        }
        return authUrlProvider;
    }

    protected Map<String, Object> createProgressInfo(int currentStep, int totalSteps) {
        Map<String, Object> progress = new HashMap<>();
        progress.put("current", currentStep);
        progress.put("total", totalSteps);
        progress.put("percentage", (int) Math.round((currentStep / (double) totalSteps) * 100));
        return progress;
    }

    protected Map<String, Object> createFactorDetail(String factorType) {
        Map<String, Object> detail = new HashMap<>();
        detail.put("type", factorType);

        switch (factorType.toUpperCase(Locale.ROOT)) {
            case "MFA_OTT":
                detail.put("displayName", "Email Verification Code");
                detail.put("icon", "email");
                break;
            case "MFA_PASSKEY":
                detail.put("displayName", "Passkey Biometric Authentication");
                detail.put("icon", "fingerprint");
                break;
            case "MFA_TOTP":
                detail.put("displayName", "Authenticator App (TOTP)");
                detail.put("icon", "app");
                break;
            case "MFA_SMS":
                detail.put("displayName", "SMS Verification");
                detail.put("icon", "phone");
                break;
            default:
                detail.put("displayName", factorType);
                detail.put("icon", "security");
        }

        return detail;
    }

    protected boolean processErrorEventRecommendation(FactorContext factorContext,
                                                      HttpServletRequest request,
                                                      String sessionId) {
        if (factorContext == null) {
            return false;
        }

        MfaEvent errorEvent = (MfaEvent) factorContext.getAttribute(FactorContextAttributes.StateControl.ERROR_EVENT_RECOMMENDATION);

        if (errorEvent != null) {

            try {
                boolean errorEventSent = stateMachineIntegrator.sendEvent(errorEvent, factorContext, request);

                if (errorEventSent) {

                    factorContext.removeAttribute("errorEventRecommendation");
                    return true;
                } else {
                    log.error("Failed to send error event {} for session: {}", errorEvent, sessionId);
                }
            } catch (Exception sendError) {
                log.error("Failed to process error event recommendation for session: {}",
                        sessionId, sendError);
            }
        }

        return false;
    }

    private void handleBlockMfaSuccess(String userId, HttpServletRequest request,
                                         HttpServletResponse response, StateType stateType,
                                         Authentication finalAuthentication) throws IOException {
        // Bound to the session the client uses next, as an answered CHALLENGE is: MFA success may have rotated its id.
        challengeResolution().releaseBlockByMfa(userId, SessionFingerprintUtil.generateNextRequestContextBindingHash(
                request, tokenSessionOf(stateType, finalAuthentication)));

        String redirectUrl = request.getContextPath()
                + (ConsoleSession.of(request) ? "/contexa/admin/blacklist" : "/contexa/zero-trust/blocked");

        if (isApiRequest(request)) {
            Map<String, Object> responseData = new HashMap<>();
            responseData.put("authenticated", true);
            responseData.put("status", "BLOCK_MFA_VERIFIED");
            responseData.put("redirectUrl", redirectUrl);
            writeJsonResponse(response, responseData);
        } else {
            response.sendRedirect(redirectUrl);
        }
    }

    /** The request's observed time, the clock of the other session facts; the server time without one. */
    private static Instant observedTimeOrNow(HttpServletRequest request) {
        Instant observedAt = RequestInfoExtractor.extractObservedAt(request);
        return observedAt != null ? observedAt : Instant.now();
    }

    private void markMfaVerifiedOnChallengeSuccess(String userId, HttpServletRequest request) {
        challengeResolution().markMfaVerified(userId, RequestInfoExtractor.extractObservedAt(request));
    }

    /** The decision part of a completed step-up, shared with the verification-only step-up of mode SANDBOX. */
    private ChallengeResolution challengeResolution() {
        ChallengeResolution resolution = new ChallengeResolution(actionRedisRepository, securityLearningService,
                this::verificationLearningService, () -> applicationContext.getBean(SecurityContextDataStore.class),
                blockingSignalBroadcaster, blockedUserRecorder, blockMfaStateStore);
        // A passed challenge is recorded as the decision's outcome.
        resolution.setDecisionOutcomes(decisionOutcomes());
        return resolution;
    }

    /** The recorder of the decisions' outcomes, or null: a lookup that fails records no outcome and stops nothing. */
    private ZeroTrustDecisionOutcomes decisionOutcomes() {
        if (applicationContext == null) {
            return null;
        }
        try {
            ObjectProvider<ZeroTrustDecisionOutcomes> provider =
                    applicationContext.getBeanProvider(ZeroTrustDecisionOutcomes.class);
            return provider != null ? provider.getIfAvailable() : null;
        } catch (Exception e) {
            safeLogError("[MFA] Failed to look up the recorder of the decisions' outcomes", e);
            return null;
        }
    }

    private void resetActionOnMfaSuccess(String userId, HttpServletRequest request,
                                         @Nullable FactorContext factorContext, StateType stateType,
                                         Authentication finalAuthentication) {
        if (userId == null || userId.isBlank() || actionRedisRepository == null) {
            return;
        }
        String originalIp = factorContext != null
                ? (String) factorContext.getAttribute(FactorContextAttributes.DeviceAndSession.CLIENT_IP) : null;
        // Bind to the session the client uses next: MFA success has already rotated the session id.
        String contextBindingHash = SessionFingerprintUtil.generateNextRequestContextBindingHash(
                request, tokenSessionOf(stateType, finalAuthentication));
        // An ESCALATE waits for a review (an approved override, or BLOCK when it lapses); a
        // verification of the user neither lifts it nor releases the user.
        if (challengeResolution().releaseChallenge(userId, contextBindingHash, request, originalIp)) {
            updateSecurityContextAction(ZeroTrustAction.ALLOW);
        }
    }

    private void updateSecurityContextAction(ZeroTrustAction newAction) {
        try {
            Authentication currentAuth = SecurityContextHolder.getContext().getAuthentication();
            if (currentAuth instanceof ZeroTrustAuthenticationToken ztToken) {
                ztToken.setAction(newAction);
            }
        } catch (Exception e) {
            safeLogError("[MFA] Failed to update SecurityContext action to {}", e, newAction);
        }
    }

    /**
     * Whether this sign-in answers the user's stored CHALLENGE: it went through at least one factor (a sign-in the
     * policy let through at the password is no verification) and the decision in force is a CHALLENGE, decided before
     * this sign-in ended. A BLOCK or an ESCALATE is never answered this way.
     */
    private boolean answersAStoredChallenge(String userId, FactorContext factorContext) {
        if (actionRedisRepository == null || userId == null || userId.isBlank()
                || factorContext.getCompletedFactors() == null || factorContext.getCompletedFactors().isEmpty()) {
            return false;
        }
        try {
            return actionRedisRepository.getActionFromHash(userId) == ZeroTrustAction.CHALLENGE;
        } catch (RuntimeException e) {
            safeLogError("[MFA] Could not read the decision in force for {}", e, userId);
            return false;
        }
    }

    private static boolean isChallengeFlow(@Nullable FactorContext factorContext) {
        return factorContext != null
                && Boolean.TRUE.equals(factorContext.getAttribute(LoginFactsRecorder.CHALLENGE_INITIATED_ATTRIBUTE));
    }

    private void recordMfaCompletionInSession(HttpServletRequest request, @Nullable FactorContext factorContext,
                                              boolean challengeFlow, StateType stateType,
                                              Authentication finalAuthentication) {
        try {
            SecurityContextDataStore dataStore = applicationContext.getBean(SecurityContextDataStore.class);
            String sessionId = engineSessionId(request, stateType, finalAuthentication);
            if (sessionId != null) {
                String originalIp = factorContext != null
                        ? (String) factorContext.getAttribute(FactorContextAttributes.DeviceAndSession.CLIENT_IP) : null;
                String ip = originalIp != null ? originalIp : request.getRemoteAddr();
                // The time is the request's observed time on the same clock as the other session records; the event
                // says whether the MFA answered a Zero Trust challenge or was part of the login.
                Instant observedAt = RequestInfoExtractor.extractObservedAt(request);
                LocalTime time = LocalTime.ofInstant(observedAt != null ? observedAt : Instant.now(), EventTimeZone.get());
                String event = challengeFlow
                        ? "ZERO_TRUST_CHALLENGE_VERIFIED (step-up MFA in this session)"
                        : "MFA_LOGIN (multi-factor sign-in)";
                String record = String.format(Locale.ROOT, "%02d:%02d | %s | %s", time.getHour(), time.getMinute(), event, ip);
                dataStore.addSessionAction(sessionId, record);
            }
        } catch (Exception e) {
            safeLogError("[MFA] Failed to record MFA completion in session timeline", e);
        }
    }

    /**
     * The session the engine files the next requests of this sign-in under: on the OAuth2 state the login identifier
     * the issued token carries as its {@code sid} claim, else the HTTP session.
     */
    @Nullable
    private static String engineSessionId(HttpServletRequest request, StateType stateType,
                                          Authentication finalAuthentication) {
        String tokenSession = tokenSessionOf(stateType, finalAuthentication);
        if (tokenSession != null) {
            return tokenSession;
        }
        return request.getSession(false) != null ? request.getSession(false).getId() : null;
    }

    /**
     * The login the issued token carries as its {@code sid} claim on the OAuth2 state, which is the session of the
     * client's next requests (bearer calls); null on the session state, whose next requests belong to the HTTP session.
     */
    @Nullable
    private static String tokenSessionOf(StateType stateType, Authentication finalAuthentication) {
        return stateType == StateType.OAUTH2 && finalAuthentication.getDetails() instanceof LoginFactsDetails facts
                ? facts.getSignInId() : null;
    }

    @Nullable
    private VerificationLearningService verificationLearningService() {
        try {
            ObjectProvider<VerificationLearningService> provider =
                    applicationContext.getBeanProvider(VerificationLearningService.class);
            return provider != null ? provider.getIfAvailable() : null;
        } catch (Exception e) {
            safeLogError("[MFA] Failed to look up the verification learning service", e);
            return null;
        }
    }
}

