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
import io.contexa.contexacore.autonomous.store.LoginFailureRecording;
import java.time.Instant;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.MfaSettings;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.LocalCredentialsVerifier;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.statemachine.core.service.AbstractMfaStateMachineService;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.zerotrust.ChallengeResolution;
import io.contexa.contexaidentity.security.zerotrust.ZeroTrustAccessControlFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.ServletException;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.util.StringUtils;


@Slf4j
public final class UnifiedAuthenticationFailureHandler extends AbstractTokenBasedFailureHandler {

    private static final int MAX_BLOCK_MFA_ATTEMPTS = 2;
    private static final String UNKNOWN_USER = "UnknownUser";

    /** What a person is told of a failure of the MFA flow; the exception's own text stays in the log and the audit. */
    static final String MFA_FAILURE_MESSAGE = "An error occurred during MFA processing. Please sign in again.";
    private static final int MAX_CAUSE_DEPTH = 16;

    private final MfaStateMachineIntegrator stateMachineIntegrator;
    private final MfaSessionRepository sessionRepository;
    private final ZeroTrustActionRepository actionRedisRepository;
    private final MfaSettings mfaSettings;
    private final IBlockedUserRecorder blockedUserRecorder;
    private final CentralAuditFacade centralAuditFacade;
    private final SecurityContextDataStore securityContextDataStore;

    /**
     * Where a password step that failed says which flow it belongs to. Nothing of the flow exists yet at that moment,
     * so the request is the only thing that can carry its name to this handler.
     */
    public static final String FAILED_FLOW_TYPE_NAME_ATTRIBUTE = "io.contexa.mfa.failedFlowTypeName";

    /** The page a browser is sent back to when no flow names its own. */
    private static final String DEFAULT_SIGN_IN_PAGE = "/login";

    @Nullable
    private volatile MfaFlowUrlRegistry flowUrlRegistry;
    /** Records a failed challenge as the decision's outcome; null records none. */
    private volatile ZeroTrustDecisionOutcomes decisionOutcomes;

    /** The addresses of each MFA flow, so that a failed password step returns to the sign-in page of its own flow. */
    public void setDecisionOutcomes(@Nullable ZeroTrustDecisionOutcomes decisionOutcomes) {
        this.decisionOutcomes = decisionOutcomes;
    }

    public void setFlowUrlRegistry(@Nullable MfaFlowUrlRegistry flowUrlRegistry) {
        this.flowUrlRegistry = flowUrlRegistry;
    }

    /**
     * The sign-in page of the flow whose password step failed. A fixed {@code /login} sent the browser to an address
     * that an MFA flow does not have (its page is {@code /mfa/login}, under the flow's prefix), and it answered
     * "not found".
     */
    private String signInPageOf(HttpServletRequest request) {
        AuthUrlProvider flowUrls = urlsOfTheFailedFlow(request);
        if (flowUrls != null && StringUtils.hasText(flowUrls.getPrimaryLoginPage())) {
            return flowUrls.getPrimaryLoginPage();
        }
        return DEFAULT_SIGN_IN_PAGE;
    }

    /**
     * Where a browser goes after a failed password step: the address the application named for it ({@code failureUrl}
     * of the flow's DSL), as it is, and otherwise the flow's sign-in page with the error in the query.
     */
    private String failureAddressOf(HttpServletRequest request, String errorCode) {
        AuthUrlProvider flowUrls = urlsOfTheFailedFlow(request);
        String named = flowUrls != null ? flowUrls.getNamedPrimaryLoginFailure() : null;
        if (StringUtils.hasText(named)) {
            return request.getContextPath() + named;
        }
        return request.getContextPath() + signInPageOf(request) + "?error=" + errorCode.toLowerCase(Locale.ROOT);
    }

    @Nullable
    private AuthUrlProvider urlsOfTheFailedFlow(HttpServletRequest request) {
        MfaFlowUrlRegistry registry = this.flowUrlRegistry;
        if (registry != null && request.getAttribute(FAILED_FLOW_TYPE_NAME_ATTRIBUTE) instanceof String flowTypeName) {
            return registry.getProvider(flowTypeName);
        }
        return null;
    }

    public UnifiedAuthenticationFailureHandler(AuthResponseWriter responseWriter,
                                               MfaStateMachineIntegrator stateMachineIntegrator,
                                               MfaSessionRepository sessionRepository,
                                               ZeroTrustActionRepository actionRedisRepository,
                                               MfaSettings mfaSettings,
                                               IBlockedUserRecorder blockedUserRecorder,
                                               CentralAuditFacade centralAuditFacade,
                                               @Nullable SecurityContextDataStore securityContextDataStore) {
        super(responseWriter);
        this.stateMachineIntegrator = stateMachineIntegrator;
        this.sessionRepository = sessionRepository;
        this.actionRedisRepository = actionRedisRepository;
        this.mfaSettings = mfaSettings;
        this.blockedUserRecorder = blockedUserRecorder;
        this.centralAuditFacade = centralAuditFacade;
        this.securityContextDataStore = securityContextDataStore;
    }

    @Override
    public final void onAuthenticationFailure(HttpServletRequest request,
                                              HttpServletResponse response,
                                              AuthenticationException exception) throws IOException, ServletException {

        if (response.isCommitted()) {
            log.error("Response already committed on authentication failure");
            return;
        }

        long failureStartTime = System.currentTimeMillis();

        FactorContext factorContext = stateMachineIntegrator.loadFactorContextFromRequest(request);
        String usernameForLog = extractUsernameForLogging(request, factorContext);
        String sessionIdForLog = extractSessionIdForLogging(factorContext);
        recordAuthenticationFailureContext(usernameForLog, request);

        AuthType currentProcessingFactor = (factorContext != null) ? factorContext.getCurrentProcessingFactor() : null;

        if (isMfaFactorFailure(factorContext, currentProcessingFactor)) {
            handleMfaFactorFailure(request, response, exception, factorContext,
                    currentProcessingFactor, usernameForLog, sessionIdForLog);
        } else {
            handlePrimaryAuthOrGlobalMfaFailure(request, response, exception, factorContext,
                    usernameForLog, sessionIdForLog);
        }

        long failureDuration = System.currentTimeMillis() - failureStartTime;
        logSecurityAudit(usernameForLog, sessionIdForLog, currentProcessingFactor,
                exception, failureDuration, getClientInfo(request), request);
    }

    private void handleMfaFactorFailure(HttpServletRequest request, HttpServletResponse response,
                                        AuthenticationException exception, FactorContext factorContext,
                                        AuthType currentProcessingFactor, String usernameForLog,
                                        String sessionIdForLog) throws IOException {

        log.warn("MFA Factor Failure using {} repository: Factor '{}' for user '{}' (session ID: '{}') failed. Reason: {}",
                sessionRepository.getRepositoryType(), currentProcessingFactor, usernameForLog, sessionIdForLog, exception.getMessage());

        if (!sessionRepository.existsSession(factorContext.getMfaSessionId())) {
            log.error("MFA session {} not found in {} repository during factor failure processing",
                    factorContext.getMfaSessionId(), sessionRepository.getRepositoryType());
            handleSessionNotFound(request, response, factorContext, exception);
            return;
        }

        factorContext.recordAttempt(currentProcessingFactor, false, "Verification failed: " + exception.getMessage());
        factorContext.incrementAttemptCount(currentProcessingFactor);
        factorContext.setAttribute("retryCount_" + currentProcessingFactor.name(),
                factorContext.getAttemptCount(currentProcessingFactor));

        try {
            stateMachineIntegrator.sendEvent(MfaEvent.FACTOR_VERIFICATION_FAILED, factorContext, request);
        } catch (Exception e) {
            log.error("Failed to send FACTOR_VERIFICATION_FAILED event for session: {}",
                    factorContext.getMfaSessionId(), e);
        }

        Boolean blockMfaFlow = (Boolean) factorContext.getAttribute(
                ZeroTrustAccessControlFilter.BLOCK_MFA_FLOW_ATTRIBUTE);
        if (Boolean.TRUE.equals(blockMfaFlow)
                && factorContext.getCurrentState() == MfaState.MFA_RETRY_LIMIT_EXCEEDED) {
            handleBlockMfaFailure(request, response, factorContext);
            return;
        }
        // A challenge in force whose MFA used up its retries failed.
        if (factorContext.getCurrentState() == MfaState.MFA_RETRY_LIMIT_EXCEEDED
                && factorContext.getUsername() != null) {
            ChallengeResolution.recordChallengeFailure(actionRedisRepository, decisionOutcomes,
                    decisionKey(request, factorContext));
        }

        int attempts = factorContext.getRetryCount();
        Map<String, Object> errorDetails = buildMfaFailureErrorDetails(factorContext, currentProcessingFactor, attempts);

        HandlerResponse handlerResponse = new HandlerResponse(response);
        executeDelegateHandler(request, handlerResponse, exception, factorContext, FailureType.MFA_FACTOR_FAILED, errorDetails);

        if (!handlerResponse.answered()) {
            responseWriter.writeErrorResponse(response, HttpServletResponse.SC_UNAUTHORIZED,
                    "MFA_FACTOR_VERIFICATION_FAILED", "MFA factor verification failed",
                    request.getRequestURI(), errorDetails);
        }
    }

    private void handlePrimaryAuthOrGlobalMfaFailure(HttpServletRequest request, HttpServletResponse response,
                                                     AuthenticationException exception, FactorContext factorContext,
                                                     String usernameForLog, String sessionIdForLog)
            throws IOException, ServletException {

        log.warn("Primary Authentication or Global MFA Failure using {} repository for user '{}' (MFA Session ID: '{}'). Reason: {}",
                sessionRepository.getRepositoryType(), usernameForLog, sessionIdForLog, exception.getMessage());

        // The account's count is kept by the failure event of the sign-in, which names who was tried. What reaches this
        // handler without one, an MFA submission whose session is gone, is no guess at a password and counts against no
        // account: counting it would lock the user who only came back late.

        if (factorContext != null && StringUtils.hasText(factorContext.getMfaSessionId())) {
            try {
                stateMachineIntegrator.sendEvent(MfaEvent.SYSTEM_ERROR, factorContext, request);
            } catch (Exception e) {
                log.error("Failed to send SYSTEM_ERROR event during cleanup", e);
            }
            cleanupSessionUsingRepository(request, response, factorContext.getMfaSessionId());
        }

        if (exception instanceof CredentialsExpiredException) {
            // A script gets JSON it can follow: a redirect made the sign-in page's script read the change page as JSON.
            ExpiredPasswordAnswer.write(request, response, responseWriter,
                    ExpiredPasswordAnswer.accountOf(exception, UNKNOWN_USER.equals(usernameForLog) ? null : usernameForLog),
                    isApiRequest(request));
            return;
        }

        String errorCode = "PRIMARY_AUTH_FAILED";
        String errorMessage = LocalCredentialsVerifier.SIGN_IN_REFUSED;
        FailureType failureType = FailureType.PRIMARY_AUTH_FAILED;

        if (mfaFlowFailure(exception)) {
            errorCode = "MFA_GLOBAL_FAILURE";
            // The exception's text names what failed inside (a store, a key, a state): it is the operators', in the
            // log line above and the audit, and the person is told what to do.
            errorMessage = MFA_FAILURE_MESSAGE;
            failureType = FailureType.MFA_GLOBAL_FAILURE;
        }

        String failureRedirectUrl = failureAddressOf(request, errorCode);

        Map<String, Object> errorDetails = new HashMap<>();
        errorDetails.put("message", errorMessage);
        errorDetails.put("nextStepUrl", failureRedirectUrl);

        HandlerResponse handlerResponse = new HandlerResponse(response);
        executeDelegateHandler(request, handlerResponse, exception, factorContext, failureType, errorDetails);

        if (!handlerResponse.answered()) {
            onPrimaryAuthFailure(request, handlerResponse, exception, errorDetails);
        }

        if (!handlerResponse.answered()) {
            if (isApiRequest(request)) {
                responseWriter.writeErrorResponse(response, HttpServletResponse.SC_UNAUTHORIZED,
                        errorCode, errorMessage, request.getRequestURI(), errorDetails);
            } else {
                response.sendRedirect(failureRedirectUrl);
            }
        }
    }

    private void handleSessionNotFound(HttpServletRequest request, HttpServletResponse response,
                                       FactorContext factorContext, AuthenticationException exception)
            throws IOException {
        log.error("Session not found in {} repository during failure processing: {}",
                sessionRepository.getRepositoryType(), factorContext.getMfaSessionId());

        Map<String, Object> errorDetails = new HashMap<>();
        errorDetails.put("mfaSessionId", factorContext.getMfaSessionId());

        HandlerResponse handlerResponse = new HandlerResponse(response);
        executeDelegateHandler(request, handlerResponse, exception, factorContext,
                FailureType.MFA_SESSION_NOT_FOUND, errorDetails);

        if (!handlerResponse.answered()) {
            onMfaSessionNotFound(request, handlerResponse, exception, factorContext, errorDetails);
        }

        if (!handlerResponse.answered()) {
            responseWriter.writeErrorResponse(response, HttpServletResponse.SC_BAD_REQUEST,
                    "SESSION_NOT_FOUND", "MFA session not found.",
                    request.getRequestURI(), errorDetails);
        }
    }

    private void onPrimaryAuthFailure(HttpServletRequest request, HttpServletResponse response,
                                      AuthenticationException exception, Map<String, Object> errorDetails)
            throws IOException {

    }

    private void onMfaSessionNotFound(HttpServletRequest request, HttpServletResponse response,
                                      AuthenticationException exception, FactorContext factorContext,
                                      Map<String, Object> errorDetails)
            throws IOException {

    }

    private void cleanupSessionUsingRepository(HttpServletRequest request, HttpServletResponse response,
                                               String mfaSessionId) {
        try {
            stateMachineIntegrator.releaseStateMachine(mfaSessionId);
            sessionRepository.removeSession(mfaSessionId, request, response);
        } catch (Exception e) {
            log.error("Failed to cleanup session using {} repository: {}",
                    sessionRepository.getRepositoryType(), mfaSessionId, e);
        }
    }

    private void handleBlockMfaFailure(HttpServletRequest request,
                                        HttpServletResponse response,
                                        FactorContext factorContext) throws IOException {
        String userId = decisionKey(request, factorContext);
        long failCount = actionRedisRepository.incrementBlockMfaFailCount(userId);

        if (failCount >= MAX_BLOCK_MFA_ATTEMPTS) {
            log.warn("[UnifiedAuthFailure] BLOCK MFA max attempts reached, triggering SOAR: userId={}", userId);
            if (blockedUserRecorder != null) {
                blockedUserRecorder.markMfaFailed(userId);
            }
            actionRedisRepository.clearBlockMfaPending(userId);
        } else {
            log.warn("[UnifiedAuthFailure] BLOCK MFA failed, attempt {}/{}: userId={}", failCount, MAX_BLOCK_MFA_ATTEMPTS, userId);
        }

        String redirectUrl = request.getContextPath()
                + (ConsoleSession.of(request) ? "/contexa/admin/blacklist" : "/contexa/zero-trust/blocked");

        Map<String, Object> body = new HashMap<>();
        body.put("blockMfaFailed", true);
        body.put("redirectUrl", redirectUrl);
        body.put("failCount", failCount);
        body.put("maxAttempts", MAX_BLOCK_MFA_ATTEMPTS);

        if (!response.isCommitted()) {
            responseWriter.writeErrorResponse(response, HttpServletResponse.SC_FORBIDDEN,
                    "BLOCK_MFA_FAILED", "Block MFA verification failed",
                    request.getRequestURI(), body);
        }
    }

    private Map<String, Object> buildMfaFailureErrorDetails(FactorContext factorContext,
                                                            AuthType currentProcessingFactor,
                                                            int attempts) {
        Map<String, Object> errorDetails = new HashMap<>();
        errorDetails.put("mfaSessionId", factorContext.getMfaSessionId());
        errorDetails.put("failedFactor", currentProcessingFactor.name().toUpperCase(Locale.ROOT));
        errorDetails.put("attemptsMade", attempts);
        errorDetails.put("currentState", factorContext.getCurrentState().name());
        errorDetails.put("timestamp", System.currentTimeMillis());
        errorDetails.put("maxAttempts", mfaSettings.getMaxRetryAttempts());
        return errorDetails;
    }

    private String extractUsernameForLogging(HttpServletRequest request, FactorContext factorContext) {
        if (factorContext != null && StringUtils.hasText(factorContext.getUsername())) {
            return factorContext.getUsername();
        }
        String submittedUsername = request.getParameter("username");
        if (StringUtils.hasText(submittedUsername)) {
            return submittedUsername.trim();
        }
        String submittedEmail = request.getParameter("email");
        if (StringUtils.hasText(submittedEmail)) {
            return submittedEmail.trim();
        }
        return UNKNOWN_USER;
    }

    private String extractSessionIdForLogging(FactorContext factorContext) {
        if (factorContext != null && StringUtils.hasText(factorContext.getMfaSessionId())) {
            return factorContext.getMfaSessionId();
        }
        return "NoMfaSession";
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
        return requestURI != null && (requestURI.startsWith("/api/") || requestURI.contains("/api/"));
    }

    private boolean isMfaFactorFailure(FactorContext factorContext, AuthType currentProcessingFactor) {
        if (factorContext == null || currentProcessingFactor == null) {
            return false;
        }

        MfaState currentState = factorContext.getCurrentState();
        return currentState == MfaState.FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION ||
                currentState == MfaState.FACTOR_VERIFICATION_PENDING;
    }

    /**
     * Whether the MFA flow itself failed rather than the credentials: the exception names MFA, or a cause in its chain
     * is the MFA state machine's (a refused lock or a failed start of the flow after a correct password, which the
     * filters wrap in a message without that word).
     */
    static boolean mfaFlowFailure(AuthenticationException exception) {
        if (exception.getMessage() != null && exception.getMessage().contains("MFA")) {
            return true;
        }
        Throwable cause = exception.getCause();
        for (int depth = 0; cause != null && depth < MAX_CAUSE_DEPTH; depth++) {
            if (cause instanceof MfaStateMachineIntegrator.StateMachineIntegrationException
                    || cause instanceof AbstractMfaStateMachineService.MfaStateMachineException) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }

    private void recordAuthenticationFailureContext(String username, HttpServletRequest request) {
        if (securityContextDataStore == null || !isKnownUsername(username)) {
            return;
        }
        try {
            // The failure is kept on the request clock, the clock its window is later read on.
            Instant observedAt = RequestInfoExtractor.extractObservedAt(request);
            LoginFailureRecording.recordOnce(securityContextDataStore, username.trim(), null,
                    observedAt != null ? observedAt.toEpochMilli() : System.currentTimeMillis());
        } catch (Exception e) {
            log.error("Failed to record authentication failure context for user: {}", username, e);
        }
    }

    private boolean isKnownUsername(String username) {
        return StringUtils.hasText(username) && !UNKNOWN_USER.equals(username);
    }
    private Map<String, String> getClientInfo(HttpServletRequest request) {
        Map<String, String> clientInfo = new HashMap<>();
        clientInfo.put("userAgent", request.getHeader("User-Agent"));
        clientInfo.put("remoteAddr", request.getRemoteAddr());
        clientInfo.put("xForwardedFor", request.getHeader("X-Forwarded-For"));
        clientInfo.put("referer", request.getHeader("Referer"));
        return clientInfo;
    }

    private void logSecurityAudit(String username, String sessionId, AuthType factorType,
                                  AuthenticationException exception, long duration,
                                  Map<String, String> clientInfo, HttpServletRequest request) {

        String factorTypeStr = (factorType != null) ? factorType.name() : "PRIMARY_AUTH";

        log.warn("SECURITY_AUDIT - Authentication Failure: " +
                        "User=[{}], Session=[{}], Factor=[{}], " +
                        "Reason=[{}], Duration=[{}ms], " +
                        "ClientIP=[{}], UserAgent=[{}], XFF=[{}]",
                username, sessionId, factorTypeStr,
                exception.getMessage(), duration,
                clientInfo.get("remoteAddr"),
                clientInfo.get("userAgent"),
                clientInfo.get("xForwardedFor"));

        if (centralAuditFacade != null) {
            try {
                Map<String, Object> details = new HashMap<>();
                details.put("factorType", factorTypeStr);
                details.put("exceptionClass", exception.getClass().getSimpleName());
                details.put("durationMs", duration);
                details.put("xForwardedFor", clientInfo.get("xForwardedFor"));

                centralAuditFacade.recordAsync(AuditRecord.builder()
                        .eventCategory(AuditEventCategory.AUTHENTICATION_FAILURE)
                        .principalName(username != null ? username : "UNKNOWN")
                        .eventSource("IDENTITY")
                        .clientIp(clientInfo.get("remoteAddr"))
                        .sessionId(sessionId)
                        .userAgent(clientInfo.get("userAgent"))
                        .resourceIdentifier(username != null ? username : "UNKNOWN")
                        .requestUri(request.getRequestURI())
                        .httpMethod(request.getMethod())
                        .action("AUTHENTICATION")
                        .decision("DENY")
                        .outcome("FAILED")
                        .reason(exception.getMessage())
                        .details(details)
                        .build());
            } catch (Exception e) {
                log.error("Failed to audit authentication failure", e);
            }
        }
    }

    private static String decisionKey(HttpServletRequest request, FactorContext factorContext) {
        String person = ZeroTrustUserKey.person(factorContext.getUsername());
        boolean console = ConsoleSession.of(request)
                || ContexaSignInRealm.isAdminFlowType(factorContext.getFlowTypeName());
        return console ? ZeroTrustSubject.CONSOLE_KEY + person : person;
    }

}
