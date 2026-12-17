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
package io.contexa.contexaidentity.security.zerotrust;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.RequestPaths;
import io.contexa.contexacommon.security.UnifiedCustomUserDetails;
import io.contexa.contexacommon.security.ZeroTrustScreens;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.blocking.BlockableResponseWrapper;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.blocking.ResponseBlockedException;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.utils.WebUtil;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.EnumerationDetector;
import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import io.contexa.contexacommon.security.bridge.OAuth2AuthenticationSupport;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Objects;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;

@Slf4j
public class ZeroTrustAccessControlFilter extends OncePerRequestFilter {

    public static final String BLOCK_MFA_FLOW_ATTRIBUTE = "BLOCK_MFA_FLOW";
    /** The error of an agent request its own block stops. */
    public static final String AGENT_BLOCKED = "AGENT_BLOCKED";

    private AgentContainmentService agentContainment;

    private static final Duration ESCALATE_RETRY_TTL = Duration.ofMinutes(5);
    private static final Duration BLOCK_MFA_VERIFIED_TTL = Duration.ofHours(1);
    private static final int RETRY_AFTER_SECONDS = 30;
    private static final String LOGOUT_PATH = "/logout";
    private static final String ADMIN_MFA_API = "/contexa/admin/api/mfa";

    /** The folders of Contexa's own decision screens and of the release of a decision. */
    private static final List<String> DECISION_FOLDERS = List.of(
            "/contexa/zero-trust",
            SandboxStepUp.STEP_UP_PATH,
            "/contexa/api/aiam/sse/zero-trust",
            "/contexa/api/aiam/zero-trust",
            "/contexa/admin/api/aiam/sse/zero-trust",
            "/contexa/admin/api/aiam/zero-trust");

    private final ZeroTrustActionRepository actionRedisRepository;
    private final AuthResponseWriter responseWriter;
    private final IBlockedUserRecorder blockedUserRecorder;
    private final ChallengeMfaInitializer challengeMfaInitializer;
    private final AuthUrlProvider authUrlProvider;
    private final BlockingSignalBroadcaster blockingDecisionRegistry;
    private final int maxBlockMfaAttempts;
    private final MfaFlowUrlRegistry mfaFlowUrlRegistry;
    private UnanalysedRequestRecorder unanalysedRequestRecorder;
    private BooleanSupplier enforcing = () -> true;
    private SandboxStepUp sandboxStepUp;
    private BlockMfaStateStore blockMfaStateStore;
    private boolean monitoringHeaders = true;
    private ZeroTrustAction escalateTerminalAction;
    private volatile IngressRateLimitService ingressRateLimitService;
    private volatile EnumerationDetector enumerationDetector;

    public ZeroTrustAccessControlFilter(
            ZeroTrustActionRepository actionRedisRepository,
            AuthResponseWriter responseWriter,
            IBlockedUserRecorder blockedUserRecorder,
            ChallengeMfaInitializer challengeMfaInitializer,
            AuthUrlProvider authUrlProvider,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            int maxBlockMfaAttempts) {
        this(actionRedisRepository, responseWriter, blockedUserRecorder, challengeMfaInitializer,
                authUrlProvider, blockingDecisionRegistry, maxBlockMfaAttempts, null);
    }

    public ZeroTrustAccessControlFilter(
            ZeroTrustActionRepository actionRedisRepository,
            AuthResponseWriter responseWriter,
            IBlockedUserRecorder blockedUserRecorder,
            ChallengeMfaInitializer challengeMfaInitializer,
            AuthUrlProvider authUrlProvider,
            BlockingSignalBroadcaster blockingDecisionRegistry,
            int maxBlockMfaAttempts,
            MfaFlowUrlRegistry mfaFlowUrlRegistry) {
        this.actionRedisRepository = actionRedisRepository;
        this.responseWriter = responseWriter;
        this.blockedUserRecorder = blockedUserRecorder;
        this.challengeMfaInitializer = challengeMfaInitializer;
        this.authUrlProvider = authUrlProvider;
        this.blockingDecisionRegistry = blockingDecisionRegistry;
        this.maxBlockMfaAttempts = maxBlockMfaAttempts;
        this.mfaFlowUrlRegistry = mfaFlowUrlRegistry;
    }

    /** Keeps a request this filter stops under the decision in force in its session. */
    public void setUnanalysedRequestRecorder(UnanalysedRequestRecorder unanalysedRequestRecorder) {
        this.unanalysedRequestRecorder = unanalysedRequestRecorder;
    }

    /**
     * Whether decisions are enforced (the zero-trust mode is ENFORCE). Under SHADOW, OBSERVE or DISABLED nothing is
     * stopped: a restriction stored earlier stays stored and applies again under ENFORCE.
     */
    public void setEnforcing(BooleanSupplier enforcing) {
        this.enforcing = enforcing != null ? enforcing : () -> true;
    }

    /**
     * Mode SANDBOX: a BLOCK an administrator lets the user release by MFA goes to Contexa's verification-only
     * step-up instead of a Contexa MFA flow. Null in mode FULL.
     */
    public void setMonitoringHeaders(boolean monitoringHeaders) {
        this.monitoringHeaders = monitoringHeaders;
    }

    public void setSandboxStepUp(SandboxStepUp sandboxStepUp) {
        this.sandboxStepUp = sandboxStepUp;
    }

    /** Where the verification of an administrator under a BLOCK is read; null keeps the block list shut. */
    public void setBlockMfaStateStore(BlockMfaStateStore blockMfaStateStore) {
        this.blockMfaStateStore = blockMfaStateStore;
    }

    /**
     * What an ESCALATE ends as, null while allow-escalate-final-action keeps it. A built-in repository ends a stored
     * ESCALATE when it is read; this filter ends one a repository of the application's own still answers with.
     */
    public void setEscalateTerminalAction(ZeroTrustAction escalateTerminalAction) {
        this.escalateTerminalAction = escalateTerminalAction;
    }

    /** Optional per-subject ingress rate limiter enforced after authentication (off by default). */
    public void setIngressRateLimitService(IngressRateLimitService ingressRateLimitService) {
        this.ingressRateLimitService = ingressRateLimitService;
    }

    /** Optional sequential ID / distinct-resource enumeration detector (off by default). */
    public void setEnumerationDetector(EnumerationDetector enumerationDetector) {
        this.enumerationDetector = enumerationDetector;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = RequestPaths.of(request);
        return RequestPaths.isExactly(path, LOGOUT_PATH)
                || ConsoleSession.onReleasePath(request)
                || ZeroTrustScreens.isScreenResource(path)
                || ZeroTrustScreens.isDiscoveryDocument(path)
                || DECISION_FOLDERS.stream().anyMatch(folder -> RequestPaths.isWithin(path, folder));
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {

        Authentication auth = ContexaIdentity.of(request);

        // An anonymous visitor is nobody's user: all of them would share one decision, and one BLOCK would shut them all out.
        if (auth == null || !auth.isAuthenticated() || auth instanceof AnonymousAuthenticationToken || !enforcing.getAsBoolean()) {
            filterChain.doFilter(request, response);
            return;
        }

        // Read before the decision in force: a BLOCK the response did not pass is one received after it.
        long responseStartNanos = System.nanoTime();
        // An agent acting for the user reads and keeps its own decisions under its own key; the
        // user's own requests keep the user ID.
        String principal = extractUserId(request);
        String tenantId = RequestInfoExtractor.extractTenantId(request);
        AuthenticationStamp authStamp = request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP)
                instanceof AuthenticationStamp s ? s : null;
        ZeroTrustSubject subject = ZeroTrustSubject.of(principal, delegationStamp(request), tenantId, authStamp);
        boolean agentSubject = subject != null
                && (subject.delegatedAgent() || subject.kind() == SubjectKind.AUTONOMOUS_AGENT);
        String userId = subject != null ? subject.storageKey() : principal;
        String contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(request);
        ZeroTrustAction currentAction = subject != null
                ? subject.currentAction(actionRedisRepository, contextBindingHash)
                : actionRedisRepository.getCurrentAction(principal, contextBindingHash);

        if (currentAction != ZeroTrustAction.BLOCK
                && currentAction != ZeroTrustAction.ESCALATE
                && currentAction != ZeroTrustAction.PENDING_ANALYSIS) {
            if (!admitSubjectIngress(response, subject, principal)) {
                return;
            }
            String reqUri = RequestPaths.of(request);
            EnumerationDetector enumDetector = this.enumerationDetector;
            if (enumDetector != null && enumDetector.isEnabled()) {
                EnumerationDetector.Assessment assessment = enumDetector.record(userId, reqUri, 0);
                if (assessment.flagged()) {
                    writeTooManyRequests(response, 60L, "ENUMERATION_DETECTED",
                            assessment.reason() != null ? assessment.reason() : "ENUMERATION_DETECTED",
                            assessment.distinctIds());
                    return;
                }
            }
            passUntilBlocked(request, response, filterChain, userId, responseStartNanos);
            if (enumDetector != null && enumDetector.isEnabled()) {
                enumDetector.recordOutcome(userId, response.getStatus());
            }
            return;
        }

        String requestUri = RequestPaths.of(request);

        switch (currentAction) {
            case BLOCK -> {
                if (agentSubject) {
                    // An agent answers no factor made for people, so its block is not released by MFA.
                    recordStopped(auth, ZeroTrustAction.BLOCK);
                    writeAgentBlocked(request, response);
                } else {
                    handleBlockWithMfa(request, response, filterChain, auth, userId, requestUri);
                }
            }
            case ESCALATE -> {
                recordStopped(auth, ZeroTrustAction.ESCALATE);
                handleEscalate(request, response, userId, subject);
            }
            case PENDING_ANALYSIS -> {
                if (!admitSubjectIngress(response, subject, principal)) {
                    return;
                }
                String reqUri = RequestPaths.of(request);
                EnumerationDetector enumDetector = this.enumerationDetector;
                if (enumDetector != null && enumDetector.isEnabled()) {
                    EnumerationDetector.Assessment assessment = enumDetector.record(userId, reqUri, 0);
                    if (assessment.flagged()) {
                        writeTooManyRequests(response, 60L, "ENUMERATION_DETECTED",
                                assessment.reason() != null ? assessment.reason() : "ENUMERATION_DETECTED",
                                assessment.distinctIds());
                        return;
                    }
                }
                passUntilBlocked(request, response, filterChain, userId, responseStartNanos);
                if (enumDetector != null && enumDetector.isEnabled()) {
                    enumDetector.recordOutcome(userId, response.getStatus());
                }
            }
            default -> filterChain.doFilter(request, response);
        }
    }

    private boolean admitSubjectIngress(HttpServletResponse response, ZeroTrustSubject subject, String principal)
            throws IOException {
        IngressRateLimitService limiter = this.ingressRateLimitService;
        if (limiter == null || !limiter.isEnabled()) {
            return true;
        }
        Map<IngressRateLimitService.Tier, String> checks = new LinkedHashMap<>();
        if (subject != null && subject.delegatedAgent()) {
            if (StringUtils.hasText(subject.agentId())) {
                checks.put(IngressRateLimitService.Tier.AGENT, subject.agentId());
            }
            if (StringUtils.hasText(subject.delegationId())) {
                checks.put(IngressRateLimitService.Tier.DELEGATION, subject.delegationId());
            }
            if (StringUtils.hasText(subject.userId())) {
                checks.put(IngressRateLimitService.Tier.DELEGATOR_SWARM, subject.userId());
            }
        } else if (subject != null && subject.kind() == SubjectKind.AUTONOMOUS_AGENT) {
            String key = StringUtils.hasText(subject.agentId()) ? subject.agentId() : principal;
            if (StringUtils.hasText(key)) {
                checks.put(IngressRateLimitService.Tier.AGENT, key);
            }
        } else if (subject != null && subject.kind() == SubjectKind.SERVICE_CLIENT) {
            if (StringUtils.hasText(principal)) {
                checks.put(IngressRateLimitService.Tier.SERVICE_CLIENT, principal);
            }
        } else if (StringUtils.hasText(principal)) {
            checks.put(IngressRateLimitService.Tier.PERSON, principal);
        }
        IngressRateLimitService.Decision decision = limiter.tryAdmitAll(checks);
        if (!decision.admitted()) {
            writeTooManyRequests(response, decision.retryAfterSeconds(), "INGRESS_RATE_LIMIT",
                    decision.tier() != null ? decision.tier().name() : "UNKNOWN", decision.limit());
            return false;
        }
        return true;
    }

    private static void writeTooManyRequests(HttpServletResponse response, long retryAfterSeconds,
                                             String error, String detail, int limit) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(429);
        response.setHeader("Retry-After", Long.toString(Math.max(1L, retryAfterSeconds)));
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write("{\"error\":\"" + error + "\",\"tier\":\"" + detail + "\",\"limit\":" + limit + "}");
    }

    private void handleBlockWithMfa(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain,
                                    Authentication auth,
                                    String userId,
                                    String requestUri) throws IOException, ServletException {

        if (blockListOpenedByMfa(request, auth, userId, requestUri)) {
            ConsoleSession.openBlockList(request);
            continueAsTheAdministrator(request, response, filterChain, auth);
            return;
        }

        if (isBlockMfaPending(userId)) {
            long failCount = actionRedisRepository.getBlockMfaFailCount(userId);
            if (failCount >= maxBlockMfaAttempts) {
                log.warn("[ZeroTrustAccessControlFilter] BLOCK MFA attempts exhausted, denying MFA: userId={}", userId);
                recordStopped(auth, ZeroTrustAction.BLOCK);
                handleBlocked(request, response, userId);
                return;
            }

            if (isMfaRelatedPath(requestUri)) {
                filterChain.doFilter(request, response);
                return;
            }

            if (sandboxStepUp != null) {
                recordStopped(auth, ZeroTrustAction.BLOCK);
                sendToSandboxStepUp(request, response);
                return;
            }

            if (challengeMfaInitializer != null) {
                recordStopped(auth, ZeroTrustAction.BLOCK);
                initializeBlockMfa(request, response, auth, userId);
                return;
            }
        }

        recordStopped(auth, ZeroTrustAction.BLOCK);
        handleBlocked(request, response, userId);
    }

    /**
     * Where the console and the application share one account (FULL with CONTEXA_OWNED), the only administrator under a
     * BLOCK has nobody to lift it. An administrator who passed MFA in this very session reaches the people of the block
     * list, and no other page of the console or the application. It holds in mode FULL; in mode SANDBOX a BLOCK is
     * released through the step-up and the console signs in on the flow of Contexa's administrators.
     */
    private boolean blockListOpenedByMfa(HttpServletRequest request, Authentication auth, String userId, String requestUri) {
        return sandboxStepUp == null && blockMfaStateStore != null && ConsoleSession.isBlockList(requestUri)
                && ConsoleSession.administrator(auth)
                && blockMfaStateStore.isVerified(userId, SessionFingerprintUtil.verificationContext(request));
    }

    /**
     * The block list asks for the administrator's authority, and the BLOCK left the session's authentication its own alone.
     * The request runs on a context of its own with the account's authorities: the context the session holds stays as it
     * is, so they end with this request and the next one is read under the BLOCK again.
     */
    private void continueAsTheAdministrator(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain,
                                            Authentication auth) throws IOException, ServletException {
        SecurityContext session = SecurityContextHolder.getContext();
        SecurityContext ofThisRequest = SecurityContextHolder.createEmptyContext();
        ofThisRequest.setAuthentication(withItsOwnAuthorities(auth));
        SecurityContextHolder.setContext(ofThisRequest);
        try {
            filterChain.doFilter(request, response);
        } finally {
            SecurityContextHolder.setContext(session);
        }
    }

    private static Authentication withItsOwnAuthorities(Authentication auth) {
        if (!(auth.getPrincipal() instanceof UnifiedCustomUserDetails account)) {
            return auth;
        }
        UsernamePasswordAuthenticationToken own = UsernamePasswordAuthenticationToken.authenticated(account,
                auth.getCredentials(), account.getOriginalAuthorities());
        own.setDetails(auth.getDetails());
        return own;
    }

    /** A request stopped under the decision in force is kept in its session. */
    private void recordStopped(Authentication auth, ZeroTrustAction action) {
        if (unanalysedRequestRecorder != null) {
            unanalysedRequestRecorder.recordRequest(auth, action);
        }
    }

    private boolean isBlockMfaPending(String userId) {
        return actionRedisRepository.isBlockMfaPending(userId);
    }

    /**
     * The sign-in a user under a BLOCK needs to release it, by the paths the running flows name: the folders those paths
     * usually sit in are shared with the application, and any path of the application stays stopped.
     */
    private boolean isMfaRelatedPath(String requestUri) {
        if (RequestPaths.isWithin(requestUri, ADMIN_MFA_API)) {
            return true;
        }
        // In mode SANDBOX the sign-in of Contexa's main chain does not run and the release goes through the step-up: the paths below are
        // the application's, and a user under a BLOCK does not reach them.
        if (sandboxStepUp != null) {
            return false;
        }
        if (mfaFlowUrlRegistry != null) {
            if (matchesAnyMfaUrl(requestUri, mfaFlowUrlRegistry.getAllMfaRelatedUrls())
                    || mfaFlowUrlRegistry.getAllMfaInProgressUrls().contains(requestUri)) {
                return true;
            }
        }
        if (authUrlProvider != null) {
            if (matchesAnyMfaUrl(requestUri, authUrlProvider.getAllMfaRelatedUrls())
                    || authUrlProvider.getMfaInProgressUrls().contains(requestUri)) {
                return true;
            }
        }
        return false;
    }

    private boolean matchesAnyMfaUrl(String requestUri, Set<String> mfaUrls) {
        for (String mfaUrl : mfaUrls) {
            if (!StringUtils.hasText(mfaUrl) || "/".equals(mfaUrl)) {
                continue;
            }
            if (RequestPaths.isWithin(requestUri, mfaUrl)) {
                return true;
            }
        }
        return false;
    }

    /** Where the application signs its users in (SANDBOX): the release of a BLOCK by MFA continues on Contexa's step-up, with its purpose. */
    private void sendToSandboxStepUp(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String stepUpUrl = sandboxStepUp.stepUpUrl(request) + "?purpose=block";
        if (WebUtil.isApiOrAjaxRequest(request)) {
            Map<String, Object> body = new HashMap<>();
            body.put("error", "BLOCK_MFA_REQUIRED");
            body.put("message", "MFA verification required for block resolution");
            body.put("mfaUrl", stepUpUrl);
            responseWriter.writeErrorResponse(
                    response,
                    HttpServletResponse.SC_UNAUTHORIZED,
                    "BLOCK_MFA_REQUIRED",
                    "MFA verification required for block resolution",
                    request.getRequestURI(),
                    body);
        } else {
            response.sendRedirect(stepUpUrl);
        }
    }

    private void initializeBlockMfa(HttpServletRequest request,
                                    HttpServletResponse response,
                                    Authentication auth,
                                    String userId) throws IOException {
        try {
            request.setAttribute(BLOCK_MFA_FLOW_ATTRIBUTE, true);

            FactorContext context = challengeMfaInitializer.initializeChallengeFlow(
                    request, response, auth);

            String mfaPageUrl = buildMfaPageUrl(context, request);
            if (WebUtil.isApiOrAjaxRequest(request)) {
                Map<String, Object> body = new HashMap<>();
                body.put("error", "BLOCK_MFA_REQUIRED");
                body.put("message", "MFA verification required for block resolution");
                body.put("mfaUrl", mfaPageUrl);

                responseWriter.writeErrorResponse(
                        response,
                        HttpServletResponse.SC_UNAUTHORIZED,
                        "BLOCK_MFA_REQUIRED",
                        "MFA verification required for block resolution",
                        request.getRequestURI(),
                        body);
            } else {
                response.sendRedirect(mfaPageUrl);
            }
        } catch (Exception e) {
            log.error("[ZeroTrustAccessControlFilter] Failed to initialize block MFA: userId={}", userId, e);
            handleBlocked(request, response, userId);
        }
    }

    private AuthUrlProvider resolveProvider(FactorContext context) {
        if (context != null && context.getFlowTypeName() != null && mfaFlowUrlRegistry != null) {
            AuthUrlProvider flowProvider = mfaFlowUrlRegistry.getProvider(context.getFlowTypeName());
            if (flowProvider != null) {
                return flowProvider;
            }
        }
        return Objects.requireNonNull(authUrlProvider, "AuthUrlProvider must not be null in ZeroTrustAccessControlFilter");
    }

    private String buildMfaPageUrl(FactorContext context, HttpServletRequest request) {
        AuthUrlProvider provider = resolveProvider(context);
        MfaState currentState = context.getCurrentState();
        String contextPath = request.getContextPath();

        if (currentState == MfaState.FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION) {
            AuthType currentFactor = context.getCurrentProcessingFactor();
            if (currentFactor != null) {
                return switch (currentFactor) {
                    case MFA_OTT -> contextPath + provider.getOttRequestCodeUi();
                    case MFA_PASSKEY -> contextPath + provider.getPasskeyChallengeUi();
                    default -> contextPath + provider.getMfaSelectFactor();
                };
            }
        }

        return contextPath + provider.getMfaSelectFactor();
    }

    private void handleBlocked(HttpServletRequest request,
                               HttpServletResponse response,
                               String userId) throws IOException {

        // The screens of a decision answer the application's user; a console session goes where a block is lifted.
        String redirectUrl = request.getContextPath()
                + (ConsoleSession.of(request) ? "/contexa/admin/blacklist" : "/contexa/zero-trust/blocked");

        Map<String, Object> body = new HashMap<>();
        body.put("error", "ACCOUNT_BLOCKED");
        body.put("message", "Your account has been blocked due to security concerns");
        body.put("adminReviewRequired", true);
        body.put("redirectUrl", redirectUrl);

        if (WebUtil.isApiOrAjaxRequest(request)) {
            log.warn("[Contexa][Enforce] BLOCK enforced (403): user={}, path={} {}, redirectUrl={}",
                    userId, request.getMethod(), request.getRequestURI(), redirectUrl);
            responseWriter.writeErrorResponse(
                    response,
                    HttpServletResponse.SC_FORBIDDEN,
                    "ACCOUNT_BLOCKED",
                    "Your account has been blocked due to security concerns",
                    request.getRequestURI(),
                    body);
        } else {
            log.warn("[Contexa][Enforce] BLOCK enforced (redirect): user={}, path={} {}, target={}",
                    userId, request.getMethod(), request.getRequestURI(), redirectUrl);
            response.sendRedirect(redirectUrl);
        }
    }

    private void handleEscalate(HttpServletRequest request,
                                HttpServletResponse response,
                                String userId,
                                ZeroTrustSubject subject) throws IOException {

        // A repository of the application's own may still answer ESCALATE. It ends here, never as a promotion; the
        // challenge filter has run by now, so this request is told to retry and the retry meets the action stored.
        // A terminal BLOCK goes on below: the promotion writes its flag and its record.
        if (escalateTerminalAction != null && escalateTerminalAction != ZeroTrustAction.BLOCK) {
            actionRedisRepository.saveAction(userId, escalateTerminalAction, Map.of());
            respondWithReviewInProgress(request, response);
            return;
        }

        ZeroTrustAction hashAction = actionRedisRepository.getActionFromHash(userId);

        if (hashAction != null) {
            actionRedisRepository.setEscalateRetry(userId, ESCALATE_RETRY_TTL);
            respondWithReviewInProgress(request, response);
            return;
        }

        if (actionRedisRepository.hasEscalateRetry(userId)) {
            respondWithReviewInProgress(request, response);
            return;
        }

        promoteEscalateToBlock(userId, request, response, subject);
    }

    private void respondWithReviewInProgress(HttpServletRequest request,
                                             HttpServletResponse response) throws IOException {

        String returnUrl = URLEncoder.encode(request.getRequestURI(), StandardCharsets.UTF_8);
        String redirectUrl = request.getContextPath()
                + "/contexa/zero-trust/analysis-pending?returnUrl=" + returnUrl;

        Map<String, Object> body = new HashMap<>();
        body.put("error", "SECURITY_REVIEW_IN_PROGRESS");
        body.put("message", "Security analysis in progress");
        body.put("retryAfterSeconds", RETRY_AFTER_SECONDS);
        body.put("redirectUrl", redirectUrl);

        response.setHeader("Retry-After", String.valueOf(RETRY_AFTER_SECONDS));

        if (WebUtil.isApiOrAjaxRequest(request)) {
            log.warn("[Contexa][Enforce] ESCALATE enforced (423): path={} {}, retryAfterSeconds={}",
                    request.getMethod(), request.getRequestURI(), RETRY_AFTER_SECONDS);
            responseWriter.writeErrorResponse(
                    response,
                    423,
                    "SECURITY_REVIEW_IN_PROGRESS",
                    "Security analysis in progress",
                    request.getRequestURI(),
                    body);
        } else {
            log.warn("[Contexa][Enforce] ESCALATE enforced (redirect): path={} {}, target={}",
                    request.getMethod(), request.getRequestURI(), redirectUrl);
            response.sendRedirect(redirectUrl);
        }
    }

    private void promoteEscalateToBlock(String userId,
                                        HttpServletRequest request,
                                        HttpServletResponse response,
                                        ZeroTrustSubject subject) throws IOException {
        boolean delegatedAgent = subject != null && subject.delegatedAgent();
        boolean agent = subject != null && subject.agentId() != null;
        try {
            ZeroTrustAction currentAction = actionRedisRepository.getActionFromHash(userId);
            if (currentAction == ZeroTrustAction.BLOCK) {
                respondBlocked(request, response, userId, delegatedAgent);
                return;
            }

            String requestId = UUID.randomUUID().toString();
            String contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(request);

            Map<String, Object> fields = new HashMap<>();
            fields.put("promotedFrom", "ESCALATE");
            fields.put("promotionReason", "ESCALATE TTL expired without resolution");
            if (contextBindingHash != null) {
                fields.put("contextBindingHash", contextBindingHash);
            }

            actionRedisRepository.saveAction(userId, ZeroTrustAction.BLOCK, fields);
            actionRedisRepository.setBlockedFlag(userId);
            if (blockingDecisionRegistry != null) {
                blockingDecisionRegistry.registerBlock(userId);
            }

            Authentication auth = ContexaIdentity.of(request);
            String username = ContexaIdentity.userId(request);

            // An agent is no blocked person; the agent itself is stopped.
            if (agent && agentContainment != null) {
                agentContainment.onBlock(subject, clientIdOf(auth),
                        null, "Auto-promoted from ESCALATE: TTL expired without resolution", requestId);
            }
            if (blockedUserRecorder != null && !agent) {
                // The block keeps the request's tenant for the release's learning.
                String tenantId = RequestInfoExtractor.extractTenantId(request);
                String reason = "Auto-promoted from ESCALATE: TTL expired without resolution";
                if (tenantId != null && !tenantId.isBlank()) {
                    blockedUserRecorder.recordBlock(requestId, userId, username, ZeroTrustAction.BLOCK.name(),
                            reason, request.getRemoteAddr(), request.getHeader("User-Agent"), tenantId);
                } else {
                    blockedUserRecorder.recordBlock(requestId, userId, username, ZeroTrustAction.BLOCK.name(),
                            reason, request.getRemoteAddr(), request.getHeader("User-Agent"));
                }
            }

            log.warn("[ZeroTrustAccessControlFilter] ESCALATE promoted to BLOCK: userId={}", userId);
        } catch (Exception e) {
            log.error("[ZeroTrustAccessControlFilter] Failed to promote ESCALATE to BLOCK: userId={}", userId, e);
        }

        respondBlocked(request, response, userId, delegatedAgent);
    }

    private void respondBlocked(HttpServletRequest request, HttpServletResponse response, String userId,
                                boolean delegatedAgent) throws IOException {
        if (delegatedAgent) {
            writeAgentBlocked(request, response);
        } else {
            handleBlocked(request, response, userId);
        }
    }

    /** An agent's request stopped by the agent's block; the person's account is not blocked. */
    private void writeAgentBlocked(HttpServletRequest request, HttpServletResponse response) throws IOException {
        Map<String, Object> body = new HashMap<>();
        body.put("error", AGENT_BLOCKED);
        body.put("message", "This agent's requests for the user are stopped by a security decision");
        responseWriter.writeErrorResponse(
                response,
                HttpServletResponse.SC_FORBIDDEN,
                AGENT_BLOCKED,
                "This agent's requests for the user are stopped by a security decision",
                request.getRequestURI(),
                body);
    }

    /** What stops an agent whose escalation turned into a block. */
    public void setAgentContainment(AgentContainmentService agentContainment) {
        this.agentContainment = agentContainment;
    }

    /** The client the request's token was issued to, or null without a token. */
    private static String clientIdOf(Authentication authentication) {
        Map<String, Object> claims = OAuth2AuthenticationSupport.tokenClaims(authentication);
        Object clientId = claims != null ? claims.get("client_id") : null;
        if (clientId == null && claims != null) {
            clientId = claims.get("azp");
        }
        return clientId != null ? clientId.toString() : null;
    }

    /** The delegation the bridge stamped on the request, or null. */
    private static DelegationStamp delegationStamp(HttpServletRequest request) {
        return request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP) instanceof DelegationStamp stamp
                ? stamp : null;
    }

    /**
     * Lets the request go on with a response a BLOCK received after its start cuts. An ALLOW says nothing of what follows
     * it: a stream started in the seconds an ALLOW lasts runs far past it, and only a response that is wrapped can stop.
     */
    private void passUntilBlocked(HttpServletRequest request,
                                  HttpServletResponse response,
                                  FilterChain filterChain,
                                  String userId,
                                  long responseStartNanos) throws ServletException, IOException {
        if (blockingDecisionRegistry == null) {
            filterChain.doFilter(request, response);
            return;
        }

        String blockedRedirectUrl = resolveBlockedRedirectUrl();
        BlockableResponseWrapper wrapper = new BlockableResponseWrapper(
                response, blockingDecisionRegistry, userId, blockedRedirectUrl, responseStartNanos);
        if (!monitoringHeaders) {
            wrapper.omitMonitoringHeaders();
        }
        // The block signal stays after a cut, so the user's other responses in flight are cut too; the release
        // paths (MFA success, administrator, account purge) clear it.
        try {
            filterChain.doFilter(request, wrapper);
        } catch (IOException e) {
            if (wrapper.isCut()) {
                log.error("[ZeroTrustAccessControlFilter] Response aborted for blocked user (IOException): userId={}", userId);
                if (!response.isCommitted()) {
                    response.sendRedirect(request.getContextPath() + "/");
                    return;
                }
            }
            throw e;
        } catch (ResponseBlockedException e) {
            log.error("[ZeroTrustAccessControlFilter] Response aborted for blocked user (PrintWriter): userId={}", userId);
            if (!response.isCommitted()) {
                response.sendRedirect(request.getContextPath() + "/");
                return;
            }
            throw new IOException("Response blocked by security decision: userId=" + userId, e);
        }
    }

    private String resolveBlockedRedirectUrl() {
        if (authUrlProvider != null) {
            try {
                String urlPrefix = authUrlProvider.getUrlPrefix();
                return (urlPrefix != null ? urlPrefix : "") + "/contexa/zero-trust/blocked";
            } catch (Exception ignored) {
            }
        }
        return "/contexa/zero-trust/blocked";
    }

    /**
     * The subject the decision is keyed by: the user Contexa names the request for
     * ({@link ContexaIdentity#userId}), so a user the application's {@code ContexaSubjectMapper} or resolver named is the
     * one keyed, never the text of the application's own principal object.
     */
    private String extractUserId(HttpServletRequest request) {
        String subject = ContexaIdentity.userId(request);
        return subject != null ? subject : "unknown";
    }
}
