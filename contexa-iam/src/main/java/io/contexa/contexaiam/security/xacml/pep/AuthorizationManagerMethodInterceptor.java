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
package io.contexa.contexaiam.security.xacml.pep;

import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.service.AuthorizationDenialRecorder;
import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.annotation.ResourceImportance;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacommon.store.RequestPathScope;
import io.contexa.contexacommon.store.StoreFailures;
import io.contexa.contexacore.autonomous.context.support.ResourceImportanceResolver;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.execution.RapidProtectableReentryDeniedException;
import io.contexa.contexacore.autonomous.execution.ZeroTrustAccessDeniedException;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.metrics.AuthorizationMetrics;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacommon.security.SandboxIdentityNotice;
import io.contexa.contexacommon.security.bridge.AgentRequestConfirmation;
import io.contexa.contexacommon.security.bridge.ArgumentOrigins;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacore.autonomous.agent.AgentScopeRestriction;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.context.support.ArgumentOriginLines;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.springframework.aop.Pointcut;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.aop.support.AopUtils;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import io.contexa.contexacommon.security.ConsoleSession;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.authorization.method.AuthorizationAdvisor;
import org.springframework.security.authorization.method.AuthorizationInterceptorsOrder;
import org.springframework.security.authorization.method.MethodAuthorizationDeniedHandler;
import org.springframework.security.authorization.method.ThrowingMethodAuthorizationDeniedHandler;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

import java.lang.reflect.Method;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.concurrent.atomic.AtomicLong;

@Slf4j
public class AuthorizationManagerMethodInterceptor
        implements MethodInterceptor, AuthorizationAdvisor, SmartInitializingSingleton {

    private final Pointcut pointcut;
    private ProtectableMethodAuthorizationManager authorizationManager;
    private DelegatorAuthority delegatorAuthority;
    private ProtectableRapidReentryGuard rapidReentryGuard;
    /**
     * Sets the collaborators once: the advisor is created while post-processors are registered (the auto-proxy creator
     * looks its advisors up then), and resolving its collaborators then would create their whole graph early.
     */
    private volatile Runnable collaboratorResolver;
    private final MethodAuthorizationDeniedHandler defaultHandler = new ThrowingMethodAuthorizationDeniedHandler();
    private final int order = AuthorizationInterceptorsOrder.FIRST.getOrder() + 1;
    private final Supplier<SecurityContextHolderStrategy> securityContextHolderStrategy = SecurityContextHolder::getContextHolderStrategy;
    private ZeroTrustEventPublisher zeroTrustEventPublisher;
    private AuthorizationMetrics metricsCollector;
    private SynchronousProtectableDecisionService synchronousProtectableDecisionService;
    private SecurityZeroTrustProperties securityZeroTrustProperties;
    private ProtectableResourceCertificationGate protectableResourceCertificationGate;
    private ProtectableLlmSuppressionWriter protectableLlmSuppressionWriter;
    private AuthorizationDenialRecorder authorizationDenialRecorder;
    private AgentScopeService agentScopeService;
    private ContexaStores contexaStores = new ContexaStores();
    private ZeroTrustCoverageCounter coverageCounter;
    private AuthenticationTrustResolver authenticationTrustResolver = new AuthenticationTrustResolverImpl();
    private final AtomicLong lastWithoutUserReport = new AtomicLong();
    private final AtomicLong lastUnidentifiedUserReport = new AtomicLong();
    private final Set<String> warnedHighRiskAsyncMethods = ConcurrentHashMap.newKeySet();
    private static final Set<String> HIGH_RISK_PROTECTABLE_ACTIONS = Set.of("DELETE", "EXPORT");

    /** Why a call without a user is refused where Contexa decides on users (SHADOW, ENFORCE). */
    private static final String NO_USER = "the request has no signed-in user: neither the application's Spring Security nor the"
            + " bridge (a ContexaSubjectResolver bean, or a ContexaSubject in the request attribute ctxa.subject) made one known";
    /** Why a call of a signed-in user Contexa cannot name is not decided. */
    private static final String UNIDENTIFIED_USER = "Contexa cannot tell who the signed-in user is";
    private static final long WITHOUT_USER_REPORT_INTERVAL_MILLIS = 60_000L;
    private Consumer<HttpServletRequest> identityResolution;
    private Function<Authentication, ContexaIdentity> identityWithoutRequest;
    private volatile boolean failClosedOnStoreFailureForSensitive;

    public AuthorizationManagerMethodInterceptor(
            Pointcut pointcut,
            ProtectableMethodAuthorizationManager authorizationManager,
            ProtectableRapidReentryGuard rapidReentryGuard) {
        this.pointcut = pointcut;
        this.authorizationManager = authorizationManager;
        this.rapidReentryGuard = rapidReentryGuard;
    }

    /** An advisor whose collaborators are set by the collaborator resolver, before its first call. */
    public AuthorizationManagerMethodInterceptor(Pointcut pointcut, Runnable collaboratorResolver) {
        this.pointcut = pointcut;
        this.collaboratorResolver = collaboratorResolver;
    }

    public void setFailClosedOnStoreFailureForSensitive(boolean failClosedOnStoreFailureForSensitive) {
        this.failClosedOnStoreFailureForSensitive = failClosedOnStoreFailureForSensitive;
    }

    /** Resolves the collaborators once every singleton exists, so a missing one still fails the start. */
    @Override
    public void afterSingletonsInstantiated() {
        resolveCollaborators();
    }

    private void resolveCollaborators() {
        if (collaboratorResolver == null) {
            return;
        }
        synchronized (this) {
            Runnable resolver = collaboratorResolver;
            if (resolver != null) {
                resolver.run();
                collaboratorResolver = null;
            }
        }
    }

    @Override
    public Object invoke(MethodInvocation mi) throws Throwable {
        resolveCollaborators();
        if (hasNoUserToDecide()) {
            recordRanWithoutUser(mi);
            return proceed(mi);
        }
        Authentication authentication = getAuthentication(currentRequest());
        if (currentRequest() != null || identityWithoutRequest == null || !isLlmAnalysisAllowed()) {
            return invoke(mi, authentication);
        }
        ContexaIdentity before = ContexaIdentity.bindWithoutRequest(identityWithoutRequest.apply(authentication));
        try {
            return invoke(mi, authentication);
        } finally {
            ContexaIdentity.bindWithoutRequest(before);
        }
    }

    private Object invoke(MethodInvocation mi, Authentication authentication) throws Throwable {
        // Report once an application that signs users in after Contexa's request filters.
        SandboxIdentityNotice.reportAtProtectedMethod(currentRequest(), authentication);
        boolean unidentifiedUser = isUnidentified(authentication);
        if (unidentifiedUser) {
            passOrRefuseUnidentifiedUser(mi, authentication);
        }
        boolean granted = false;
        boolean publishEvent = true;
        String denialReason = null;
        boolean invoked = false;
        String executionFailure = null;
        String checkFailure = null;
        Protectable protectable = resolveProtectable(mi);
        boolean escalatedOrDeclaredSync = isSyncProtectable(mi, protectable);
        // Where a console session lifts a restriction no decision stands in its way.
        boolean llmAnalysisAllowed = isLlmAnalysisAllowed() && !unidentifiedUser
                && !ConsoleSession.onReleasePath(currentRequest());
        boolean rapidReentryAllowed = true;
        // How this call is settled here without an analysis of its own, counted once at the end.
        String settledHere = null;
        ZeroTrustSpringEvent preparedEvent = null;
        if (llmAnalysisAllowed && coverageCounter != null) {
            coverageCounter.protectedCall();
        }

        RequestPathScope.enter();
        try {
            if (!llmAnalysisAllowed) {
                publishEvent = false;
                log.debug("[ZeroTrust] No AI decision analysis for Protectable invocation. mode={}, unidentifiedUser={}",
                        securityZeroTrustMode(), unidentifiedUser);
            } else {
                rapidReentryAllowed = rapidReentryGuard.tryAcquire(authentication, mi, securityZeroTrustMode());
                if (!rapidReentryAllowed && !escalatedOrDeclaredSync) {
                    publishEvent = false;
                    settledHere = ZeroTrustCoverageCounter.RAPID_REENTRY;
                    recordSuppressedProtectable(authentication, mi, "RAPID_REENTRY_ACTOR_SESSION");
                    log.info("[Contexa][Protectable] Skipped duplicate async analysis (rapid re-entry window): mode={}, user={}, resource={}",
                            securityZeroTrustMode(), userIdForLog(authentication), buildResourceId(mi, protectable));
                } else if (!rapidReentryAllowed) {
                    publishEvent = false;
                    settledHere = ZeroTrustCoverageCounter.RAPID_REENTRY_SYNC;
                    recordSuppressedProtectable(authentication, mi, "RAPID_REENTRY_ACTOR_SESSION_SYNC");
                    if (isEnforcementDisabled()) {
                        log.debug("[ZeroTrust][SHADOW] Actor-session protectable analysis is already in progress. Access will proceed and duplicate analysis will be skipped.");
                    } else {
                        throw ZeroTrustAccessDeniedException.analysisRequired(actorSessionDecisionScopeId());
                    }
                }
            }

            try {
                authorizationManager.protectable(() -> authentication, mi);
            } catch (RuntimeException unfinished) {
                if (!StoreFailures.isStoreFailure(unfinished)) {
                    throw unfinished;
                }
                // A store that did not answer says nothing about the user: the method policies stay unknown, and the call
                // goes on as the operating mode specifies unless its resource is sensitive.
                checkFailure = unfinished.getClass().getSimpleName();
            }
            checkDelegatorAuthority(mi, authentication);
            if (llmAnalysisAllowed) {
                enforceAgentScopeNarrowing(mi, authentication, protectable);
                enforceDeterministicArgumentOriginGuard(mi, authentication, protectable);
                enforcePromptQualityCertificateGate(mi, authentication, protectable);
            }

            boolean decideInPlace = escalatedOrDeclaredSync;
            if (llmAnalysisAllowed && !decideInPlace) {
                // A stored BLOCK, CHALLENGE or ESCALATE restricts every request of the user; an asynchronous method
                // does not wait for a new decision, so the one in force is enforced before it runs. A person's call
                // whose session, address or browser changed does wait: the gate holds it and answers with its verdict.
                SynchronousProtectableDecisionService.AsyncGateResult gateResult = asyncGateWithEvent(mi, authentication);
                SynchronousProtectableDecisionService.AsyncProtectableGate gate = gateResult.gate();
                preparedEvent = gateResult.preparedEvent();
                ZeroTrustAction restriction = gate.restriction();
                if (restriction != null) {
                    if (isEnforcementDisabled()) {
                        log.info("[ZeroTrust][SHADOW] stored decision observed for async Protectable but not enforced. resource={}, action={}",
                                buildResourceId(mi, protectable), restriction);
                    } else {
                        String resourceId = buildResourceId(mi, protectable);
                        log.warn("[Contexa][Enforce] Blocked async @Protectable by active decision: user={}, resource={}, path={}, activeAction={}",
                                userIdForLog(authentication), resourceId, requestSummaryForLog(), restriction);
                        publishEvent = false;
                        settledHere = gate.coverage();
                        throw toZeroTrustAccessDeniedException(restriction, resourceId);
                    }
                } else if (gate.passed()) {
                    // One of the few reads of a resource the host declared non-sensitive that pass while the
                    // first is decided. The first publishes its event, which is the analysis that decides; the others
                    // are recorded by the gate and publish nothing, so one question is asked once.
                    publishEvent = gate.publishesEvent();
                    // A call whose event is published is decided by its analysis; one that only passes, by the gate.
                    settledHere = publishEvent ? null : gate.coverage();
                } else if (gate.decideInPlace()) {
                    // An agent request with no decision on record is not let through; it is decided here as a
                    // synchronous method's request is. One already being analysed for the same session waits.
                    if (rapidReentryAllowed) {
                        decideInPlace = true;
                    } else if (!isEnforcementDisabled()) {
                        throw ZeroTrustAccessDeniedException.analysisRequired(actorSessionDecisionScopeId());
                    }
                }
            }

            if (llmAnalysisAllowed && rapidReentryAllowed && decideInPlace) {
                String syncResourceId = buildResourceId(mi, protectable);
                log.info("[Contexa][Protectable] Sync evaluation started (waiting for AI decision before execution): mode={}, user={}, resource={}, path={}",
                        securityZeroTrustMode(), userIdForLog(authentication), syncResourceId, requestSummaryForLog());
                SynchronousProtectableDecisionService.SyncDecisionResult syncDecision;
                try {
                    syncDecision = evaluateSynchronousProtectable(mi, authentication, escalatedOrDeclaredSync);
                } catch (RuntimeException syncEvaluationFailure) {
                    if (!isEnforcementDisabled()) {
                        if (!StoreFailures.isStoreFailure(syncEvaluationFailure)) {
                            throw syncEvaluationFailure;
                        }
                        String sensitiveFailure = checkFailure != null ? checkFailure
                                : (failClosedOnStoreFailureForSensitive
                                        ? "sync_evaluation_store_failure: " + syncEvaluationFailure.getMessage()
                                        : null);
                        refuseSensitiveCallWithoutItsPolicies(mi, authentication, protectable, sensitiveFailure, publishEvent);
                        contexaStores.passedWithoutDecision();
                        granted = true;
                        invoked = true;
                        return proceed(mi);
                    }
                    log.error("[ZeroTrust][SHADOW] sync Protectable evaluation failed and was not enforced. Access will proceed. resource={}",
                            syncResourceId, syncEvaluationFailure);
                    publishEvent = false;
                    granted = true;
                    invoked = true;
                    return proceed(mi);
                }
                boolean shadowObserved = isEnforcementDisabled() || isShadowBoundaryEvent(syncDecision.event());
                if (shadowObserved) {
                    ZeroTrustAction observedAction = resolveObservedSyncAction(syncDecision);
                    log.info("[Contexa][Protectable] Sync evaluation observed (SHADOW, not enforced): user={}, resource={}, path={}, observedAction={}",
                            userIdForLog(authentication), syncResourceId, requestSummaryForLog(), observedAction);
                    publishEvent = false;
                } else if (syncDecision.action() != ZeroTrustAction.ALLOW) {
                    log.warn("[Contexa][Enforce] Sync @Protectable denied before method execution: user={}, resource={}, path={}, action={}",
                            userIdForLog(authentication), syncResourceId, requestSummaryForLog(), syncDecision.action());
                    publishEvent = false;
                    throw toZeroTrustAccessDeniedException(syncDecision, syncResourceId);
                } else {
                    log.info("[Contexa][Protectable] Sync evaluation passed: mode={}, user={}, resource={}, path={}, action=ALLOW",
                            securityZeroTrustMode(), userIdForLog(authentication), syncResourceId, requestSummaryForLog());
                    publishEvent = false;
                }
            }

            if (llmAnalysisAllowed) {
                refuseSensitiveCallWithoutItsPolicies(mi, authentication, protectable, checkFailure, publishEvent);
            }
            if (llmAnalysisAllowed && (checkFailure != null || contexaStores.anyDown())) {
                contexaStores.passedWithoutDecision();
            }
            granted = true;
            invoked = true;
            return proceed(mi);

        } catch (AuthorizationDeniedException denied) {
            boolean wouldPublish = publishEvent;
            granted = false;
            publishEvent = false;
            denialReason = denied.getMessage();
            if (denied instanceof RapidProtectableReentryDeniedException || denied instanceof ZeroTrustAccessDeniedException) {
                publishEvent = false;
                throw denied;
            }
            if (llmAnalysisAllowed && wouldPublish && settledHere == null) {
                // The refusal keeps the call's event from the analysis.
                settledHere = ZeroTrustCoverageCounter.POLICY_DENIED;
            }
            if (llmAnalysisAllowed && authorizationDenialRecorder != null) {
                // A real refusal is not analysed, but it is a fact of the session and of the user's scope.
                authorizationDenialRecorder.record(mi, authentication, denialReason);
            }
            if (!invoked) {
                // The method policies or the delegator's authority refused the call before the method ran; a refusal
                // from inside the method is the application's own.
                ProtectableRefusalFilter.markRefusal(currentRequest(), denied);
            }
            return handle(mi, denied);

        } catch (Exception e) {
            if (invoked) {
                // The method ran and threw: authorization let it run, so this is a business failure, not a denial.
                executionFailure = e.getClass().getSimpleName();
            } else {
                // No check said no: a failure of the check is no refusal, and it is not recorded as one.
                granted = false;
                denialReason = e.getMessage();
                checkFailure = e.getClass().getSimpleName();
                if (e instanceof AuthenticationException missingUser) {
                    // A method policy needs a user the call does not have: the call is refused for it, as Spring
                    // Security's translation answers such an exception on a path a chain covers.
                    ProtectableRefusalFilter.markRefusal(currentRequest(), missingUser);
                }
            }
            throw e;

        } finally {
            if (llmAnalysisAllowed && coverageCounter != null) {
                coverageCounter.settled(settledHere);
            }
            try {
                if (publishEvent && llmAnalysisAllowed) {
                    String executionOutcome = invoked
                            ? (executionFailure != null ? ZeroTrustEventPublisher.METHOD_FAILED : ZeroTrustEventPublisher.METHOD_COMPLETED)
                            : null;
                    publishAuthorizationEvent(mi, authentication, granted, denialReason, executionOutcome, executionFailure,
                            checkFailure, preparedEvent);
                }
            } finally {
                RequestPathScope.leave();
            }
        }
    }

    /**
     * The method policies were not read, so a DENY among them is not known, and no decision of the model speaks for
     * a policy. A sensitive resource does not go on then, as it does not without a decision while the analysis is behind.
     * The refusal is this request's, nothing is stored, and a restriction in force has answered before it. A
     * general resource goes on, as the operating mode specifies: stopping every call would turn the outage into one of
     * the application.
     *
     * @param publish whether the call still has to tell the analysis of itself
     */
    private void refuseSensitiveCallWithoutItsPolicies(MethodInvocation mi, Authentication authentication,
                                                       Protectable protectable, String checkFailure, boolean publish) {
        if (checkFailure == null || isEnforcementDisabled() || !sensitive(mi, authentication, protectable)) {
            return;
        }
        String resourceId = buildResourceId(mi, protectable);
        log.warn("[ZeroTrust] Refusing a sensitive Protectable resource: its method policies could not be read. resource={}",
                resourceId);
        if (publish) {
            publishAuthorizationEvent(mi, authentication, false, null, ZeroTrustEventPublisher.METHOD_NOT_RUN, null,
                    checkFailure);
        }
        throw ZeroTrustAccessDeniedException.challengeRequired(resourceId);
    }

    /** Whether the call is for a sensitive resource; what the method declares answers when its facts cannot be read. */
    private boolean sensitive(MethodInvocation mi, Authentication authentication, Protectable protectable) {
        if (synchronousProtectableDecisionService != null) {
            try {
                return synchronousProtectableDecisionService.sensitive(mi, authentication);
            } catch (RuntimeException unread) {
                if (!StoreFailures.isStoreFailure(unread)) {
                    throw unread;
                }
            }
        }
        return protectable != null && ResourceImportanceResolver.resolve(protectable.importance(), protectable.sensitivity())
                == ResourceImportance.SENSITIVE;
    }

    /** The method is the application's: what it does with its time is not bounded as Contexa's own work is. */
    private Object proceed(MethodInvocation mi) throws Throwable {
        int contexaWork = RequestPathScope.suspend();
        try {
            return mi.proceed();
        } catch (AuthorizationDeniedException ex) {
            if (authorizationManager instanceof MethodAuthorizationDeniedHandler handler) {
                return handler.handleDeniedInvocation(mi, ex);
            }
            return defaultHandler.handleDeniedInvocation(mi, ex);
        } finally {
            RequestPathScope.resume(contexaWork);
        }
    }

    private Object handle(MethodInvocation mi, AuthorizationDeniedException denied) {
        if (authorizationManager instanceof MethodAuthorizationDeniedHandler handler) {
            return handler.handleDeniedInvocation(mi, denied);
        }
        return defaultHandler.handleDeniedInvocation(mi, denied);
    }

    /**
     * A scheduled or asynchronous call on a thread that holds neither a user nor a request is no one's request, so
     * there is nothing to decide. A request with no user, and an anonymous visitor's context, which names a known nobody,
     * go to {@link #getAuthentication()}; a user carried into the thread is decided as in a request.
     */
    private boolean hasNoUserToDecide() {
        return this.securityContextHolderStrategy.get().getContext().getAuthentication() == null && currentRequest() == null;
    }

    /** A record that fails stays a logged failure: it must not stop the application's job. */
    private void recordRanWithoutUser(MethodInvocation mi) {
        if (protectableLlmSuppressionWriter == null || !isLlmAnalysisAllowed()) {
            return;
        }
        try {
            protectableLlmSuppressionWriter.recordRanWithoutUser(mi, securityZeroTrustMode());
        } catch (RuntimeException e) {
            log.error("Failed to record a protected method that ran with no user: {}", buildResourceId(mi), e);
        }
    }

    /**
     * The user the call is decided for. A mode that decides on users (SHADOW, ENFORCE) refuses a call without one, as
     * before: with an access denial that carries the missing authentication, so that an application's own exception
     * handling answers it as the denial it is, not as an unknown failure. A mode that decides on nobody (OBSERVE,
     * DISABLED) leaves the call as the application made it: it goes on as a signed-in user's call does there, and the
     * method policies decide on what the context holds, a visitor or nobody.
     * <p>
     * The user is the one Contexa decides for ({@link ContexaIdentity}): the application's signed-in user, else the
     * user the bridge resolved for Contexa alone, resolved here when the application made it known after Contexa's
     * request filters. The application's security context is read, never written.
     */
    private Authentication getAuthentication(HttpServletRequest request) {
        if (request != null && identityResolution != null) {
            identityResolution.accept(request);
        }
        Authentication authentication = request != null
                ? ContexaIdentity.of(request)
                : this.securityContextHolderStrategy.get().getContext().getAuthentication();
        boolean isAnonymous = this.authenticationTrustResolver.isAnonymous(authentication);
        if ((authentication == null || isAnonymous) && isLlmAnalysisAllowed()) {
            reportWithoutUser(request);
            throw ProtectableRefusalFilter.markRefusal(currentRequest(), ProtectableRefusalFilter.withoutUser(NO_USER));
        }
        return authentication;
    }

    /**
     * Whether the application signed a user in that Contexa cannot name, where the mode decides on users: a principal
     * object only the application knows, with no mapper that reads it and no resolver or request attribute that names its
     * user.
     */
    private boolean isUnidentified(@Nullable Authentication authentication) {
        return isLlmAnalysisAllowed() && authentication != null
                && !StringUtils.hasText(ContexaIdentity.userId(currentRequest(), authentication));
    }

    /**
     * No decision can be made, stored or enforced for a user without a name. ENFORCE refuses the call, as it does not let
     * a call without a user run: the user is signed in, so the refusal is an access denial and no request to sign in,
     * which would bring the same user back. SHADOW stops nobody and lets it run without an analysis. Either way the log
     * says what the application has to declare, and the console counts the call among those without a decision.
     */
    private void passOrRefuseUnidentifiedUser(MethodInvocation mi, Authentication authentication) {
        reportUnidentifiedUser(authentication);
        if (coverageCounter != null) {
            coverageCounter.protectedCall();
            coverageCounter.skipped(ZeroTrustCoverageCounter.UNIDENTIFIED_USER);
        }
        if (protectableLlmSuppressionWriter != null) {
            RequestPathScope.enter();
            try {
                protectableLlmSuppressionWriter.recordUnidentifiedUser(mi, securityZeroTrustMode());
            } catch (RuntimeException e) {
                log.error("Failed to record a protected call of a user Contexa cannot name: {}", buildResourceId(mi), e);
            } finally {
                RequestPathScope.leave();
            }
        }
        if (!isEnforcementDisabled()) {
            throw ProtectableRefusalFilter.markRefusal(currentRequest(), new AccessDeniedException(UNIDENTIFIED_USER));
        }
    }

    /** Says, at most once a minute, which sign-in Contexa cannot name and what the application declares to name it. */
    private void reportUnidentifiedUser(Authentication authentication) {
        if (!dueInterval(lastUnidentifiedUserReport)) {
            return;
        }
        HttpServletRequest request = currentRequest();
        ContexaIdentity identity = ContexaIdentity.current(request);
        Object principal = authentication.getPrincipal();
        log.error("[Contexa] A @Protectable call ({}) {}: {}. The authentication is a {} with a principal of type {}, problems {}.{}",
                request != null ? request.getRequestURI() : "no request",
                isEnforcementDisabled() ? "ran without a decision" : "was refused", UNIDENTIFIED_USER,
                authentication.getClass().getName(), principal != null ? principal.getClass().getName() : "null",
                identity != null ? identity.getProblems() : "unknown", howToNameTheUser(request, identity));
    }

    private static String howToNameTheUser(@Nullable HttpServletRequest request, @Nullable ContexaIdentity identity) {
        if (identity != null && identity.isUnknownToTheMapper()) {
            return " The application's ContexaSubjectMapper failed for this user; the failure is in this log.";
        }
        return " Declare a ContexaSubjectMapper bean that names the user of this principal" + (request != null
                ? ", or name the user with a ContexaSubjectResolver bean or a ContexaSubject in the request attribute ctxa.subject."
                : ": a ContexaSubjectResolver and the request attribute ctxa.subject need a request, which this thread has not.");
    }

    private static boolean dueInterval(AtomicLong lastReport) {
        long now = System.currentTimeMillis();
        long last = lastReport.get();
        return now - last >= WITHOUT_USER_REPORT_INTERVAL_MILLIS && lastReport.compareAndSet(last, now);
    }

    /**
     * Says, at most once a minute, that a call was refused for want of a user, since nothing else shows an operator a
     * request whose user neither the application's Spring Security nor the bridge made known.
     */
    private void reportWithoutUser(@Nullable HttpServletRequest request) {
        if (!dueInterval(lastWithoutUserReport)) {
            return;
        }
        log.error("[Contexa] A @Protectable call ({}) was refused: {}", request != null ? request.getRequestURI() : "no request",
                NO_USER);
    }

    private Protectable resolveProtectable(MethodInvocation mi) {
        Protectable protectable = AnnotationUtils.findAnnotation(mi.getMethod(), Protectable.class);
        if (protectable != null) {
            return protectable;
        }

        Object target = mi.getThis();
        if (target != null) {
            Class<?> targetClass = AopProxyUtils.ultimateTargetClass(target);
            Method specificMethod = AopUtils.getMostSpecificMethod(mi.getMethod(), targetClass);
            protectable = AnnotationUtils.findAnnotation(specificMethod, Protectable.class);
            if (protectable != null) {
                return protectable;
            }
            protectable = AnnotationUtils.findAnnotation(targetClass, Protectable.class);
            if (protectable != null) {
                return protectable;
            }
        }

        return AnnotationUtils.findAnnotation(mi.getMethod().getDeclaringClass(), Protectable.class);
    }

    private boolean isSyncProtectable(MethodInvocation mi, Protectable protectable) {
        if (protectable == null) {
            return false;
        }
        if (protectable.sync()) {
            return true;
        }
        if (!isHighRiskProtectable(protectable)) {
            return false;
        }
        String resourceId = buildResourceId(mi, protectable);
        SecurityZeroTrustProperties.ProtectableSettings settings = securityZeroTrustProperties != null
                ? securityZeroTrustProperties.getProtectable() : null;
        boolean escalate = settings != null && settings.isEscalateHighRiskAsyncToSync()
                && synchronousProtectableDecisionService != null;
        if (warnedHighRiskAsyncMethods.add(resourceId)) {
            if (escalate) {
                log.warn("[Contexa][Guardrail] Promoting high-risk @Protectable(sync=false) method '{}' to sync=true "
                        + "(exportSensitive={}, privileged={}, sensitivity='{}') via escalate-high-risk-async-to-sync=true.",
                        resourceId, protectable.exportSensitive(), protectable.privileged(), protectable.sensitivity());
            } else {
                log.warn("[Contexa][Guardrail] High-risk @Protectable method '{}' is declared with sync=false "
                        + "(exportSensitive={}, privileged={}, sensitivity='{}'). Short-lived single-shot mutations/exports "
                        + "can commit before async LLM enforcement arrives; consider @Protectable(sync=true) or "
                        + "contexa.security.zerotrust.protectable.escalate-high-risk-async-to-sync=true.",
                        resourceId, protectable.exportSensitive(), protectable.privileged(), protectable.sensitivity());
            }
        }
        return escalate;
    }

    private static boolean isHighRiskProtectable(Protectable protectable) {
        if (protectable.exportSensitive() || protectable.privileged()) {
            return true;
        }
        String[] actions = protectable.actions();
        if (actions != null) {
            for (String action : actions) {
                if (action != null && HIGH_RISK_PROTECTABLE_ACTIONS.contains(action.trim().toUpperCase(Locale.ROOT))) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Enforces an agent's narrowed scope at the {@code @Protectable} method boundary, covering {@code @Service}-level
     * annotations whose declared actions (for example {@code actions = "EXPORT"} or {@code exportSensitive = true})
     * are invisible to HTTP controller URL scanning in {@code AgentConfirmationGate}.
     */
    private void enforceAgentScopeNarrowing(MethodInvocation mi, Authentication authentication,
                                            @Nullable Protectable protectable) {
        if (agentScopeService == null || protectable == null || AgentRequestConfirmation.current() != null) {
            return;
        }
        HttpServletRequest request = currentRequest();
        ZeroTrustSubject subject = resolveAgentSubject(request, authentication);
        if (subject == null || subject.agentId() == null) {
            return;
        }
        ActionFamily declared = declaredActionFamily(protectable);
        if (declared == null) {
            return;
        }
        String httpMethod = request != null ? request.getMethod() : null;
        String requestPath = request != null ? requestPathWithoutContext(request) : buildResourceId(mi, protectable);
        Optional<AgentScopeRestriction> refusing;
        try {
            refusing = agentScopeService.refusing(subject, httpMethod, requestPath, declared);
        } catch (RuntimeException failure) {
            log.error("[ZeroTrust] Reading narrowed scope at method boundary failed: agentId={}, resource={}",
                    subject.agentId(), buildResourceId(mi, protectable), failure);
            if (!isEnforcementDisabled()) {
                throw ZeroTrustAccessDeniedException.analysisBusy(buildResourceId(mi, protectable), 5);
            }
            return;
        }
        if (refusing.isEmpty()) {
            return;
        }
        ActionFamily operation = AgentScopeService.operation(httpMethod, requestPath, declared);
        if (isEnforcementDisabled()) {
            log.info("[ZeroTrust][SHADOW] Method-level narrowed scope observed but not enforced: agentId={}, resource={}, operation={}, allowed={}",
                    subject.agentId(), buildResourceId(mi, protectable), operation, refusing.get().allowed());
            return;
        }
        throw ZeroTrustAccessDeniedException.scopeNarrowed(
                buildResourceId(mi, protectable),
                refusing.get().allowed().stream().map(Enum::name).sorted().toList(),
                refusing.get().until(),
                operation.name());
    }

    /**
     * Opt-in deterministic data-flow guard: when an argument originated from untrusted {@code TOOL_OUTPUT}
     * ({@link ArgumentOrigins}) and flows into a high-risk operation ({@code EXPORT}, {@code DELETE}, {@code ADMIN},
     * or sensitive {@code WRITE}), require human confirmation before invoking the protected method or LLM.
     */
    private void enforceDeterministicArgumentOriginGuard(MethodInvocation mi, Authentication authentication,
                                                         @Nullable Protectable protectable) {
        if (protectable == null || AgentRequestConfirmation.current() != null) {
            return;
        }
        SecurityZeroTrustProperties.ProtectableSettings settings = securityZeroTrustProperties != null
                ? securityZeroTrustProperties.getProtectable() : null;
        if (settings == null || !settings.isDeterministicArgumentOriginGuard()) {
            return;
        }
        ArgumentOrigins origins = ArgumentOrigins.in(mi.getArguments());
        if (origins == null) {
            return;
        }
        HttpServletRequest request = currentRequest();
        ActionFamily action = declaredActionFamily(protectable);
        if (action == null && request != null) {
            action = ActionFamily.of(request.getMethod());
        }
        boolean sensitive = protectable.exportSensitive() || protectable.privileged()
                || (protectable.sensitivity() != null && ("HIGH".equalsIgnoreCase(protectable.sensitivity())
                        || "CRITICAL".equalsIgnoreCase(protectable.sensitivity())
                        || "SENSITIVE".equalsIgnoreCase(protectable.sensitivity())));
        CanonicalSecurityContext ctx = CanonicalSecurityContext.builder()
                .attributes(Map.of(ArgumentOrigins.KEY, origins))
                .build();
        if (!ArgumentOriginLines.requiresDeterministicRestriction(ctx, action, sensitive)) {
            return;
        }
        String resourceId = buildResourceId(mi, protectable);
        if (isEnforcementDisabled()) {
            log.info("[ZeroTrust][SHADOW] Deterministic argument-origin guard observed untrusted TOOL_OUTPUT flow: "
                    + "user={}, resource={}, action={}", userIdForLog(authentication), resourceId, action);
            return;
        }
        log.warn("[Contexa][Enforce] Deterministic argument-origin guard challenged untrusted TOOL_OUTPUT flow: "
                + "user={}, resource={}, action={}", userIdForLog(authentication), resourceId, action);
        throw ZeroTrustAccessDeniedException.challengeRequired(resourceId);
    }

    @Nullable
    private static ZeroTrustSubject resolveAgentSubject(@Nullable HttpServletRequest request,
                                                        @Nullable Authentication authentication) {
        if (request == null) {
            return null;
        }
        DelegationStamp delegation = request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP) instanceof DelegationStamp d
                ? d : null;
        if (delegation == null || delegation.agentId() == null || delegation.agentId().isBlank()) {
            return null;
        }
        AuthenticationStamp authStamp = request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP) instanceof AuthenticationStamp a
                ? a : null;
        String userId = ContexaIdentity.userId(request, authentication);
        String tenantId = RequestInfoExtractor.extractTenantId(request);
        return ZeroTrustSubject.of(userId, delegation, tenantId, authStamp);
    }

    @Nullable
    private static ActionFamily declaredActionFamily(Protectable protectable) {
        ActionFamily result = protectable.exportSensitive() ? ActionFamily.EXPORT : null;
        if (protectable.privileged()) {
            result = ActionFamily.riskier(result, ActionFamily.ADMIN);
        }
        String[] actions = protectable.actions();
        if (actions != null) {
            for (String action : actions) {
                ActionFamily family = ActionFamily.of(action);
                if (family != null && family != ActionFamily.UNKNOWN) {
                    result = ActionFamily.riskier(result, family);
                }
            }
        }
        return result;
    }

    private static String requestPathWithoutContext(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String context = request.getContextPath();
        if (context != null && !context.isEmpty() && uri != null && uri.startsWith(context)) {
            return uri.substring(context.length());
        }
        return uri;
    }

    private void enforcePromptQualityCertificateGate(
            MethodInvocation mi,
            Authentication authentication,
            Protectable protectable) {
        if (protectable == null || !protectable.verificationRequired() || protectableResourceCertificationGate == null) {
            return;
        }
        String resourceId = buildResourceId(mi, protectable);
        ProtectableResourceCertificationGate.CertificationDecision decision =
                protectableResourceCertificationGate.evaluate(mi, authentication, protectable, resourceId);
        if (decision == null || decision.allowed()) {
            return;
        }
        if (isEnforcementDisabled()) {
            log.info("[ZeroTrust][SHADOW] Protectable resource is not prompt-quality certified. resource={}, state={}, message={}",
                    resourceId,
                    decision.state(),
                    decision.message());
            return;
        }
        log.warn("[ZeroTrust] Blocking uncertified Protectable resource. resource={}, state={}, message={}",
                resourceId,
                decision.state(),
                decision.message());
        if (coverageCounter != null) {
            // The call is refused before its event is published: no analysis tells of it.
            coverageCounter.skipped(ZeroTrustCoverageCounter.UNCERTIFIED_RESOURCE);
        }
        throw ZeroTrustAccessDeniedException.pendingReview(resourceId);
    }

    private SynchronousProtectableDecisionService.SyncDecisionResult evaluateSynchronousProtectable(
            MethodInvocation mi,
            Authentication authentication,
            boolean effectiveSync) {
        if (synchronousProtectableDecisionService == null) {
            throw ZeroTrustAccessDeniedException.analysisRequired(buildResourceId(mi, resolveProtectable(mi)));
        }
        if (effectiveSync) {
            SynchronousProtectableDecisionService.SyncDecisionResult promoted =
                    synchronousProtectableDecisionService.analyze(mi, authentication, true);
            if (promoted != null) {
                return promoted;
            }
        }
        return synchronousProtectableDecisionService.analyze(mi, authentication);
    }

    private SynchronousProtectableDecisionService.AsyncGateResult asyncGateWithEvent(MethodInvocation mi,
                                                                                     Authentication authentication) {
        if (synchronousProtectableDecisionService == null || authentication == null) {
            return new SynchronousProtectableDecisionService.AsyncGateResult(
                    SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED, null);
        }
        try {
            SynchronousProtectableDecisionService.AsyncGateResult result =
                    synchronousProtectableDecisionService.asyncGateWithEvent(mi, authentication);
            if (result != null && result.gate() != null) {
                return result;
            }
            SynchronousProtectableDecisionService.AsyncProtectableGate fallbackGate =
                    synchronousProtectableDecisionService.asyncGate(mi, authentication);
            return new SynchronousProtectableDecisionService.AsyncGateResult(
                    fallbackGate != null ? fallbackGate
                            : SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED,
                    null);
        } catch (RuntimeException unfinished) {
            // The stored restrictions answer from what the repository keeps; a gate a store ended found none of them.
            if (!StoreFailures.isStoreFailure(unfinished)) {
                throw unfinished;
            }
            return new SynchronousProtectableDecisionService.AsyncGateResult(
                    SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED, null);
        }
    }

    private ZeroTrustAccessDeniedException toZeroTrustAccessDeniedException(
            SynchronousProtectableDecisionService.SyncDecisionResult decision,
            String resourceId) {
        return toZeroTrustAccessDeniedException(decision.action(), resourceId);
    }

    private ZeroTrustAccessDeniedException toZeroTrustAccessDeniedException(ZeroTrustAction decided, String resourceId) {
        ZeroTrustAction action = decided != null ? decided : ZeroTrustAction.PENDING_ANALYSIS;

        return switch (action) {
            case BLOCK -> ZeroTrustAccessDeniedException.blocked(resourceId);
            case CHALLENGE -> ZeroTrustAccessDeniedException.challengeRequired(resourceId);
            case ESCALATE -> ZeroTrustAccessDeniedException.pendingReview(resourceId);
            case PENDING_ANALYSIS -> ZeroTrustAccessDeniedException.analysisRequired(resourceId);
            case ALLOW -> ZeroTrustAccessDeniedException.analysisRequired(resourceId);
        };
    }

    private String buildResourceId(MethodInvocation mi) {
        return buildResourceId(mi, resolveProtectable(mi));
    }

    private String buildResourceId(MethodInvocation mi, Protectable protectable) {
        return mi.getMethod().getDeclaringClass().getSimpleName() + "." + mi.getMethod().getName();
    }

    private String actorSessionDecisionScopeId() {
        return "ACTOR_SESSION_CONTEXT";
    }

    @Override
    public Pointcut getPointcut() { return this.pointcut; }
    @Override
    public Advice getAdvice() { return this; }
    @Override
    public boolean isPerInstance() { return true; }
    @Override
    public int getOrder() { return this.order; }

    public void setAuthorizationManager(ProtectableMethodAuthorizationManager authorizationManager) {
        this.authorizationManager = authorizationManager;
    }

    /**
     * Resolves, at the decision, the user of a request the application made known after Contexa's request filters
     * (the bridge's resolution of the request); none set leaves the request as those filters left it.
     */
    public void setIdentityResolution(Consumer<HttpServletRequest> identityResolution) {
        this.identityResolution = identityResolution;
    }

    /** Whom a call is decided for on a thread that was given its user's authentication and no request. */
    public void setIdentityWithoutRequest(Function<Authentication, ContexaIdentity> identityWithoutRequest) {
        this.identityWithoutRequest = identityWithoutRequest;
    }

    public void setRapidReentryGuard(ProtectableRapidReentryGuard rapidReentryGuard) {
        this.rapidReentryGuard = rapidReentryGuard;
    }

    public void setZeroTrustEventPublisher(ZeroTrustEventPublisher zeroTrustEventPublisher) {
        this.zeroTrustEventPublisher = zeroTrustEventPublisher;
    }

    public void setMetricsCollector(AuthorizationMetrics metricsCollector) {
        this.metricsCollector = metricsCollector;
    }

    public void setSynchronousProtectableDecisionService(
            SynchronousProtectableDecisionService synchronousProtectableDecisionService) {
        this.synchronousProtectableDecisionService = synchronousProtectableDecisionService;
    }

    public void setProtectableResourceCertificationGate(
            ProtectableResourceCertificationGate protectableResourceCertificationGate) {
        this.protectableResourceCertificationGate = protectableResourceCertificationGate;
    }

    public void setSecurityZeroTrustProperties(SecurityZeroTrustProperties securityZeroTrustProperties) {
        this.securityZeroTrustProperties = securityZeroTrustProperties;
    }

    public void setProtectableLlmSuppressionWriter(ProtectableLlmSuppressionWriter protectableLlmSuppressionWriter) {
        this.protectableLlmSuppressionWriter = protectableLlmSuppressionWriter;
    }

    /** Checks a delegated agent's call against the authority of the person it acts for. */
    public void setDelegatorAuthority(DelegatorAuthority delegatorAuthority) {
        this.delegatorAuthority = delegatorAuthority;
    }

    /**
     * A delegated agent's call the method policies grant is evaluated again as the person the agent acts for and
     * refused, before any Contexa decision, when that person could not make it (in SHADOW mode it is only recorded).
     */
    private void checkDelegatorAuthority(MethodInvocation mi, Authentication authentication) {
        if (delegatorAuthority == null) {
            return;
        }
        HttpServletRequest request = currentRequest();
        DelegatorAuthority.Check check = delegatorAuthority.prepare(request, authentication).orElse(null);
        if (check == null) {
            return;
        }
        DelegatorAuthority.Outcome outcome = check.outcome();
        if (check.delegator() != null) {
            try {
                authorizationManager.protectable(check::delegator, mi);
                outcome = DelegatorAuthority.Outcome.PERMITTED;
            } catch (AuthorizationDeniedException deniedToTheDelegator) {
                outcome = DelegatorAuthority.Outcome.DENIED;
            }
        }
        DelegatorAuthority.record(request, outcome);
        if (!DelegatorAuthority.refuses(outcome)) {
            return;
        }
        if (isEnforcementDisabled()) {
            log.info("[ZeroTrust][SHADOW] the delegator {} may not make this call; recorded, not enforced: {}",
                    check.delegatorId(), mi.getMethod());
            return;
        }
        throw new AuthorizationDeniedException("Access is denied - the delegator " + check.delegatorId()
                + " may not make this call (" + outcome + ")");
    }

    private static HttpServletRequest currentRequest() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? attributes.getRequest()
                : null;
    }

    private static String userIdForLog(@Nullable Authentication authentication) {
        HttpServletRequest req = currentRequest();
        if (req != null) {
            String resolved = ContexaIdentity.userId(req, authentication);
            if (resolved != null && !resolved.isBlank()) {
                return resolved;
            }
        }
        return authentication != null && authentication.getName() != null ? authentication.getName() : "anonymous";
    }

    private static String requestSummaryForLog() {
        HttpServletRequest req = currentRequest();
        if (req == null) {
            return "non-http";
        }
        return req.getMethod() + " " + req.getRequestURI();
    }

    public void setAuthorizationDenialRecorder(AuthorizationDenialRecorder authorizationDenialRecorder) {
        this.authorizationDenialRecorder = authorizationDenialRecorder;
    }

    /** Enforces narrowed agent scopes on {@code @Service} and controller {@code @Protectable} methods. */
    public void setAgentScopeService(AgentScopeService agentScopeService) {
        this.agentScopeService = agentScopeService;
    }

    /** The stores a decision needs, and the record of the calls that went on without one. */
    public void setContexaStores(ContexaStores contexaStores) {
        this.contexaStores = contexaStores;
    }

    /** Counts the protected calls and those settled here without an analysis; null counts none. */
    public void setCoverageCounter(ZeroTrustCoverageCounter coverageCounter) {
        this.coverageCounter = coverageCounter;
    }

    private void recordSuppressedProtectable(Authentication authentication, MethodInvocation mi, String reason) {
        if (protectableLlmSuppressionWriter == null) {
            return;
        }
        try {
            protectableLlmSuppressionWriter.recordSuppressed(authentication, mi, reason, securityZeroTrustMode());
        } catch (RuntimeException ex) {
            log.warn("[ZeroTrust] Failed to record suppressed protectable call: resource={}, reason={}",
                    buildResourceId(mi), reason, ex);
        }
    }

    private boolean isEnforcementDisabled() {
        return securityZeroTrustProperties != null && !securityZeroTrustProperties.isEnforcementEnabled();
    }

    private boolean isShadowBoundaryEvent(@Nullable ZeroTrustSpringEvent event) {
        if (event == null || event.getPayload() == null) {
            return false;
        }
        Object mode = event.getPayload().get("decisionBoundaryMode");
        return mode != null && "SHADOW".equalsIgnoreCase(mode.toString().trim());
    }

    private ZeroTrustAction resolveObservedSyncAction(
            @Nullable SynchronousProtectableDecisionService.SyncDecisionResult syncDecision) {
        if (syncDecision == null) {
            return null;
        }
        SecurityEventContext processingContext = syncDecision.processingContext();
        if (processingContext != null && processingContext.getMetadata() != null) {
            Object raw = processingContext.getMetadata().get("processingResult");
            if (raw instanceof ProcessingResult result) {
                if (result.getAction() != null && !result.getAction().isBlank()) {
                    return ZeroTrustAction.fromString(result.getAction());
                }
                if (result.getProposedAction() != null && !result.getProposedAction().isBlank()) {
                    return ZeroTrustAction.fromString(result.getProposedAction());
                }
            }
        }
        return syncDecision.action();
    }

    private boolean isLlmAnalysisAllowed() {
        return securityZeroTrustProperties == null || securityZeroTrustProperties.allowsLlmAnalysis();
    }

    private String securityZeroTrustMode() {
        if (securityZeroTrustProperties == null || securityZeroTrustProperties.getMode() == null) {
            return "UNSPECIFIED";
        }
        return securityZeroTrustProperties.getMode().name();
    }

    private void publishAuthorizationEvent(MethodInvocation mi, Authentication authentication,
                                           boolean granted, String denialReason,
                                           String executionOutcome, String executionFailure, String checkFailure) {
        publishAuthorizationEvent(mi, authentication, granted, denialReason, executionOutcome, executionFailure,
                checkFailure, null);
    }

    private void publishAuthorizationEvent(MethodInvocation mi, Authentication authentication,
                                           boolean granted, String denialReason,
                                           String executionOutcome, String executionFailure, String checkFailure,
                                           @Nullable ZeroTrustSpringEvent preparedEvent) {
        if (zeroTrustEventPublisher == null) {
            return;
        }

        try {
            long startTime = System.nanoTime();

            if (checkFailure != null) {
                zeroTrustEventPublisher.publishUncheckedMethodAuthorization(
                    mi,
                    authentication,
                    checkFailure,
                    executionOutcome,
                    executionFailure
                );
            } else if (preparedEvent != null && granted && denialReason == null) {
                zeroTrustEventPublisher.publishPreparedMethodAuthorization(
                    preparedEvent,
                    true,
                    null,
                    executionOutcome,
                    executionFailure
                );
            } else {
                zeroTrustEventPublisher.publishMethodAuthorization(
                    mi,
                    authentication,
                    granted,
                    denialReason,
                    executionOutcome,
                    executionFailure
                );
            }

            long duration = System.nanoTime() - startTime;
            log.info("[Contexa][Protectable] Async evaluation queued: mode={}, user={}, resource={}, path={}, granted={}",
                    securityZeroTrustMode(), userIdForLog(authentication), buildResourceId(mi), requestSummaryForLog(), granted);

            if (metricsCollector != null) {
                metricsCollector.recordProtectable(duration);
                metricsCollector.recordAuthzDecision();
            }

        } catch (Exception e) {
            log.error("Failed to publish authorization event", e);
        }
    }
}
