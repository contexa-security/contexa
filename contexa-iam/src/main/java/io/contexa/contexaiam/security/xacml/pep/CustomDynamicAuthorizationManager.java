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

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import io.contexa.contexacore.autonomous.service.AuthorizationDenialRecorder;
import io.contexa.contexacommon.domain.TrustAssessment;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.metrics.AuthorizationMetrics;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator.CombinedDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyEvaluationOrder;
import io.contexa.contexaiam.security.xacml.pdp.combining.RoleGrantDecision;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyExpressionConverter;
import io.contexa.contexaiam.security.xacml.pip.context.AuthorizationContext;
import io.contexa.contexaiam.security.xacml.pip.context.ContextHandler;
import io.contexa.contexaiam.security.xacml.prp.PolicyGeneration;
import io.contexa.contexaiam.security.xacml.prp.PolicyRetrievalPoint;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.event.ContextRefreshedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.authorization.AuthorizationResult;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcherEntry;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * URL policy enforcement point.
 *
 * <p>ALLOW policies yield Permit when their condition holds and Deny otherwise. DENY policies yield
 * Deny when their condition holds and NotApplicable otherwise, so a non-matching DENY policy never
 * grants access and never hides lower-priority policies. NotApplicable results are excluded from
 * combining; when matching policies exist but none applies, DENY_UNLESS_PERMIT denies and the other
 * algorithms use the no-matching-policy decision.</p>
 *
 * <p>The no-matching-policy decision is AUTHENTICATED unless an operator chooses otherwise: a request no
 * policy names needs a signed-in user, as under Spring Boot's default chain, and a request that is not
 * signed in is refused so that the chain asks it to sign in. The requests of the sign-in itself
 * ({@link #setSignInRequests}) stay open to everyone under that decision; a policy that names them
 * still decides them.</p>
 *
 * <p>A policy whose condition is rejected by {@link PolicyExpressionValidator} while loading is not
 * compiled. Its URL targets are mapped to a constant Deny instead, because dropping the policy could
 * open the target through the no-matching-policy default. The same holds for a policy with a URL target that is no
 * readable path pattern: that target names no request, the policy's other URL targets are denied, and the policies after
 * it are loaded, so that one bad address neither stops the start of the server nor the reload of the others.</p>
 */
@Slf4j
@RequiredArgsConstructor
public class CustomDynamicAuthorizationManager implements AuthorizationManager<RequestAuthorizationContext> {

    private static final AuthorizationManager<RequestAuthorizationContext> REJECTED_POLICY_MANAGER =
            (authentication, context) -> new AuthorizationDecision(false);
    /** The request attribute that keeps this manager's decision for the later dispatches of the same request. */
    static final String DECISION_ATTRIBUTE = CustomDynamicAuthorizationManager.class.getName() + ".decision";

    private final PolicyRetrievalPoint policyRetrievalPoint;
    private final ExpressionAuthorizationManagerResolver managerResolver;
    private final ObjectMapper objectMapper;
    private final ContextHandler contextHandler;
    private final AuthorizationMetrics metricsCollector;
    private volatile AuthorizationDenialRecorder authorizationDenialRecorder;
    private final CentralAuditFacade centralAuditFacade;
    private final PolicyCombiningEvaluator combiningEvaluator;
    private final PolicyExpressionConverter expressionConverter = new PolicyExpressionConverter();
    /** Serializes reloads, which read the policies again; a reentrant lock does not pin a virtual thread. */
    private final ReentrantLock reloadLock = new ReentrantLock();

    private volatile List<RequestMatcherEntry<AuthorizationManager<RequestAuthorizationContext>>> mappings = List.of();
    private DelegatorAuthority delegatorAuthority;
    private BooleanSupplier delegatorAuthorityEnforced;
    @Setter
    private volatile CombiningAlgorithm combiningAlgorithm;
    private volatile NoPolicyDecision noMatchingUrlPolicyDecision = NoPolicyDecision.AUTHENTICATED;
    private volatile RequestMatcher signInRequests;

    @EventListener
    public void onApplicationEvent(ContextRefreshedEvent event) {
        initialize();
    }

    private void initialize() {
        List<RequestMatcherEntry<AuthorizationManager<RequestAuthorizationContext>>> loadedMappings = new ArrayList<>();
        List<Policy> urlPolicies = policyRetrievalPoint.findUrlPolicies().stream()
                .sorted(PolicyEvaluationOrder.urlOrder())
                .toList();

        for (Policy policy : urlPolicies) {
            if (!PolicyEvaluationOrder.isExecutable(policy)) {
                continue;
            }
            List<PolicyTarget> urlTargets = policy.getTargets().stream()
                    .filter(target -> "URL".equals(target.getTargetType()))
                    .toList();
            if (urlTargets.isEmpty()) {
                continue;
            }
            PolicyTarget unreadable = UrlPolicyTargetMatcher.findUnreadableTarget(policy).orElse(null);
            if (unreadable != null) {
                log.error("URL policy has a target that cannot be read as a path pattern, its other targets are denied. "
                                + "policyId={}, name={}, target={}, httpMethod={}",
                        policy.getId(), policy.getName(), unreadable.getTargetIdentifier(), unreadable.getHttpMethod());
            }
            AuthorizationManager<RequestAuthorizationContext> policyManager =
                    unreadable != null ? REJECTED_POLICY_MANAGER : createPolicyManager(policy);
            for (PolicyTarget target : urlTargets) {
                if (unreadable != null && !UrlPolicyTargetMatcher.isReadable(target)) {
                    continue;
                }
                RequestMatcher matcher = UrlPolicyTargetMatcher.requestMatcher(target);
                loadedMappings.add(new RequestMatcherEntry<>(matcher, policyManager));
            }
        }
        mappings = List.copyOf(loadedMappings);
    }

    private AuthorizationManager<RequestAuthorizationContext> createPolicyManager(Policy policy) {
        String violation;
        try {
            String expression = getExpressionFromPolicy(policy);
            violation = expressionConverter.findLoadViolation(policy, expression);
            if (violation == null) {
                AuthorizationManager<RequestAuthorizationContext> conditionManager = managerResolver.resolve(expression);
                // What a condition of an ALLOW policy decides is the decision itself, unless it is a role's automatic policy.
                AuthorizationManager<RequestAuthorizationContext> effectManager =
                        policy.getEffect() == Policy.Effect.DENY || policy.grantsByRole()
                                ? new PolicyEffectAuthorizationManager(conditionManager, policy)
                                : conditionManager;
                return new FailClosedAuthorizationManager(effectManager, policy.getId(), policy.getName());
            }
        } catch (RuntimeException e) {
            violation = "Policy expression cannot be compiled: " + e.getMessage();
        }
        log.error("URL policy rejected while loading, its targets are denied. policyId={}, name={}, reason={}",
                policy.getId(), policy.getName(), violation);
        return REJECTED_POLICY_MANAGER;
    }

    @Override
    public AuthorizationDecision authorize(Supplier<? extends Authentication> authenticationSupplier,
                                           RequestAuthorizationContext context) {
        long startedAt = System.nanoTime();
        HttpServletRequest request = context.getRequest();
        AuthorizationDecision granted = grantedEarlier(request);
        if (granted != null) {
            return granted;
        }
        Authentication authentication = authenticationSupplier.get();
        AuthorizationDecision decision = decide(authenticationSupplier, request);
        return complete(authentication, request, delegatorDecision(authentication, request, decision), startedAt);
    }

    /**
     * The decision of the URL policies that name the request, for an enforcement point beside a chain that is not
     * Contexa's; null where no policy decides it: no policy names the request,
     * or none of those that name it applies. The no-matching-policy decision is the default of Contexa's own chain only,
     * so it is not taken here: a request no policy decides stays with the decision of the chain that took it. A decision
     * is completed as {@link #authorize} completes it (the delegator's authority, the audit, the decision kept on the
     * request); an abstention leaves no trace.
     */
    public AuthorizationDecision checkNamedPolicies(Supplier<Authentication> authenticationSupplier,
                                                    HttpServletRequest request) {
        long startedAt = System.nanoTime();
        Authentication authentication = authenticationSupplier.get();
        Evaluation evaluation = evaluate(authenticationSupplier, request);
        if (evaluation.noPolicyDecided()) {
            return null;
        }
        return complete(authentication, request, delegatorDecision(authentication, request, evaluation.decision()), startedAt);
    }

    /** Whether this manager has decided the request already, on a chain that asks it. */
    public static boolean decided(HttpServletRequest request) {
        return request.getAttribute(DECISION_ATTRIBUTE) instanceof AuthorizationDecision;
    }

    /** The URL policies' decision for the request as the given principal. */
    private AuthorizationDecision decide(Supplier<? extends Authentication> authenticationSupplier,
                                         HttpServletRequest request) {
        return evaluate(authenticationSupplier, request).decision();
    }

    /**
     * The decision of the URL policies, and whether it is the no-matching-policy decision rather than one of a policy.
     *
     * @param decision         the decision
     * @param noPolicyDecided  whether no policy decided the request and the decision is the no-matching-policy one
     */
    private record Evaluation(AuthorizationDecision decision, boolean noPolicyDecided) {
    }

    private Evaluation evaluate(Supplier<? extends Authentication> authenticationSupplier, HttpServletRequest request) {
        CombiningAlgorithm currentAlgorithm = combiningAlgorithm;
        NoPolicyDecision currentNoPolicyDecision = noMatchingUrlPolicyDecision;
        boolean firstApplicable = currentAlgorithm == CombiningAlgorithm.FIRST_APPLICABLE;
        // One entry per matching policy; null marks a NotApplicable DENY policy.
        List<AuthorizationDecision> matchedDecisions = new ArrayList<>();
        boolean undecided = false;
        List<RequestMatcherEntry<AuthorizationManager<RequestAuthorizationContext>>> currentMappings = mappings;

        for (RequestMatcherEntry<AuthorizationManager<RequestAuthorizationContext>> mapping : currentMappings) {
            RequestMatcher.MatchResult matchResult = mapping.getRequestMatcher().matcher(request);
            if (!matchResult.isMatch()) {
                continue;
            }
            AuthorizationDecision decision = decisionOf(mapping.getEntry().authorize(authenticationSupplier,
                    new RequestAuthorizationContext(request, matchResult.getVariables())));
            // Under FIRST_APPLICABLE the first decision is the answer. The Deny of a role's automatic policy is one only
            // when no other role's lets the user in, so from it on the decisions are kept until one does.
            boolean waits = undecided || decision instanceof RoleGrantDecision && !decision.isGranted();
            if (decision != null && firstApplicable && !waits) {
                return new Evaluation(decision, false);
            }
            matchedDecisions.add(decision);
            undecided = waits;
            if (firstApplicable && decision instanceof RoleGrantDecision && decision.isGranted()) {
                break;
            }
        }

        CombinedDecision combined = combiningEvaluator.combine(matchedDecisions, currentAlgorithm,
                currentNoPolicyDecision, authenticationSupplier.get());
        if (combined.noPolicyDecisionApplied() && !combined.decision().isGranted()
                && currentNoPolicyDecision == NoPolicyDecision.AUTHENTICATED && isSignInRequest(request)) {
            return new Evaluation(new AuthorizationDecision(true), true);
        }
        return new Evaluation(combined.decision(), combined.noPolicyDecisionApplied());
    }

    private boolean isSignInRequest(HttpServletRequest request) {
        RequestMatcher currentSignInRequests = signInRequests;
        return currentSignInRequests != null && currentSignInRequests.matches(request);
    }

    /**
     * The requests of the sign-in itself (its pages, the endpoints of its factors, what its pages load), which someone who
     * is not signed in makes to sign in. They pass when no policy names them and the decision is AUTHENTICATED.
     */
    public void setSignInRequests(RequestMatcher signInRequests) {
        this.signInRequests = signInRequests;
    }

    /**
     * A delegated agent's request the policies grant is evaluated again as the person the agent acts for, and
     * refused when that person could not make it (in SHADOW mode it is only recorded).
     */
    private AuthorizationDecision delegatorDecision(Authentication requester, HttpServletRequest request,
                                                    AuthorizationDecision decision) {
        if (delegatorAuthority == null || decision == null || !decision.isGranted()) {
            return decision;
        }
        DelegatorAuthority.Check check = delegatorAuthority.prepare(request, requester).orElse(null);
        if (check == null) {
            return decision;
        }
        DelegatorAuthority.Outcome outcome = check.outcome();
        if (check.delegator() != null) {
            AuthorizationDecision asDelegator = decide(check::delegator, request);
            outcome = asDelegator != null && asDelegator.isGranted()
                    ? DelegatorAuthority.Outcome.PERMITTED
                    : DelegatorAuthority.Outcome.DENIED;
        }
        DelegatorAuthority.record(request, outcome);
        if (!DelegatorAuthority.refuses(outcome)) {
            return decision;
        }
        if (delegatorAuthorityEnforced != null && !delegatorAuthorityEnforced.getAsBoolean()) {
            log.info("[ZeroTrust][SHADOW] the delegator {} may not make this request; recorded, not enforced: {}",
                    check.delegatorId(), request.getRequestURI());
            return decision;
        }
        log.warn("A delegated agent's request was refused: delegator {} ({}) may not make it: {}",
                check.delegatorId(), outcome, request.getRequestURI());
        return new AuthorizationDecision(false);
    }

    /** Checks delegated agents' requests against their delegators' authority; enforced unless the supplier says no. */
    public void setDelegatorAuthority(DelegatorAuthority delegatorAuthority, BooleanSupplier enforced) {
        this.delegatorAuthority = delegatorAuthority;
        this.delegatorAuthorityEnforced = enforced;
    }

    /** Keeps a refusal of an authenticated user as a fact of the session and of the user's scope. */
    public void setAuthorizationDenialRecorder(AuthorizationDenialRecorder authorizationDenialRecorder) {
        this.authorizationDenialRecorder = authorizationDenialRecorder;
    }

    /**
     * An ASYNC dispatch (the end of a streaming or deferred response) or an ERROR dispatch of a request this
     * manager granted is that request, not a new one. It keeps the granted decision instead of being decided again
     * against the user's state of now: a decision taken while the response is sent may hold the user, and a refusal
     * then would be a refusal of a request already answered. Null when there is no such decision.
     */
    private static AuthorizationDecision grantedEarlier(HttpServletRequest request) {
        return laterDispatch(request) && request.getAttribute(DECISION_ATTRIBUTE) instanceof AuthorizationDecision decision
                && decision.isGranted() ? decision : null;
    }

    private static boolean laterDispatch(HttpServletRequest request) {
        DispatcherType type = request.getDispatcherType();
        return type == DispatcherType.ASYNC || type == DispatcherType.ERROR;
    }

    private AuthorizationDecision complete(Authentication authentication, HttpServletRequest request,
                                           AuthorizationDecision decision, long startedAt) {
        request.setAttribute(DECISION_ATTRIBUTE, decision);
        logAuthorizationAttempt(authentication, createAuthorizationContext(authentication, request), decision, request);
        // A refusal on a later dispatch is not a request the user made; the request's own refusal was recorded.
        if (!decision.isGranted() && !laterDispatch(request) && authorizationDenialRecorder != null
                && authentication != null && authentication.isAuthenticated()
                && !(authentication instanceof AnonymousAuthenticationToken)) {
            authorizationDenialRecorder.recordRequest(authentication, "URL authorization policy denied the request");
        }
        if (metricsCollector != null) {
            metricsCollector.recordUrlAuth(System.nanoTime() - startedAt);
            metricsCollector.recordAuthzDecision();
        }
        return decision;
    }

    private AuthorizationContext createAuthorizationContext(Authentication authentication, HttpServletRequest request) {
        return contextHandler.create(authentication, request);
    }

    public String getExpressionFromPolicy(Policy policy) {
        return expressionConverter.toExpression(policy);
    }

    private void logAuthorizationAttempt(Authentication authentication, AuthorizationContext context,
                                         AuthorizationDecision decision, HttpServletRequest request) {
        String principal = authentication != null ? authentication.getName() : "anonymousUser";
        String resource = context.resource().identifier();
        String action = context.action();
        String result = decision.isGranted() ? "ALLOW" : "DENY";
        String clientIp = context.environment().remoteIp();

        String reason;
        Double riskScore = null;
        TrustAssessment assessment = (TrustAssessment) context.attributes().get("ai_assessment");
        if (assessment != null) {
            try {
                reason = AuthorizationAuditReason.aiAssessment(objectMapper.writeValueAsString(assessment));
            } catch (JacksonException e) {
                reason = AuthorizationAuditReason.aiAssessmentUnreadable(assessment.score());
            }
            riskScore = 1.0 - assessment.score();
        } else {
            // A code the security monitor shows in the language of the screen, not an English sentence.
            reason = AuthorizationAuditReason.STATIC_RULE;
        }

        if (centralAuditFacade == null) {
            return;
        }
        try {
            AuditEventCategory category = decision.isGranted()
                    ? AuditEventCategory.AUTHORIZATION_GRANTED
                    : AuditEventCategory.AUTHORIZATION_DENIED;
            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(category)
                    .principalName(principal)
                    .eventSource("IAM")
                    .clientIp(clientIp)
                    .sessionId(request.getSession(false) != null ? request.getSession(false).getId() : null)
                    .userAgent(request.getHeader("User-Agent"))
                    .resourceIdentifier(resource)
                    .resourceUri(request.getRequestURI())
                    .requestUri(request.getRequestURI())
                    .httpMethod(request.getMethod())
                    .action(action)
                    .decision(result)
                    .reason(reason)
                    .outcome(decision.isGranted() ? "GRANTED" : "DENIED")
                    .riskScore(riskScore)
                    .build());
        } catch (Exception e) {
            log.error("Failed to audit authorization attempt", e);
        }
    }

    public void reload() {
        reloadLock.lock();
        try {
            policyRetrievalPoint.clearUrlPoliciesCache();
            policyRetrievalPoint.clearMethodPoliciesCache();
            initialize();
            PolicyGeneration.advance();
        } finally {
            reloadLock.unlock();
        }
    }

    public void setNoMatchingUrlPolicyDecision(NoPolicyDecision noMatchingUrlPolicyDecision) {
        this.noMatchingUrlPolicyDecision = noMatchingUrlPolicyDecision != null
                ? noMatchingUrlPolicyDecision
                : NoPolicyDecision.AUTHENTICATED;
    }

    public CombiningAlgorithm getCombiningAlgorithm() {
        return combiningAlgorithm;
    }

    public NoPolicyDecision getNoMatchingUrlPolicyDecision() {
        return noMatchingUrlPolicyDecision;
    }

    /**
     * The decision a policy manager returned, as the {@link AuthorizationDecision} the combining works with: the
     * managers a policy compiles to return a decision already (Spring's expression, authority and authenticated managers
     * and Contexa's own), so it is passed on as it is; a result of another kind keeps its outcome; null stays null,
     * the NotApplicable mark.
     */
    static AuthorizationDecision decisionOf(AuthorizationResult result) {
        if (result == null || result instanceof AuthorizationDecision) {
            return (AuthorizationDecision) result;
        }
        return new AuthorizationDecision(result.isGranted());
    }

    /**
     * Applies the effect of a policy to its condition: under DENY a satisfied condition is Deny and an unsatisfied
     * condition is NotApplicable ({@code null}); the automatic policy of a role gives a {@link RoleGrantDecision}.
     */
    private record PolicyEffectAuthorizationManager(AuthorizationManager<RequestAuthorizationContext> condition,
                                                    Policy policy)
            implements AuthorizationManager<RequestAuthorizationContext> {

        @Override
        public AuthorizationDecision authorize(Supplier<? extends Authentication> authentication,
                                               RequestAuthorizationContext context) {
            AuthorizationResult conditionResult = condition.authorize(authentication, context);
            return PolicyCombiningEvaluator.applyEffect(policy, conditionResult != null && conditionResult.isGranted());
        }
    }

    /**
     * A condition that cannot be evaluated on a request (a function no context has, a method on a missing value)
     * denies that request instead of failing it with a server error; every other failure is left to propagate.
     */
    record FailClosedAuthorizationManager(AuthorizationManager<RequestAuthorizationContext> policy, Long policyId,
                                          String policyName)
            implements AuthorizationManager<RequestAuthorizationContext> {

        @Override
        public AuthorizationDecision authorize(Supplier<? extends Authentication> authentication,
                                               RequestAuthorizationContext context) {
            try {
                return decisionOf(policy.authorize(authentication, context));
            } catch (RuntimeException e) {
                if (!PolicyConditionFailure.isConditionFailure(e)) {
                    throw e;
                }
                log.error("URL policy condition failed to evaluate, the request is denied. policyId={}, name={}, uri={}",
                        policyId, policyName, context.getRequest().getRequestURI(), e);
                return new AuthorizationDecision(false);
            }
        }
    }
}
