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
package io.contexa.contexacore.autonomous.access;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.ArgumentOrigins;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentDelegation;
import io.contexa.contexacore.autonomous.agent.AgentDelegations;
import io.contexa.contexacore.autonomous.agent.DelegationRegistry;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.context.support.ArgumentOriginLines;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.event.support.InvocationArguments;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;

/**
 * Contexa's decision about a request another enforcement point received (OpenID AuthZEN Authorization
 * API 1.0). The evaluation becomes an authorization event built from its own facts alone, never from the enforcement
 * point's call, and is decided as a synchronous {@code @Protectable} is: a restriction in force answers it, else it is
 * analysed in place. Each evaluation is an event of its own (its own event and request IDs), so the evaluations of one
 * batch are not taken for one request.
 */
@Slf4j
public class AccessEvaluationService {

    /** The source of the decision in the event, as other authorization checks name theirs. */
    public static final String AUTHORIZATION_CHECK = "AUTHZEN";

    /** How a batch stops (AuthZEN {@code options.evaluations_semantic}). */
    public enum Semantic {
        EXECUTE_ALL,
        DENY_ON_FIRST_DENY,
        PERMIT_ON_FIRST_PERMIT;

        /** The semantic an AuthZEN request names; {@link #EXECUTE_ALL} for none. */
        public static Semantic of(@Nullable String name) {
            if (name == null || name.isBlank()) {
                return EXECUTE_ALL;
            }
            try {
                return valueOf(name.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown evaluations_semantic " + name);
            }
        }
    }

    private final ZeroTrustEventPublisher events;
    private final SynchronousProtectableDecisionService decisions;
    private final SecurityZeroTrustProperties properties;
    private final Clock clock;
    private ZeroTrustCoverageCounter coverageCounter;
    private AgentCallGuard agentCallGuard;
    private DelegationRegistry delegationRegistry;

    public AccessEvaluationService(ZeroTrustEventPublisher events, SynchronousProtectableDecisionService decisions,
                                   @Nullable SecurityZeroTrustProperties properties, @Nullable Clock clock) {
        this.events = Objects.requireNonNull(events, "events");
        this.decisions = Objects.requireNonNull(decisions, "decisions");
        this.properties = properties != null ? properties : new SecurityZeroTrustProperties();
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    /** An evaluation that asks for a decision is a protected call; null counts none. */
    public void setCoverageCounter(ZeroTrustCoverageCounter coverageCounter) {
        this.coverageCounter = coverageCounter;
    }

    /** Enforces agent call limits and records denial outcomes on AuthZEN evaluations. */
    public void setAgentCallGuard(@Nullable AgentCallGuard agentCallGuard) {
        this.agentCallGuard = agentCallGuard;
    }

    /** Verifies delegated agent evaluations against the delegation registry before analysis. */
    public void setDelegationRegistry(@Nullable DelegationRegistry delegationRegistry) {
        this.delegationRegistry = delegationRegistry;
    }

    /**
     * Decides one evaluation.
     *
     * @param request          the evaluation
     * @param enforcementPoint the enforcement point asking (its credential's name), recorded with the decision
     * @param clientRequestId  the enforcement point's request identifier, or null
     * @throws IllegalArgumentException when the evaluation lacks a required member or names an unknown subject type
     */
    public AccessEvaluation evaluate(AccessEvaluationRequest request, String enforcementPoint,
                                     @Nullable String clientRequestId) {
        Described described = describe(request, enforcementPoint, clientRequestId);
        boolean enforced = properties.isEnforcementEnabled();
        if (!properties.allowsLlmAnalysis()) {
            return new AccessEvaluation(true, null, null, null, described.eventId(), false, null, null);
        }
        ZeroTrustSubject agentSubject = agentSubjectOf(described);
        AgentCallGuard callGuard = agentCallGuard;
        if (agentSubject != null) {
            if (callGuard != null) {
                String clientId = described.payload().get("clientId") instanceof String text ? text : null;
                AgentCallGuard.Admission admission = callGuard.admit(agentSubject, clientId);
                if (!admission.admitted()) {
                    callGuard.outcome(agentSubject, true);
                    String reason = "Agent call limit exceeded (" + admission.scope() + ")";
                    return new AccessEvaluation(false, ZeroTrustAction.BLOCK, null, reason, described.eventId(),
                            enforced, null, null);
                }
            }
            DelegationRegistry registry = delegationRegistry;
            if (agentSubject.delegatedAgent() && registry != null) {
                Optional<AgentDelegation> delegation = AgentDelegations.forRequest(registry, agentSubject.tenantId(),
                        agentSubject.userId(), agentSubject.agentId(), agentSubject.delegationId(), described.at());
                if (delegation.isPresent() && !delegation.get().validAt(described.at())) {
                    String reason = "Delegation " + delegation.get().delegationId() + " is revoked or expired";
                    if (enforced) {
                        if (callGuard != null) {
                            callGuard.outcome(agentSubject, true);
                        }
                        return new AccessEvaluation(false, ZeroTrustAction.BLOCK, null, reason, described.eventId(),
                                true, null, null);
                    }
                    log.info("[AuthZEN][SHADOW] Ended delegation observed: agentId={}, delegationId={}",
                            agentSubject.agentId(), delegation.get().delegationId());
                }
            }
            if (properties.getProtectable() != null
                    && properties.getProtectable().isDeterministicArgumentOriginGuard()
                    && requiresDeterministicOriginRestriction(request, described.payload())) {
                String reason = "Untrusted tool output argument flows into high-risk operation";
                if (enforced) {
                    if (callGuard != null) {
                        callGuard.outcome(agentSubject, true);
                    }
                    return new AccessEvaluation(false, ZeroTrustAction.CHALLENGE, null, reason, described.eventId(),
                            true, null, null);
                }
                log.info("[AuthZEN][SHADOW] Deterministic argument-origin guard triggered: agentId={}, action={}",
                        agentSubject.agentId(), request.action().name());
            }
        }
        ZeroTrustSpringEvent event = events.buildDescribedAuthorizationEvent(described.userId(),
                described.sessionId(), described.clientIp(), described.userAgent(), described.resource(),
                described.payload(), described.at());
        ZeroTrustCoverageCounter counter = coverageCounter;
        if (counter != null) {
            counter.protectedCall();
        }
        SynchronousProtectableDecisionService.SyncDecisionResult result = decisions.analyze(event);
        ZeroTrustAction action = result.action() != null ? result.action() : ZeroTrustAction.PENDING_ANALYSIS;
        ZeroTrustActionRepository.ZeroTrustAnalysisData analysis = result.analysisData();
        boolean decision = enforced ? action == ZeroTrustAction.ALLOW : true;
        if (agentSubject != null && callGuard != null) {
            callGuard.outcome(agentSubject, !decision);
        }
        return new AccessEvaluation(decision, action, analysis != null ? analysis.riskScore() : null,
                analysis != null ? firstText(analysis.reasoningSummary(), analysis.reasoning()) : null,
                analysis != null && analysis.requestId() != null ? analysis.requestId() : described.eventId(),
                enforced, null, null);
    }

    /**
     * Decides a batch in order; an invalid evaluation answers closed with its error and the batch goes on. The batch
     * stops after the first deny or permit when its semantic says so; the answers up to it are returned.
     */
    public List<AccessEvaluation> evaluateAll(List<AccessEvaluationRequest> requests, Semantic semantic,
                                              String enforcementPoint, @Nullable String clientRequestId) {
        List<AccessEvaluation> answers = new ArrayList<>();
        for (AccessEvaluationRequest request : requests) {
            AccessEvaluation answer = evaluateOrError(request, enforcementPoint, clientRequestId);
            answers.add(answer);
            if (semantic == Semantic.DENY_ON_FIRST_DENY && !answer.decision()
                    || semantic == Semantic.PERMIT_ON_FIRST_PERMIT && answer.decision()) {
                break;
            }
        }
        return answers;
    }

    /** One evaluation of a batch: an invalid or failing one answers closed with its error, not failing the batch. */
    public AccessEvaluation evaluateOrError(AccessEvaluationRequest request, String enforcementPoint,
                                            @Nullable String clientRequestId) {
        try {
            return evaluate(request, enforcementPoint, clientRequestId);
        } catch (IllegalArgumentException e) {
            return AccessEvaluation.invalid(400, e.getMessage());
        } catch (RuntimeException e) {
            log.error("An access evaluation failed: enforcementPoint={}", enforcementPoint, e);
            return AccessEvaluation.invalid(500, "The evaluation could not be made");
        }
    }

    /** The event's facts from the evaluation alone. */
    Described describe(AccessEvaluationRequest request, String enforcementPoint, @Nullable String clientRequestId) {
        if (request == null || request.subject() == null || request.action() == null || request.resource() == null) {
            throw new IllegalArgumentException("subject, action and resource are required");
        }
        AccessEvaluationRequest.Subject subject = request.subject();
        String type = required(subject.type(), "subject.type").toLowerCase(Locale.ROOT);
        String id = required(subject.id(), "subject.id");
        String actionName = required(request.action().name(), "action.name");
        String resourceType = required(request.resource().type(), "resource.type");
        String resourceId = required(request.resource().id(), "resource.id");
        Map<String, Object> context = request.context();
        Map<String, Object> facts = subject.properties();

        String eventId = UUID.randomUUID().toString();
        Map<String, Object> payload = new HashMap<>();
        payload.put("eventId", eventId);
        payload.put("requestId", eventId);
        payload.put("correlationId", eventId);
        put(payload, "clientRequestId", clientRequestId);
        payload.put("authorizationCheck", AUTHORIZATION_CHECK);
        put(payload, "authzenEnforcementPoint", enforcementPoint);
        payload.put("authzenAction", actionName);
        payload.put("resourceId", resourceId);
        payload.put("resourceType", resourceType);
        put(payload, "decisionBoundaryMode", properties.getMode() != null ? properties.getMode().name() : null);

        String userId;
        switch (type) {
            case "user" -> userId = id;
            case "agent" -> {
                payload.put("agentId", id);
                String delegator = AccessEvaluationRequest.text(facts, "delegator_id");
                if (delegator != null) {
                    userId = delegator;
                    payload.put("delegated", true);
                    payload.put("delegatorId", delegator);
                    put(payload, "delegationId", AccessEvaluationRequest.text(facts, "delegation_id"));
                } else {
                    String client = AccessEvaluationRequest.text(facts, "client_id");
                    userId = client != null ? client : id;
                }
            }
            case "service" -> {
                userId = id;
                payload.put("serviceClientPrincipal", true);
            }
            default -> throw new IllegalArgumentException("Unknown subject.type " + subject.type()
                    + "; one of user, agent, service");
        }
        put(payload, "tenantId", firstText(AccessEvaluationRequest.text(facts, "tenant_id"),
                AccessEvaluationRequest.text(context, "tenant_id")));
        put(payload, "clientId", AccessEvaluationRequest.text(facts, "client_id"));

        String clientIp = AccessEvaluationRequest.text(context, "client_ip");
        String userAgent = AccessEvaluationRequest.text(context, "user_agent");
        String sessionId = AccessEvaluationRequest.text(context, "session_id");
        put(payload, "clientIp", clientIp);
        put(payload, "userAgent", userAgent);
        put(payload, "contextBindingHash", SessionFingerprintUtil.generateContextBindingHash(sessionId, clientIp,
                userAgent));
        // The caller states when the person passed the step-up, as the login claim challengeVerifiedAt does for
        // an in-process request, so that the decision reads the verification instead of "ChallengeVerified: none".
        String challengeVerifiedAt = AccessEvaluationRequest.text(context, "challenge_verified_at");
        if (challengeVerifiedAt != null) {
            put(payload, "challengeVerifiedAt", instant(challengeVerifiedAt, "context.challenge_verified_at").toString());
        }
        Map<String, Object> httpRequest = context.get("request") instanceof Map<?, ?> map ? stringKeys(map) : Map.of();
        String method = AccessEvaluationRequest.text(httpRequest, "method");
        String path = RequestFactRedaction.sanitizeRequestPath(AccessEvaluationRequest.text(httpRequest, "path"));
        put(payload, "httpMethod", method != null ? method.toUpperCase(Locale.ROOT) : null);
        if (path != null) {
            payload.put("requestPath", path);
            payload.put("requestUri", path);
            payload.put("httpUri", path);
        }
        putToolCall(payload, request.action().properties());
        String resource = path != null ? path : resourceType + "/" + resourceId;
        return new Described(eventId, userId, sessionId, clientIp, userAgent, resource, payload,
                time(AccessEvaluationRequest.text(context, "time")));
    }

    /**
     * The facts of a tool call that a caller outside the JVM states in the action's properties: {@code arguments} (an
     * object by argument name, or one text) and {@code argument_origins} (a list of objects in the shape of
     * {@code ArgumentOrigins}: argument, value, source, toolName, excerpt). They go under the payload keys a protected
     * method's call writes, by the same rules, so the decision reads the same lines. A statement of another shape is
     * refused, not guessed at.
     */
    private void putToolCall(Map<String, Object> payload, Map<String, Object> action) {
        Object arguments = action.get("arguments");
        if (arguments instanceof Map<?, ?> named) {
            Map<String, Object> ordered = new LinkedHashMap<>();
            named.forEach((name, value) -> ordered.put(String.valueOf(name), value));
            put(payload, ZeroTrustEventPublisher.INVOCATION_ARGUMENTS, InvocationArguments.summarize(ordered));
        } else if (arguments instanceof CharSequence text) {
            put(payload, ZeroTrustEventPublisher.INVOCATION_ARGUMENTS, InvocationArguments.summarize(text));
        } else if (arguments != null) {
            throw new IllegalArgumentException("action.properties.arguments must be an object by argument name or a text");
        }
        Object origins = action.get("argument_origins");
        if (origins == null) {
            return;
        }
        if (!(origins instanceof Collection<?> items) || items.stream().anyMatch(item -> !(item instanceof Map<?, ?>))) {
            throw new IllegalArgumentException("action.properties.argument_origins must be a list of objects");
        }
        List<Map<String, Object>> stated = events.statedArgumentOrigins(origins);
        if (!stated.isEmpty()) {
            payload.put(ZeroTrustEventPublisher.ARGUMENT_ORIGINS, stated);
        }
    }

    private Instant time(@Nullable String value) {
        if (value == null) {
            return clock.instant();
        }
        return instant(value, "context.time");
    }

    private static Instant instant(String value, String name) {
        try {
            return OffsetDateTime.parse(value).toInstant();
        } catch (DateTimeParseException e) {
            try {
                return Instant.parse(value);
            } catch (DateTimeParseException ignored) {
                throw new IllegalArgumentException(name + " is not an RFC 3339 date-time: " + value);
            }
        }
    }

    private static Map<String, Object> stringKeys(Map<?, ?> map) {
        Map<String, Object> values = new HashMap<>();
        map.forEach((key, value) -> {
            if (key != null && value != null) {
                values.put(key.toString(), value);
            }
        });
        return values;
    }

    private static String required(@Nullable String value, String name) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(name + " is required");
        }
        return value.trim();
    }

    private static void put(Map<String, Object> payload, String key, @Nullable Object value) {
        if (value != null) {
            payload.put(key, value);
        }
    }

    @Nullable
    private static String firstText(@Nullable String first, @Nullable String second) {
        if (first != null && !first.isBlank()) {
            return first;
        }
        return second != null && !second.isBlank() ? second : null;
    }

    @Nullable
    private static ZeroTrustSubject agentSubjectOf(Described described) {
        Map<String, Object> payload = described.payload();
        if (!(payload.get("agentId") instanceof String agentId) || agentId.isBlank()) {
            return null;
        }
        boolean delegated = Boolean.TRUE.equals(payload.get("delegated"));
        String tenantId = payload.get("tenantId") instanceof String text ? text : null;
        String delegationId = payload.get("delegationId") instanceof String text ? text : null;
        return new ZeroTrustSubject(tenantId, described.userId(),
                delegated ? SubjectKind.DELEGATED_AGENT : SubjectKind.AUTONOMOUS_AGENT, agentId, delegationId);
    }

    private static boolean requiresDeterministicOriginRestriction(AccessEvaluationRequest request,
                                                                  Map<String, Object> payload) {
        Object origins = payload.get(ZeroTrustEventPublisher.ARGUMENT_ORIGINS);
        if (origins == null) {
            return false;
        }
        Map<String, Object> attrs = Map.of(ArgumentOrigins.KEY, origins);
        CanonicalSecurityContext ctx = CanonicalSecurityContext.builder().attributes(attrs).build();
        ActionFamily action = ActionFamily.firstOf(request.action().name(), request.resource().id(),
                request.resource().type());
        boolean sensitive = isSensitiveResource(request);
        return ArgumentOriginLines.requiresDeterministicRestriction(ctx, action, sensitive);
    }

    private static boolean isSensitiveResource(AccessEvaluationRequest request) {
        Map<String, Object> resProps = request.resource().properties();
        if (resProps == null) {
            return false;
        }
        Object flag = resProps.get("sensitive");
        if (Boolean.TRUE.equals(flag) || "true".equalsIgnoreCase(String.valueOf(flag))) {
            return true;
        }
        String sensitivity = AccessEvaluationRequest.text(resProps, "sensitivity");
        return sensitivity != null && ("HIGH".equalsIgnoreCase(sensitivity) || "CRITICAL".equalsIgnoreCase(sensitivity)
                || "SENSITIVE".equalsIgnoreCase(sensitivity));
    }

    /** The event an evaluation becomes. */
    record Described(String eventId, String userId, @Nullable String sessionId, @Nullable String clientIp,
                     @Nullable String userAgent, String resource, Map<String, Object> payload, Instant at) {
    }
}
