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

import java.util.Locale;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.AgentConfirmationFacts;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentDelegation;
import io.contexa.contexacore.autonomous.agent.AgentDelegations;
import io.contexa.contexacore.autonomous.agent.AgentRequestBinding;
import io.contexa.contexacore.autonomous.agent.AgentScopeRestriction;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.agent.DelegationRegistry;
import io.contexa.contexacore.autonomous.context.model.ResourceContextDescriptor;
import io.contexa.contexacore.autonomous.context.registry.ResourceContextRegistry;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import io.contexa.contexacore.security.zerotrust.ConfirmedAgentAuthentication;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.lang.Nullable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;

/**
 * Where an agent's request meets the confirmation of the person accountable for it. A
 * request asks for a confirmation when the decision in force for the agent is a CHALLENGE, or when the person's
 * delegation to the agent has expired or not started; a request under a revoked delegation is refused. The
 * agent answers {@code 403 AGENT_CONFIRMATION_REQUIRED} with the confirmation's identifier and where to poll it, and
 * sends the same request again once approved: the approval bound to that request is used then, once, and the
 * request runs with the agent's own authorities. An agent may name its confirmation in the
 * {@value #CONFIRMATION_HEADER} header, which also lets a policy that requires a confirmation see it.
 */
@Slf4j
public class AgentConfirmationGate {

    /** The header an agent may name its approved confirmation in. */
    public static final String CONFIRMATION_HEADER = "Contexa-Agent-Confirmation";
    /** The answer to a request under a revoked delegation. */
    public static final String DELEGATION_REVOKED = "DELEGATION_REVOKED";
    /**
     * The answer to a request too large to bind a confirmation to or to show a person whole, or of an agent whose
     * identifiers a confirmation cannot keep whole.
     */
    public static final String CONFIRMATION_UNBINDABLE = "AGENT_CONFIRMATION_UNBINDABLE";
    /** The answer to a request outside the agent's narrowed scope. */
    public static final String SCOPE_NARROWED = "AGENT_SCOPE_NARROWED";
    /** The answer to a request past the agent's call limit. */
    public static final String CALL_LIMIT = AgentCallGuard.CALL_LIMIT;
    /**
     * The answer to a request whose delegation or narrowed scope could not be read: the one an agent gets for a
     * decision that could not be made, with a {@code Retry-After}.
     */
    public static final String ANALYSIS_BUSY = "ZERO_TRUST_ANALYSIS_BUSY";
    /** The seconds after which an agent sends again a request whose delegation or narrowed scope could not be read. */
    private static final int UNREADABLE_RETRY_AFTER_SECONDS = 5;
    /** The request's binding, kept for a CHALLENGE decided in the request. */
    private static final String BOUND_REQUEST = AgentConfirmationGate.class.getName() + ".boundRequest";
    /** The size of the bound request's body, kept with its binding. */
    private static final String BOUND_BODY_BYTES = AgentConfirmationGate.class.getName() + ".boundBodyBytes";
    /** Set when a CHALLENGE decided in the request asked for the request's confirmation. */
    private static final String ASKED_IN_REQUEST = AgentConfirmationGate.class.getName() + ".askedInRequest";

    private final AgentConfirmationService confirmations;
    private final ZeroTrustActionRepository actions;
    private final AuthResponseWriter responseWriter;
    private final int maxBodyBytes;
    private final String linkBaseUrl;
    private final Clock clock;
    private DelegationRegistry delegations;
    private AgentScopeService scopes;
    private AgentCallGuard callGuard;
    private ResourceContextRegistry resourceContextRegistry;
    private VerificationLearningService verificationLearning;
    private BooleanSupplier enforcing = () -> true;

    public AgentConfirmationGate(AgentConfirmationService confirmations, ZeroTrustActionRepository actions,
                                 AuthResponseWriter responseWriter, int maxBodyBytes, @Nullable String linkBaseUrl,
                                 @Nullable Clock clock) {
        this.confirmations = Objects.requireNonNull(confirmations, "confirmations");
        this.actions = actions;
        this.responseWriter = Objects.requireNonNull(responseWriter, "responseWriter");
        this.maxBodyBytes = maxBodyBytes > 0 ? maxBodyBytes : 1024 * 1024;
        this.linkBaseUrl = StringUtils.hasText(linkBaseUrl) ? linkBaseUrl.trim() : null;
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    /** Where the person's delegations to agents are read; without it, ended delegations are not met. */
    public void setDelegationRegistry(@Nullable DelegationRegistry delegations) {
        this.delegations = delegations;
    }

    /**
     * The narrowed scopes; a request outside the one in force is refused unless its accountable
     * person confirmed that very request.
     */
    public void setScopes(@Nullable AgentScopeService scopes) {
        this.scopes = scopes;
    }

    /**
     * Whether the gate's own checks are enforced. In the report-only mode (SHADOW) an ended
     * delegation and a narrowed scope are recorded and the request goes on; a CHALLENGE in force still waits for its
     * confirmation, as a person's does for the step-up.
     */
    public void setEnforcing(BooleanSupplier enforcing) {
        this.enforcing = enforcing != null ? enforcing : () -> true;
    }

    /** The call limits and the denial alarm of agents. */
    public void setCallGuard(@Nullable AgentCallGuard callGuard) {
        this.callGuard = callGuard;
    }

    /**
     * Where {@code @Protectable(actions = ...)} declarations mapped to controller URLs are read so scope narrowing
     * sees declared actions such as {@code EXPORT} on a {@code GET .../download} endpoint.
     */
    public void setResourceContextRegistry(@Nullable ResourceContextRegistry resourceContextRegistry) {
        this.resourceContextRegistry = resourceContextRegistry;
    }

    /**
     * Where the decision that stopped a request is told that the accountable person confirmed that very request; without
     * it the decision's record keeps saying that no one verified it.
     */
    public void setVerificationLearning(@Nullable VerificationLearningService verificationLearning) {
        this.verificationLearning = verificationLearning;
    }

    /**
     * Lets the agent's request on, or answers it. Its answer counts toward the agent's denial alarm: a refusal
     * here or further on counts, a request waiting for its confirmation does not. A request whose delegation or
     * narrowed scope could not be read is not let on without them: the agent is told to send it again shortly, which
     * is no refusal of the agent and does not count.
     *
     * @return whether the request went on
     */
    public boolean filter(HttpServletRequest request, HttpServletResponse response, FilterChain chain,
                          ZeroTrustSubject subject, ZeroTrustAction action) throws IOException, ServletException {
        if (callGuard != null) {
            AgentCallGuard.Admission admission;
            try {
                admission = callGuard.admit(subject, null);
            } catch (RuntimeException e) {
                log.error("Evaluating agent call guard failed: agentId={}", subject.agentId(), e);
                if (enforcing.getAsBoolean()) {
                    writeAnalysisBusy(response, request);
                    return false;
                }
                admission = null;
            }
            if (admission != null) {
                if (!admission.admitted()) {
                    if (!enforcing.getAsBoolean()) {
                        log.info("[AgentConfirmationGate][SHADOW] Agent call limit reached; letting request on: "
                                + "agentId={}, scope={}, limit={}", subject.agentId(), admission.scope(), admission.limit());
                    } else {
                        response.setHeader("Retry-After", String.valueOf(admission.retryAfterSeconds()));
                        writeRefusal(response, request, CALL_LIMIT, "The agent passed its call limit; slow down",
                                Map.of("scope", admission.scope(), "limit", admission.limit(),
                                        "retryAfterSeconds", admission.retryAfterSeconds()));
                        recordCallGuardOutcomeSafely(subject, true);
                        return false;
                    }
                }
                request.setAttribute(BridgeRequestAttributes.AGENT_RECENT_CALLS, admission.calls());
            }
        }
        Outcome outcome;
        try {
            outcome = decide(request, response, chain, subject, action);
        } catch (Unreadable unreadable) {
            writeAnalysisBusy(response, request);
            return false;
        }
        if (callGuard != null && outcome != Outcome.WAITS) {
            int status = response.getStatus();
            recordCallGuardOutcomeSafely(subject, outcome == Outcome.REFUSED || status == HttpServletResponse.SC_UNAUTHORIZED
                    || status == HttpServletResponse.SC_FORBIDDEN);
        }
        return outcome == Outcome.WENT;
    }

    private void writeAnalysisBusy(HttpServletResponse response, HttpServletRequest request) throws IOException {
        response.setHeader("Retry-After", String.valueOf(UNREADABLE_RETRY_AFTER_SECONDS));
        writeRefusal(response, request, ANALYSIS_BUSY,
                "What bounds this agent's requests could not be read; send the request again shortly",
                Map.of("retryAfterSeconds", UNREADABLE_RETRY_AFTER_SECONDS));
    }

    private void recordCallGuardOutcomeSafely(ZeroTrustSubject subject, boolean refused) {
        try {
            callGuard.outcome(subject, refused);
        } catch (RuntimeException e) {
            log.error("Recording agent call guard outcome failed: agentId={}, refused={}",
                    subject.agentId(), refused, e);
        }
    }

    /** How the gate answered a request. */
    private enum Outcome {
        WENT,
        WAITS,
        REFUSED
    }

    /**
     * What bounds the agent's request (its delegation, its narrowed scope) could not be read while the gate's checks
     * are enforced. Raised before the request is let on, and answered by {@link #filter}.
     */
    private static final class Unreadable extends RuntimeException {

        private static final long serialVersionUID = 1L;

        private Unreadable(RuntimeException cause) {
            super(null, cause, false, false);
        }
    }

    private Outcome decide(HttpServletRequest request, HttpServletResponse response, FilterChain chain,
                           ZeroTrustSubject subject, ZeroTrustAction action) throws IOException, ServletException {
        String named = request.getHeader(CONFIRMATION_HEADER);
        Instant at = requestTime(request);
        Optional<AgentDelegation> ended = endedDelegation(subject, at);
        if (ended.isPresent() && !enforcing.getAsBoolean()) {
            try {
                confirmations.recordEndedDelegation(subject, ended.get(), request.getMethod(), target(request),
                        "OBSERVED");
            } catch (RuntimeException e) {
                log.error("Recording an observed ended delegation failed: agentId={}", subject.agentId(), e);
            }
            ended = Optional.empty();
        }
        if (ended.isPresent() && ended.get().revokedAt() != null && !ended.get().revokedAt()
                .isAfter(ended.get().expiresAt())) {
            try {
                confirmations.recordRevokedDelegation(subject, ended.get(), request.getMethod(), target(request));
            } catch (RuntimeException e) {
                log.error("Recording a revoked delegation failed: agentId={}", subject.agentId(), e);
            }
            writeRefusal(response, request, DELEGATION_REVOKED,
                    "The delegation to this agent was revoked; the person delegates again for it to act",
                    Map.of("delegationId", ended.get().delegationId()));
            return Outcome.REFUSED;
        }
        boolean isEnforcing = enforcing.getAsBoolean();
        if (!isEnforcing && action == ZeroTrustAction.CHALLENGE) {
            log.info("[AgentConfirmationGate][SHADOW] Stored CHALLENGE observed; letting agent request on: agentId={}",
                    subject.agentId());
        }
        String trigger = (isEnforcing && action == ZeroTrustAction.CHALLENGE) ? AgentConfirmation.DECISION_CHALLENGE
                : ended.isPresent() ? AgentConfirmation.DELEGATION_ENDED : null;
        // Every request is bound, so a CHALLENGE decided in the request can ask for that very request too.
        Bound bound = bind(request, subject);
        if (trigger == null && !StringUtils.hasText(named)) {
            if (refusedByScope(request, response, subject)) {
                return Outcome.REFUSED;
            }
            return goOn(bound, response, chain);
        }
        if (bound.hash() == null) {
            if (trigger == null) {
                if (refusedByScope(request, response, subject)) {
                    return Outcome.REFUSED;
                }
                return goOn(bound, response, chain);
            }
            writeRefusal(response, request, CONFIRMATION_UNBINDABLE,
                    "The request is too large to be confirmed; send it in smaller parts", Map.of());
            return Outcome.REFUSED;
        }
        Optional<AgentConfirmation> used;
        try {
            used = confirmations.consume(subject, bound.hash(), named);
        } catch (RuntimeException e) {
            log.error("Consuming an agent confirmation failed: agentId={}", subject.agentId(), e);
            if (isEnforcing) {
                throw new Unreadable(e);
            }
            used = Optional.empty();
        }
        if (used.isPresent()) {
            AgentConfirmation confirmation = used.get();
            bound.request().setAttribute(BridgeRequestAttributes.AGENT_CONFIRMATION, confirmation.confirmationId());
            // What the person confirmed travels with the request into its decision context.
            AgentConfirmationFacts.keep(bound.request(), AgentConfirmationFacts.of(confirmation.confirmationId(),
                    confirmation.decidedBy(), confirmation.decidedAt(), confirmation.createdAt(),
                    confirmation.trigger(), confirmation.authorizationId(), confirmation.usedAt()));
            if (verificationLearning != null) {
                verificationLearning.confirmed(subject.userId(), confirmation.confirmationId());
            }
            if (action == ZeroTrustAction.CHALLENGE) {
                ConfirmedAgentAuthentication.restore(bound.request(), SecurityContextHolder.getContext());
            }
            return goOn(bound, response, chain);
        }
        if (trigger == null) {
            if (refusedByScope(request, response, subject)) {
                return Outcome.REFUSED;
            }
            return goOn(bound, response, chain);
        }
        Optional<AgentConfirmation> asked;
        try {
            asked = confirmations.request(new AgentConfirmationService.ConfirmationRequest(
                    subject, bound.hash(), request.getMethod(), target(request), trigger,
                    reason(subject, trigger, ended.orElse(null), at), correlationId(request), linkBase(request),
                    bound.bodyBytes()));
        } catch (RuntimeException e) {
            log.error("Requesting an agent confirmation failed: agentId={}", subject.agentId(), e);
            if (isEnforcing) {
                throw new Unreadable(e);
            }
            return goOn(bound, response, chain);
        }
        writeConfirmationRequired(response, request, asked.orElse(null), trigger);
        return asked.isPresent() ? Outcome.WAITS : Outcome.REFUSED;
    }

    /**
     * Answers an agent's request a CHALLENGE decided in the request itself stopped (a synchronous
     * operation, or an agent's request decided in place): its accountable person is asked to confirm that very
     * request, as for a CHALLENGE in force, and the agent gets the same answer. A request the gate could not bind
     * (a body over the bound size, a target longer than a confirmation keeps, an agent whose identifiers it cannot keep)
     * is left to the plain CHALLENGE answer.
     *
     * @return whether the answer was written
     */
    public boolean answerDecidedChallenge(HttpServletRequest request, HttpServletResponse response,
                                          @Nullable ZeroTrustSubject subject) throws IOException {
        if (subject == null || subject.agentId() == null
                || !(request.getAttribute(BOUND_REQUEST) instanceof String hash)) {
            return false;
        }
        String trigger = AgentConfirmation.DECISION_CHALLENGE;
        Optional<AgentConfirmation> asked;
        try {
            asked = confirmations.request(new AgentConfirmationService.ConfirmationRequest(
                    subject, hash, request.getMethod(), target(request), trigger,
                    reason(subject, trigger, null, clock.instant()), correlationId(request), linkBase(request),
                    request.getAttribute(BOUND_BODY_BYTES) instanceof Long bodyBytes ? bodyBytes : null));
        } catch (RuntimeException e) {
            log.error("Requesting an agent confirmation for a decided CHALLENGE failed: agentId={}",
                    subject.agentId(), e);
            if (enforcing.getAsBoolean()) {
                writeAnalysisBusy(response, request);
                request.setAttribute(ASKED_IN_REQUEST, Boolean.TRUE);
                return true;
            }
            return false;
        }
        if (verificationLearning != null && asked.isPresent()) {
            verificationLearning.awaitConfirmation(subject.userId(), RequestInfoExtractor.extractRequestId(request),
                    asked.get().confirmationId());
        }
        writeConfirmationRequired(response, request, asked.orElse(null), trigger);
        request.setAttribute(ASKED_IN_REQUEST, asked.isPresent());
        return true;
    }

    /** Lets the bound request on; when a CHALLENGE decided in it asked for its confirmation, the request waits. */
    private Outcome goOn(Bound bound, HttpServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (bound.hash() != null) {
            bound.request().setAttribute(BOUND_REQUEST, bound.hash());
            bound.request().setAttribute(BOUND_BODY_BYTES, bound.bodyBytes());
        }
        chain.doFilter(bound.request(), response);
        return Boolean.TRUE.equals(bound.request().getAttribute(ASKED_IN_REQUEST)) ? Outcome.WAITS : Outcome.WENT;
    }

    /**
     * Answers a request outside the agent's narrowed scope; whether it did. A scope that cannot be read is not the
     * absence of one: enforced, the request is not let on ({@link Unreadable}).
     */
    private boolean refusedByScope(HttpServletRequest request, HttpServletResponse response, ZeroTrustSubject subject)
            throws IOException {
        if (scopes == null) {
            return false;
        }
        String requestPath = path(request);
        ActionFamily declared = declaredAction(request.getMethod(), requestPath);
        Optional<AgentScopeRestriction> refusing;
        try {
            refusing = scopes.refusing(subject, request.getMethod(), requestPath, declared);
        } catch (RuntimeException e) {
            log.error("Reading the agent's narrowed scope failed: agentId={}", subject.agentId(), e);
            if (enforcing.getAsBoolean()) {
                throw new Unreadable(e);
            }
            return false;
        }
        if (refusing.isEmpty()) {
            return false;
        }
        if (!enforcing.getAsBoolean()) {
            log.info("[AgentConfirmationGate][SHADOW] A request outside the agent's narrowed scope goes on: "
                    + "agentId={}, allowed={}", subject.agentId(), refusing.get().allowed());
            return false;
        }
        writeRefusal(response, request, SCOPE_NARROWED,
                "A decision narrowed this agent's requests; this operation waits until the narrowing ends or the "
                        + "accountable person confirms the request",
                Map.of("allowed", refusing.get().allowed().stream().map(Enum::name).sorted().toList(),
                        "until", refusing.get().until().toString(),
                        "operation", AgentScopeService.operation(request.getMethod(), requestPath, declared).name()));
        return true;
    }

    @Nullable
    private ActionFamily declaredAction(@Nullable String method, @Nullable String requestPath) {
        if (resourceContextRegistry == null) {
            return null;
        }
        try {
            Optional<ResourceContextDescriptor> descriptor = resourceContextRegistry.findByHttpRequest(method, requestPath);
            if (descriptor.isEmpty()) {
                return null;
            }
            ActionFamily result = null;
            for (String action : descriptor.get().allowedActionFamilies()) {
                ActionFamily family = ActionFamily.of(action);
                if (family != null && family != ActionFamily.UNKNOWN) {
                    result = ActionFamily.riskier(result, family);
                }
            }
            return result;
        } catch (RuntimeException e) {
            log.debug("Could not resolve @Protectable action for {} {}: {}", method, requestPath, e.getMessage());
            return null;
        }
    }

    /**
     * The person's delegation to the agent that has ended, or empty: not in force at the request's time (expired or
     * not started), or revoked by now. A revocation stops the agent from when it was made, whatever time the
     * request is recorded at. A delegation that cannot be read is not known to be in force: enforced, the request is
     * not let on ({@link Unreadable}).
     */
    private Optional<AgentDelegation> endedDelegation(ZeroTrustSubject subject, Instant at) {
        if (delegations == null || !subject.delegatedAgent()) {
            return Optional.empty();
        }
        try {
            Instant now = clock.instant();
            return AgentDelegations.forRequest(delegations, subject.tenantId(), subject.userId(), subject.agentId(),
                    subject.delegationId(), at).filter(delegation -> !delegation.validAt(at)
                    || delegation.revokedAt() != null && !delegation.revokedAt().isAfter(now));
        } catch (RuntimeException e) {
            log.error("Delegation lookup failed for an agent's request: agentId={}", subject.agentId(), e);
            if (enforcing.getAsBoolean()) {
                throw new Unreadable(e);
            }
            return Optional.empty();
        }
    }

    /**
     * The request with its body kept, and its binding. Nothing binds a body over the bound size, nor a request a person
     * could not read whole: its target longer than a confirmation keeps. Nor does a request of an agent whose
     * identifiers a confirmation cannot keep whole ({@link AgentConfirmation#keeps}). No confirmation is then asked.
     */
    private Bound bind(HttpServletRequest request, ZeroTrustSubject subject) throws IOException {
        boolean confirmable = target(request).length() <= AgentConfirmation.MAX_TARGET_LENGTH
                && AgentConfirmation.keeps(subject);
        String path = path(request);
        if (formPost(request)) {
            // A form's body is read by its parameters; its size is what the request declared, when it did.
            long declared = request.getContentLengthLong();
            return new Bound(request, confirmable ? AgentRequestBinding.hash(subject.tenantId(), subject.userId(),
                    subject.agentId(), request.getMethod(), path, null, null, request.getParameterMap()) : null,
                    declared >= 0 ? declared : AgentConfirmation.BODY_NOT_SEEN);
        }
        CachedBodyRequest cached = CachedBodyRequest.of(request, maxBodyBytes);
        if (!cached.bound() || !confirmable) {
            return new Bound(cached, null, null);
        }
        return new Bound(cached, AgentRequestBinding.hash(subject.tenantId(), subject.userId(), subject.agentId(),
                request.getMethod(), path, request.getQueryString(),
                cached.sha256HexOrNull(), null), cached.bodyLength());
    }

    /**
     * The moment the delegation is read at: the time the host recorded for the request, as the decision reads the
     * delegation at it (the event's time, {@code RecordedDelegationContextProvider}), else now.
     */
    private Instant requestTime(HttpServletRequest request) {
        Instant observed = RequestInfoExtractor.extractObservedAt(request);
        return observed != null ? observed : clock.instant();
    }

    @Nullable
    private String reason(ZeroTrustSubject subject, String trigger, @Nullable AgentDelegation ended, Instant at) {
        if (AgentConfirmation.DELEGATION_ENDED.equals(trigger) && ended != null) {
            if (ended.validAt(at)) {
                return "The delegation " + ended.delegationId() + " was revoked at " + ended.revokedAt();
            }
            return ended.validFrom() != null && at.isBefore(ended.validFrom())
                    ? "The delegation " + ended.delegationId() + " starts only at " + ended.validFrom()
                    : "The delegation " + ended.delegationId() + " expired at " + ended.expiresAt();
        }
        if (actions == null) {
            return null;
        }
        try {
            ZeroTrustActionRepository.ZeroTrustAnalysisData analysis = actions.getAnalysisData(subject.storageKey());
            if (analysis == null) {
                return null;
            }
            if (StringUtils.hasText(analysis.reasoningSummary())) {
                return analysis.reasoningSummary();
            }
            if (StringUtils.hasText(analysis.reasoning())) {
                return analysis.reasoning();
            }
            if (StringUtils.hasText(analysis.technicalFallbackReason())) {
                return "Security model fallback confirmation required: " + analysis.technicalFallbackReason();
            }
            return actions.isTechnicalChallenge(subject.storageKey())
                    ? "Security model was temporarily unavailable; accountable person confirmation is required"
                    : null;
        } catch (RuntimeException e) {
            log.error("Reading the decision's reasoning failed: agentId={}", subject.agentId(), e);
            return null;
        }
    }

    private void writeConfirmationRequired(HttpServletResponse response, HttpServletRequest request,
                                           @Nullable AgentConfirmation confirmation, String trigger)
            throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", ZeroTrustChallengeFilter.AGENT_CONFIRMATION_REQUIRED);
        body.put("trigger", trigger);
        if (confirmation == null) {
            body.put("message", "No person is accountable for this agent, so the request cannot be confirmed");
        } else {
            body.put("message", "The person accountable for this agent must confirm this request; poll the "
                    + "confirmation and send the same request again once it is approved");
            body.put("confirmationId", confirmation.confirmationId());
            body.put("status", confirmation.status().name());
            body.put("statusUrl", request.getContextPath() + AgentConfirmationService.STATUS_PATH
                    + confirmation.confirmationId());
            body.put("expiresAt", confirmation.expiresAt().toString());
            body.put("confirmationHeader", CONFIRMATION_HEADER);
        }
        responseWriter.writeErrorResponse(response, HttpServletResponse.SC_FORBIDDEN,
                ZeroTrustChallengeFilter.AGENT_CONFIRMATION_REQUIRED, (String) body.get("message"),
                request.getRequestURI(), body);
    }

    private void writeRefusal(HttpServletResponse response, HttpServletRequest request, String error, String message,
                              Map<String, Object> facts) throws IOException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("error", error);
        body.put("message", message);
        body.putAll(facts);
        int status = switch (error) {
            case CONFIRMATION_UNBINDABLE -> HttpServletResponse.SC_REQUEST_ENTITY_TOO_LARGE;
            case CALL_LIMIT, ANALYSIS_BUSY -> 429;
            default -> HttpServletResponse.SC_FORBIDDEN;
        };
        responseWriter.writeErrorResponse(response, status, error, message, request.getRequestURI(), body);
    }

    /** Where the confirmation link starts ({@link AgentConfirmationService#linkBase}). */
    private String linkBase(HttpServletRequest request) {
        return AgentConfirmationService.linkBase(linkBaseUrl, request.getContextPath());
    }

    @Nullable
    private static String correlationId(HttpServletRequest request) {
        Object requestId = request.getAttribute("requestId");
        return requestId != null ? requestId.toString() : request.getHeader("X-Request-Id");
    }

    private static boolean formPost(HttpServletRequest request) {
        String type = request.getContentType();
        return type != null && type.toLowerCase(Locale.ROOT).startsWith(MediaType.APPLICATION_FORM_URLENCODED_VALUE);
    }

    private static String path(HttpServletRequest request) {
        String uri = request.getRequestURI();
        String context = request.getContextPath();
        return StringUtils.hasText(context) && uri.startsWith(context) ? uri.substring(context.length()) : uri;
    }

    /** What the person reads: the values stay, as they are what is confirmed, but for what opens something. */
    private static String target(HttpServletRequest request) {
        return RequestFactRedaction.readableTarget(
                path(request) + (StringUtils.hasText(request.getQueryString()) ? "?" + request.getQueryString() : ""));
    }

    /** The request with its body kept, its binding and its body's size; the body itself goes no further than here. */
    private record Bound(HttpServletRequest request, @Nullable String hash, @Nullable Long bodyBytes) {
    }
}
