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
package io.contexa.contexaiam.agent.web;

import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentDelegation;
import io.contexa.contexacore.autonomous.agent.AgentDelegations;
import io.contexa.contexacore.autonomous.agent.AgentRequestBinding;
import io.contexa.contexacore.autonomous.agent.DelegationRegistry;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.core.Authentication;
import org.springframework.util.StringUtils;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Where an agent follows the confirmation of its request: it polls the confirmation the gate
 * answered with, and it may ask for one itself for a request a policy lets through only once confirmed. Only the
 * agent the confirmation is about reads it.
 * <p>
 * The caller is the user Contexa decides for: the application's signed-in user, or, in mode SANDBOX, the user only the
 * bridge resolved, which {@code SandboxUserPathGuard} hands in as the request's principal without writing the
 * application's security context. So no method security of the security context stands here; a request without a
 * signed-in user is refused with the missing authentication, which a chain's exception translation answers.
 */
@Slf4j
@RestController
@RequestMapping("/contexa/api/agent-confirmations")
public class AgentConfirmationApiController {

    /** The methods an ask may name: what a request to the application can carry. */
    private static final Set<String> METHODS = Arrays.stream(HttpMethod.values()).map(HttpMethod::name)
            .collect(Collectors.toUnmodifiableSet());

    private final AgentConfirmationService confirmations;
    private AgentCallGuard callGuard;
    private DelegationRegistry delegations;
    private String linkBaseUrl;

    public AgentConfirmationApiController(AgentConfirmationService confirmations) {
        this.confirmations = confirmations;
    }

    /**
     * The call limits of agents. This path stays out of the gate so that an agent can follow its
     * confirmation, and every ask of another request tells a person, so an ask counts here as a call counts there.
     */
    public void setCallGuard(@Nullable AgentCallGuard callGuard) {
        this.callGuard = callGuard;
    }

    /** Verifies delegated confirmation requests against active delegations before asking the accountable person. */
    public void setDelegations(@Nullable DelegationRegistry delegations) {
        this.delegations = delegations;
    }

    /**
     * The address a confirmation link starts with ({@code confirmation-link-base-url}), the one the
     * gate's links start with, so the mail of an agent's own ask opens the same page as any other.
     */
    public void setLinkBaseUrl(@Nullable String linkBaseUrl) {
        this.linkBaseUrl = linkBaseUrl;
    }

    @GetMapping("/{id}")
    public ResponseEntity<ConfirmationStatus> status(@PathVariable("id") String id, Authentication authentication,
                                                     HttpServletRequest request) {
        requireSignedIn(authentication);
        ZeroTrustSubject subject = agent(authentication, request);
        if (subject == null) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        return confirmations.statusForTenant(id, subject.tenantId())
                .filter(confirmation -> confirmation.subjectKey().equals(subject.storageKey()))
                .map(confirmation -> ResponseEntity.ok(ConfirmationStatus.of(confirmation)))
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PostMapping
    public ResponseEntity<?> ask(@RequestBody(required = false) ConfirmationAsk ask, Authentication authentication,
                                 HttpServletRequest request) {
        requireSignedIn(authentication);
        ZeroTrustSubject subject = agent(authentication, request);
        if (subject == null) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }
        ResponseEntity<?> slowedDown = pastItsLimit(subject, request);
        if (slowedDown != null) {
            return slowedDown;
        }
        if (subject.delegatedAgent() && delegations != null) {
            try {
                Instant now = Instant.now();
                Optional<AgentDelegation> delegation = AgentDelegations.forRequest(delegations, subject.tenantId(),
                        subject.userId(), subject.agentId(), subject.delegationId(), now);
                if (delegation.isPresent() && !delegation.get().validAt(now)) {
                    return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
                }
            } catch (RuntimeException storeFailed) {
                log.error("Delegation lookup failed during confirmation ask: agentId={}", subject.agentId(), storeFailed);
                return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                        .header(HttpHeaders.RETRY_AFTER, "5")
                        .body(new CallLimitAnswer("ANALYSIS_BUSY",
                                "Delegation status is temporarily unavailable; retry later",
                                request.getRequestURI(), "STORE_UNAVAILABLE", 0, 5));
            }
        }
        if (ask == null || !StringUtils.hasText(ask.method()) || !StringUtils.hasText(ask.target())
                || !ask.target().startsWith("/")) {
            return ResponseEntity.badRequest().build();
        }
        // An ask the person could not be shown in full or as written, or that names no method a request carries,
        // binds nothing.
        String method = ask.method().trim().toUpperCase(Locale.ROOT);
        String target = ask.target().trim();
        // Kept as the gate keeps what it stopped: a value that opens something is masked, and what is kept fits whole.
        String kept = RequestFactRedaction.readableTarget(target);
        if (!METHODS.contains(method) || !AgentConfirmation.keeps(subject) || !AgentConfirmation.readsAsWritten(target)
                || kept.length() > AgentConfirmation.MAX_TARGET_LENGTH) {
            return ResponseEntity.badRequest().build();
        }
        int query = target.indexOf('?');
        String path = query < 0 ? target : target.substring(0, query);
        String hash = AgentRequestBinding.hash(subject.tenantId(), subject.userId(), subject.agentId(), method,
                path, query < 0 ? null : target.substring(query + 1),
                StringUtils.hasText(ask.bodySha256()) ? ask.bodySha256().trim().toLowerCase(Locale.ROOT) : null, null);
        // The agent names its body by hash only: the person is told there is one, of a size Contexa did not see.
        return confirmations.request(new AgentConfirmationService.ConfirmationRequest(subject, hash, method, kept,
                        AgentConfirmation.REQUESTED,
                        StringUtils.hasText(ask.reason()) ? truncate(ask.reason().trim(), 1000) : null,
                        null, AgentConfirmationService.linkBase(linkBaseUrl, request.getContextPath()),
                        StringUtils.hasText(ask.bodySha256()) ? AgentConfirmation.BODY_NOT_SEEN : 0L))
                .<ResponseEntity<?>>map(confirmation -> ResponseEntity.status(HttpStatus.ACCEPTED)
                        .body(ConfirmationStatus.of(confirmation)))
                .orElseGet(() -> ResponseEntity.status(HttpStatus.CONFLICT).build());
    }

    /** The answer to an ask past the agent's call limit, the one the gate gives a call; null within the limits. */
    @Nullable
    private ResponseEntity<?> pastItsLimit(ZeroTrustSubject subject, HttpServletRequest request) {
        if (callGuard == null) {
            return null;
        }
        AgentCallGuard.Admission admission;
        try {
            admission = callGuard.admit(subject, null);
        } catch (RuntimeException storeFailed) {
            log.error("Agent call guard failed during confirmation ask: agentId={}", subject.agentId(), storeFailed);
            return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                    .header(HttpHeaders.RETRY_AFTER, "5")
                    .body(new CallLimitAnswer("ANALYSIS_BUSY",
                            "Agent call guard is temporarily unavailable; retry later",
                            request.getRequestURI(), "STORE_UNAVAILABLE", 0, 5));
        }
        if (admission.admitted()) {
            return null;
        }
        try {
            callGuard.outcome(subject, true);
        } catch (RuntimeException storeFailed) {
            log.warn("Recording call-limit denial outcome failed during confirmation ask: agentId={}",
                    subject.agentId(), storeFailed);
        }
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
                .header(HttpHeaders.RETRY_AFTER, String.valueOf(admission.retryAfterSeconds()))
                .body(new CallLimitAnswer(AgentCallGuard.CALL_LIMIT, "The agent passed its call limit; slow down",
                        request.getRequestURI(), admission.scope(), admission.limit(), admission.retryAfterSeconds()));
    }

    private static String truncate(String value, int length) {
        return value.length() > length ? value.substring(0, length) : value;
    }

    /** Refuses a request without a signed-in user, as the method security that stood here did. */
    private static void requireSignedIn(@Nullable Authentication authentication) {
        if (!ContexaIdentity.signedIn(authentication)) {
            throw new AuthenticationCredentialsNotFoundException("No signed-in user for the agent confirmation API");
        }
    }

    /** The agent the request is from, or null for a person's request. */
    @Nullable
    private static ZeroTrustSubject agent(Authentication authentication, HttpServletRequest request) {
        if (authentication == null || !(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)
                instanceof DelegationStamp stamp) || !StringUtils.hasText(stamp.agentId())) {
            return null;
        }
        // The gate binds the request with the same tenant (RequestInfoExtractor), so the hashes meet.
        ZeroTrustSubject subject = ZeroTrustSubject.of(ContexaIdentity.userId(request, authentication), stamp,
                RequestInfoExtractor.extractTenantId(request));
        return subject != null && subject.agentId() != null ? subject : null;
    }
}
