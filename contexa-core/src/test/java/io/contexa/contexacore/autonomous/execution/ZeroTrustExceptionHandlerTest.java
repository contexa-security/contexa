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
package io.contexa.contexacore.autonomous.execution;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.execution.ZeroTrustExceptionHandler.ZeroTrustErrorResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.Ordered;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import tools.jackson.databind.JsonNode;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A CHALLENGE decided inside the request (a synchronous {@code @Protectable}) starts the step-up flow before the answer
 * goes out, so the user can step up at once, as with a CHALLENGE the request filters enforce; every other answer stays
 * as it was.
 */
class ZeroTrustExceptionHandlerTest {

    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/projects/GB-500/exports");
    private final MockHttpServletResponse response = new MockHttpServletResponse();
    private final AtomicInteger starts = new AtomicInteger();

    private ZeroTrustChallengeFlowStarter starter(Optional<String> mfaUrl) {
        return (req, res) -> {
            starts.incrementAndGet();
            return mfaUrl;
        };
    }

    @Test
    @DisplayName("A CHALLENGE of a synchronous decision starts the step-up before the response and sends the address to continue at")
    void aChallengeDecidedInTheRequestStartsTheStepUpFlow() {
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler(starter(Optional.of("/mfa/select-factor")));

        ResponseEntity<ZeroTrustErrorResponse> answer = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.challengeRequired("PaymentService.process"), request, response);

        assertThat(starts).hasValue(1);
        assertThat(answer.getStatusCode().value()).isEqualTo(401);
        assertThat(answer.getBody().getCode()).isEqualTo("ZERO_TRUST_CHALLENGE");
        assertThat(answer.getBody().getMfaUrl()).isEqualTo("/mfa/select-factor");
    }

    private JsonNode answerOf(RuntimeException decision, ZeroTrustExceptionHandler handler) throws Exception {
        new ZeroTrustEnforcementExceptionResolver(handler).resolveException(request, response, null, decision);
        return ContexaJsonMappers.mapper().readTree(response.getContentAsString());
    }

    /** The browser SDK follows a 401 whose error names the challenge and a way on: it read nothing here before. */
    @Test
    @DisplayName("a CHALLENGE decided in the request reads as the filters' does, and keeps its code")
    void aChallengeDecidedInTheRequestReadsAsTheFilters() throws Exception {
        JsonNode body = answerOf(ZeroTrustAccessDeniedException.challengeRequired("PaymentService.process"),
                new ZeroTrustExceptionHandler(starter(Optional.of("/mfa/select-factor"))));

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(body.path("error").asText()).isEqualTo("MFA_CHALLENGE_REQUIRED");
        assertThat(body.path("code").asText()).isEqualTo("ZERO_TRUST_CHALLENGE");
        assertThat(body.path("mfaUrl").asText()).isEqualTo("/mfa/select-factor");
        assertThat(body.path("challengeNoticeUrl").asText())
                .isEqualTo("/contexa/zero-trust/challenge-required?mfaUrl=%2Fmfa%2Fselect-factor");
    }

    @Test
    @DisplayName("a CHALLENGE no step-up was started for says so in both names, as the filter does without an MFA flow")
    void aChallengeWithoutAStepUp() throws Exception {
        JsonNode body = answerOf(ZeroTrustAccessDeniedException.challengeRequired("PaymentService.process"),
                new ZeroTrustExceptionHandler(starter(Optional.empty())));

        assertThat(body.path("error").asText()).isEqualTo("ZERO_TRUST_CHALLENGE");
        assertThat(body.path("code").asText()).isEqualTo("ZERO_TRUST_CHALLENGE");
        assertThat(body.has("mfaUrl")).isFalse();
        assertThat(body.has("challengeNoticeUrl")).isFalse();
    }

    @Test
    @DisplayName("every other answer carries both names too")
    void everyOtherAnswerCarriesBothNames() throws Exception {
        JsonNode body = answerOf(ZeroTrustAccessDeniedException.blocked("PaymentService.process"),
                new ZeroTrustExceptionHandler(starter(Optional.of("/mfa/select-factor"))));

        assertThat(body.path("error").asText()).isEqualTo("ZERO_TRUST_BLOCK");
        assertThat(body.path("code").asText()).isEqualTo("ZERO_TRUST_BLOCK");
        assertThat(body.has("challengeNoticeUrl")).isFalse();
    }

    @Test
    @DisplayName("A request the busy analysis could not take is refused with 429 and Retry-After, not let through")
    void aRequestTheAnalysisCannotTakeInIsRefusedAsBusyWithRetryAfter() {
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler(starter(Optional.of("/mfa/select-factor")));

        ResponseEntity<ZeroTrustErrorResponse> answer = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.analysisBusy("PaymentService.process", 10), request, response);

        assertThat(answer.getStatusCode().value()).isEqualTo(429);
        assertThat(answer.getBody().getCode()).isEqualTo("ZERO_TRUST_ANALYSIS_BUSY");
        assertThat(answer.getBody().getAction()).isEqualTo("PENDING_ANALYSIS");
        assertThat(answer.getBody().getMfaUrl()).as("busy is no challenge").isNull();
        assertThat(response.getHeader("Retry-After")).isEqualTo("10");
        assertThat(starts).hasValue(0);
    }

    @Test
    @DisplayName("A request without a decision is told when to try again; an analysis timeout stays as before")
    void aRequestWithoutADecisionIsToldWhenToTryAgain() {
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler();
        MockHttpServletResponse timeoutResponse = new MockHttpServletResponse();

        ResponseEntity<ZeroTrustErrorResponse> timeout = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.analysisTimeout("PaymentService.process", 3000), request, timeoutResponse);
        ResponseEntity<ZeroTrustErrorResponse> required = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.analysisRequired("PaymentService.process"), request, response);

        assertThat(required.getStatusCode().value()).isEqualTo(503);
        assertThat(required.getBody().getCode()).isEqualTo("ZERO_TRUST_PENDING_ANALYSIS");
        assertThat(required.getBody().getMfaUrl()).as("no step-up answers it").isNull();
        assertThat(response.getHeader("Retry-After")).isEqualTo("10");
        assertThat(timeout.getStatusCode().value()).isEqualTo(408);
        assertThat(timeout.getBody().getCode()).isEqualTo("ZERO_TRUST_PENDING_ANALYSIS");
        assertThat(timeoutResponse.getHeader("Retry-After")).isNull();
    }

    @Test
    @DisplayName("A decision other than CHALLENGE starts no step-up and leaves the response as it was")
    void otherDecisionsDoNotStartIt() throws Exception {
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler(starter(Optional.of("/mfa/select-factor")));

        ResponseEntity<ZeroTrustErrorResponse> blocked = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.blocked("PaymentService.process"), request, response);
        ResponseEntity<ZeroTrustErrorResponse> review = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.pendingReview("PaymentService.process"), request, response);

        assertThat(starts).hasValue(0);
        assertThat(blocked.getBody().getMfaUrl()).isNull();
        assertThat(review.getBody().getMfaUrl()).isNull();
        String json = ContexaJsonMappers.mapper().writeValueAsString(blocked.getBody());
        assertThat(json).as("the answer keeps its former fields only").doesNotContain("mfaUrl");
    }

    @Test
    @DisplayName("Without a starter, or when the starter does not start or fails, the response is as before")
    void theAnswerStaysAsItWasWhenNothingStarts() {
        ZeroTrustAccessDeniedException challenge = ZeroTrustAccessDeniedException.challengeRequired("Payment");

        assertThat(new ZeroTrustExceptionHandler().handleZeroTrustDenied(challenge, request, response).getBody()
                .getMfaUrl()).as("no starter").isNull();
        assertThat(new ZeroTrustExceptionHandler(starter(Optional.empty()))
                .handleZeroTrustDenied(challenge, request, response).getBody().getMfaUrl())
                .as("a start already in progress").isNull();
        ResponseEntity<ZeroTrustErrorResponse> failed = new ZeroTrustExceptionHandler((req, res) -> {
            throw new IllegalStateException("flow store unavailable");
        }).handleZeroTrustDenied(challenge, request, response);
        assertThat(failed.getStatusCode().value()).isEqualTo(401);
        assertThat(failed.getBody().getMfaUrl()).as("a failing starter").isNull();
    }

    /**
     * An agent's request a CHALLENGE decided in it stopped is answered by the confirmation gate (the
     * accountable person is asked); the handler then writes nothing and starts no step-up. Other decisions and a
     * starter that does not answer keep the plain answer.
     */
    @Test
    @DisplayName("An agents challenge decided in the request is answered by its confirmation")
    void anAgentsChallengeDecidedInTheRequestIsAnsweredByItsConfirmation() {
        AtomicInteger answers = new AtomicInteger();
        ZeroTrustChallengeFlowStarter agentAware = new ZeroTrustChallengeFlowStarter() {
            @Override
            public Optional<String> start(HttpServletRequest req,
                                          HttpServletResponse res) {
                starts.incrementAndGet();
                return Optional.empty();
            }

            @Override
            public boolean answerAgentChallenge(HttpServletRequest req,
                                                HttpServletResponse res) {
                answers.incrementAndGet();
                return true;
            }
        };
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler(agentAware);

        assertThat(handler.handleZeroTrustDenied(ZeroTrustAccessDeniedException.challengeRequired("Export"), request,
                response)).isNull();
        assertThat(answers.get()).isEqualTo(1);
        assertThat(starts.get()).isZero();
        assertThat(handler.handleZeroTrustDenied(ZeroTrustAccessDeniedException.blocked("Export"), request, response)
                .getBody().getAction()).isEqualTo("BLOCK");
        assertThat(answers.get()).isEqualTo(1);
        assertThat(new ZeroTrustExceptionHandler(starter(Optional.empty())).handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.challengeRequired("Export"), request, response)).isNotNull();
    }

    /**
     * An application's own advice for AccessDeniedException once answered
     * Contexa's decisions with its own 403 because this advice came last. It handles Contexa's exceptions only, so it
     * goes first.
     */
    @Test
    @DisplayName("the advice goes before the application's own advice")
    void theAdviceGoesFirst() {
        assertThat(new ZeroTrustExceptionHandler()).isInstanceOf(Ordered.class);
        assertThat(new ZeroTrustExceptionHandler().getOrder())
                .isEqualTo(Ordered.HIGHEST_PRECEDENCE);
    }

    /**
     * A browser that met a decision made inside a protected method once got the error page 403 for every
     * decision. It goes to the screen of the decision, as the request filters send it.
     */
    @Test
    @DisplayName("a browser goes to the screen of the decision; an API client keeps the JSON answer")
    void aBrowserGoesToTheScreenOfTheDecision() {
        MockHttpServletRequest page = new MockHttpServletRequest("GET", "/app/orders");
        page.setContextPath("/app");
        page.addHeader("Accept", "text/html,application/xhtml+xml");
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler(starter(Optional.of("/contexa/step-up")));

        ResponseEntity<ZeroTrustErrorResponse> blocked = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.blocked("OrderService.list"), page, new MockHttpServletResponse());
        ResponseEntity<ZeroTrustErrorResponse> challenged = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.challengeRequired("OrderService.list"), page,
                new MockHttpServletResponse());
        ResponseEntity<ZeroTrustErrorResponse> escalated = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.pendingReview("OrderService.list"), page, new MockHttpServletResponse());

        assertThat(blocked.getStatusCode().value()).isEqualTo(302);
        assertThat(blocked.getHeaders().getLocation()).hasToString("/app/contexa/zero-trust/blocked");
        assertThat(challenged.getStatusCode().value()).isEqualTo(302);
        assertThat(challenged.getHeaders().getLocation())
                .hasToString("/app/contexa/zero-trust/challenge-required?mfaUrl=%2Fcontexa%2Fstep-up");
        assertThat(escalated.getStatusCode().value()).isEqualTo(302);
        assertThat(escalated.getHeaders().getLocation())
                .hasToString("/app/contexa/zero-trust/analysis-pending?returnUrl=%2Fapp%2Forders");

        MockHttpServletRequest api = new MockHttpServletRequest("GET", "/app/orders");
        api.setContextPath("/app");
        api.addHeader("Accept", "application/json");
        ResponseEntity<ZeroTrustErrorResponse> apiChallenge = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.challengeRequired("OrderService.list"), api,
                new MockHttpServletResponse());
        assertThat(apiChallenge.getStatusCode().value()).isEqualTo(401);
        assertThat(apiChallenge.getBody().getMfaUrl()).isEqualTo("/contexa/step-up");

        // A client that does not ask for HTML (curl, an SDK without an Accept header) keeps the status and the body.
        MockHttpServletRequest plain = new MockHttpServletRequest("GET", "/app/orders");
        plain.setContextPath("/app");
        ResponseEntity<ZeroTrustErrorResponse> plainBlock = handler.handleZeroTrustDenied(
                ZeroTrustAccessDeniedException.blocked("OrderService.list"), plain, new MockHttpServletResponse());
        assertThat(plainBlock.getStatusCode().value()).isEqualTo(403);
        assertThat(plainBlock.getBody().getCode()).isEqualTo("ZERO_TRUST_BLOCK");
    }
}
