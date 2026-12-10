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

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentConfirmationStore;
import io.contexa.contexacore.autonomous.agent.SignedAgentConfirmationAuthorizer;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@DisplayName("AgentConfirmationGate SHADOW non-blocking and store outage fail-safe contracts")
class AgentConfirmationGateShadowAndOutageTest {

    private static final Instant NOW = Instant.parse("2026-12-09T02:00:00Z");
    private static final ZeroTrustSubject AGENT = new ZeroTrustSubject(
            null, "alice", SubjectKind.DELEGATED_AGENT, "report-agent", null);

    @Test
    @DisplayName("Under SHADOW mode, stored CHALLENGE and call-limit exceedances do not block the agent request")
    void shadowModeNeverBlocksStoredChallengeOrCallLimit() throws Exception {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        InMemoryAgentConfirmationStore store = new InMemoryAgentConfirmationStore();
        AgentConfirmationService confirmations = new AgentConfirmationService(
                store,
                new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(Map.of(), null)),
                null,
                null,
                null,
                Duration.ofMinutes(15),
                clock);
        AuthResponseWriter writer = mock(AuthResponseWriter.class);
        AgentConfirmationGate gate = new AgentConfirmationGate(
                confirmations, new InMemoryZeroTrustActionRepository(), writer, 1024, null, clock);
        gate.setEnforcing(() -> false);

        AgentCallGuard callGuard = mock(AgentCallGuard.class);
        when(callGuard.admit(any(), any())).thenReturn(new AgentCallGuard.Admission(false, "agent", 1, 60, 10));
        gate.setCallGuard(callGuard);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/crm/bid/view");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedChain = new AtomicBoolean();
        FilterChain chain = (req, res) -> reachedChain.set(true);

        boolean went = gate.filter(request, response, chain, AGENT, ZeroTrustAction.CHALLENGE);

        assertThat(went).isTrue();
        assertThat(reachedChain.get()).isTrue();
        verify(writer, never()).writeErrorResponse(any(), anyInt(), anyString(), anyString(), anyString(), anyMap());
    }

    @Test
    @DisplayName("Under ENFORCE mode, confirmation store DB outage returns 429 ANALYSIS_BUSY instead of HTTP 500")
    void enforceModeTurnsConfirmationStoreFailureInto429InsteadOf500() throws Exception {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        AgentConfirmationService failingConfirmations = mock(AgentConfirmationService.class);
        when(failingConfirmations.consume(any(), any(), any()))
                .thenThrow(new IllegalStateException("Contexa database unavailable"));
        AuthResponseWriter writer = mock(AuthResponseWriter.class);
        AgentConfirmationGate gate = new AgentConfirmationGate(
                failingConfirmations, new InMemoryZeroTrustActionRepository(), writer, 1024, null, clock);
        gate.setEnforcing(() -> true);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/crm/bid/view");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedChain = new AtomicBoolean();
        FilterChain chain = (req, res) -> reachedChain.set(true);

        boolean went = gate.filter(request, response, chain, AGENT, ZeroTrustAction.CHALLENGE);

        assertThat(went).isFalse();
        assertThat(reachedChain.get()).isFalse();
        assertThat(response.getHeader("Retry-After")).isEqualTo("5");
        verify(writer).writeErrorResponse(eq(response), eq(429), eq(AgentConfirmationGate.ANALYSIS_BUSY),
                anyString(), eq("/crm/bid/view"), anyMap());
    }

    @Test
    @DisplayName("answerDecidedChallenge turns confirmation DB outage into 429 ANALYSIS_BUSY instead of throwing")
    void answerDecidedChallengeTurnsStoreFailureInto429InsteadOf500() throws Exception {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        AgentConfirmationService failingConfirmations = mock(AgentConfirmationService.class);
        when(failingConfirmations.request(any()))
                .thenThrow(new IllegalStateException("Contexa database unavailable"));
        AuthResponseWriter writer = mock(AuthResponseWriter.class);
        AgentConfirmationGate gate = new AgentConfirmationGate(
                failingConfirmations, new InMemoryZeroTrustActionRepository(), writer, 1024, null, clock);
        gate.setEnforcing(() -> true);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/crm/bid/export");
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = (req, res) -> {
            // Simulate a synchronous CHALLENGE decided inside the request calling answerDecidedChallenge.
            boolean answered = gate.answerDecidedChallenge((HttpServletRequest) req,
                    (HttpServletResponse) res, AGENT);
            assertThat(answered).isTrue();
        };

        boolean went = gate.filter(request, response, chain, AGENT, ZeroTrustAction.ALLOW);

        assertThat(went).isFalse();
        assertThat(response.getHeader("Retry-After")).isEqualTo("5");
        verify(writer).writeErrorResponse(eq(response), eq(429), eq(AgentConfirmationGate.ANALYSIS_BUSY),
                anyString(), eq("/crm/bid/export"), anyMap());
    }

    @Test
    @DisplayName("callGuard admit outage returns 429 ANALYSIS_BUSY and outcome outage does not fail a completed request")
    void callGuardOutageIsFailSafeWithoutHttp500() throws Exception {
        Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);
        AgentConfirmationService confirmations = new AgentConfirmationService(
                new InMemoryAgentConfirmationStore(),
                new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(Map.of(), null)),
                null, null, null, Duration.ofMinutes(15), clock);
        AuthResponseWriter writer = mock(AuthResponseWriter.class);
        AgentConfirmationGate gate = new AgentConfirmationGate(
                confirmations, new InMemoryZeroTrustActionRepository(), writer, 1024, null, clock);
        gate.setEnforcing(() -> true);

        AgentCallGuard failingAdmit = mock(AgentCallGuard.class);
        when(failingAdmit.admit(any(), any())).thenThrow(new IllegalStateException("Redis unavailable"));
        gate.setCallGuard(failingAdmit);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/crm/bid/view");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicBoolean reachedChain = new AtomicBoolean();
        boolean went = gate.filter(request, response, (req, res) -> reachedChain.set(true), AGENT, ZeroTrustAction.ALLOW);

        assertThat(went).isFalse();
        assertThat(reachedChain.get()).isFalse();
        assertThat(response.getHeader("Retry-After")).isEqualTo("5");
        verify(writer).writeErrorResponse(eq(response), eq(429), eq(AgentConfirmationGate.ANALYSIS_BUSY),
                anyString(), eq("/crm/bid/view"), anyMap());

        // Now verify outcome() failure does not propagate as 500 after chain succeeded.
        AgentCallGuard failingOutcome = mock(AgentCallGuard.class);
        when(failingOutcome.admit(any(), any())).thenReturn(new AgentCallGuard.Admission(true, "agent", 1, 60, 0));
        doThrow(new IllegalStateException("Redis unavailable"))
                .when(failingOutcome).outcome(any(), anyBoolean());
        gate.setCallGuard(failingOutcome);

        MockHttpServletRequest request2 = new MockHttpServletRequest("GET", "/crm/bid/view");
        MockHttpServletResponse response2 = new MockHttpServletResponse();
        boolean went2 = gate.filter(request2, response2, (req, res) -> {}, AGENT, ZeroTrustAction.ALLOW);
        assertThat(went2).isTrue();
    }
}
