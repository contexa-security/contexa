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

import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import static org.mockito.Mockito.never;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.infra.lock.DistributedLockService;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import org.mockito.ArgumentCaptor;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.GrantedAuthority;


@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class ZeroTrustChallengeFilterTest {

    @Mock
    private ChallengeMfaInitializer challengeMfaInitializer;
    @Mock
    private AuthResponseWriter responseWriter;
    @Mock
    private AuthUrlProvider authUrlProvider;
    @Mock
    private MfaSessionRepository sessionRepository;
    @Mock
    private MfaStateMachineIntegrator stateMachineIntegrator;
    @Mock
    private DistributedLockService lockService;
    @Mock
    private MfaFlowUrlRegistry mfaFlowUrlRegistry;
    @Mock
    private ZeroTrustActionRepository actionRepository;
    @Mock
    private HttpServletRequest request;
    @Mock
    private HttpServletResponse response;
    @Mock
    private FilterChain filterChain;
    @Mock
    private Authentication authentication;

    private ZeroTrustChallengeFilter filter;

    @BeforeEach
    void setUp() {
        filter = new ZeroTrustChallengeFilter(
                challengeMfaInitializer,
                responseWriter,
                authUrlProvider,
                sessionRepository,
                stateMachineIntegrator,
                lockService,
                mfaFlowUrlRegistry,
                actionRepository
        );

        when(request.getContextPath()).thenReturn("");
        when(authUrlProvider.getMfaPageUrls()).thenReturn(Set.of(
                "/mfa/select-factor", "/mfa/failure", "/mfa/success",
                "/mfa/ott/request-code", "/mfa/ott/challenge",
                "/mfa/passkey/challenge", "/mfa/recovery/challenge"
        ));
        when(mfaFlowUrlRegistry.getAllMfaPageUrls()).thenReturn(Set.of());
    }

    @Test
    @DisplayName("An anonymous visitor is nobody's user and passes without a decision lookup")
    void anAnonymousVisitorIsNobodysUserAndPassesWithoutADecisionLookup() throws Exception {
        SecurityContextHolder.getContext().setAuthentication(
                new AnonymousAuthenticationToken("key", "anonymousUser", AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
        when(request.getRequestURI()).thenReturn("/h/public/data");

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verifyNoInteractions(actionRepository);
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("The MFA API paths skip the challenge filter")
    void mfa() throws Exception {
        when(authUrlProvider.getAllMfaRelatedUrls()).thenReturn(Set.of("/contexa/api/mfa/config"));
        when(request.getRequestURI()).thenReturn("/contexa/api/mfa/config");

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("The zero trust notice paths skip the challenge filter")
    void zero() throws Exception {
        when(request.getRequestURI()).thenReturn("/contexa/zero-trust/blocked");

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("A request passes as it is when the current action is not CHALLENGE")
    void pass() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(authentication.isAuthenticated()).thenReturn(true);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.ALLOW);
        setUpAuthentication();

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    /**
     * Under SHADOW a CHALLENGE stored earlier is not enforced; no step-up starts
     * and the request goes on.
     */
    @Test
    @DisplayName("With enforcement off (SHADOW) a request passes even under a stored CHALLENGE")
    void shadow() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(authentication.isAuthenticated()).thenReturn(true);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        setUpAuthentication();
        filter.setEnforcing(() -> false);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verifyNoInteractions(challengeMfaInitializer);
    }

    @Test
    @DisplayName("An unauthenticated request passes as it is")
    void anon() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        // No authentication in SecurityContext

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("Without the lock of the challenge initialisation the answer is 503")
    @SuppressWarnings("unchecked")
    void lock() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(false);

        filter.doFilter(request, response, filterChain);


        verify(response).setHeader("Retry-After", "3");
        verify(responseWriter).writeErrorResponse(
                eq(response),
                eq(HttpServletResponse.SC_SERVICE_UNAVAILABLE),
                eq("MFA_BUSY_RETRY"),
                eq("MFA challenge is already being initialized. Retry shortly."),
                eq("/dashboard"),
                any()
        );
        verify(filterChain, never()).doFilter(any(), any());
    }

    /** With Redis away, a user under a CHALLENGE stays stopped and is told to retry, not given a server error. */
    @Test
    @DisplayName("a lock Redis cannot give answers as a lock someone holds")
    void aLockRedisCannotGive() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any()))
                .thenThrow(new DistributedLockService.LockAcquisitionException("Redis is unavailable"));

        filter.doFilter(request, response, filterChain);

        verify(responseWriter).writeErrorResponse(eq(response), eq(HttpServletResponse.SC_SERVICE_UNAVAILABLE),
                eq("MFA_BUSY_RETRY"), any(), eq("/dashboard"), any());
        verify(filterChain, never()).doFilter(any(), any());
    }

    @Test
    @DisplayName("Without an existing challenge session a new MFA challenge flow is initialised")
    @SuppressWarnings("unchecked")
    void init() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(request.getHeader("Accept")).thenReturn("text/html");
        setUpChallengeAuthentication();

        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(true);

        FactorContext factorContext = mock(FactorContext.class);
        when(factorContext.getCurrentState()).thenReturn(
                MfaState.AWAITING_FACTOR_SELECTION);
        when(factorContext.getMfaSessionId()).thenReturn("session-123");
        when(challengeMfaInitializer.initializeChallengeFlow(any(), any(), any()))
                .thenReturn(factorContext);
        when(authUrlProvider.getMfaSelectFactor()).thenReturn("/mfa/select-factor");

        filter.doFilter(request, response, filterChain);

        verify(challengeMfaInitializer).initializeChallengeFlow(any(), any(), any());
    }

    @Test
    @DisplayName("The distributed lock is always released, even when the challenge initialisation throws")
    @SuppressWarnings("unchecked")
    void unl() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        setUpChallengeAuthentication();

        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(true);

        when(challengeMfaInitializer.initializeChallengeFlow(any(), any(), any()))
                .thenThrow(new RuntimeException("Test error"));

        filter.doFilter(request, response, filterChain);

        verify(lockService).unlock(anyString(), anyString());
    }

    @Test
    @DisplayName("In the MFA success state (MFA_SUCCESSFUL) the session is cleaned up")
    void successPass() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        setUpChallengeAuthentication();

        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(sessionRepository.getSessionId(request)).thenReturn("session-123");
        when(sessionRepository.existsSession("session-123")).thenReturn(true);
        FactorContext factorContext = mock(FactorContext.class);
        when(factorContext.getCurrentState()).thenReturn(MfaState.MFA_SUCCESSFUL);
        when(factorContext.getBooleanAttribute("challengeInitiated")).thenReturn(true);
        when(stateMachineIntegrator.loadFactorContext("session-123")).thenReturn(factorContext);

        filter.doFilter(request, response, filterChain);

        verify(stateMachineIntegrator).cleanupSession(request, response);
    }

    @Test
    @DisplayName("An HTML request with a session in progress is redirected to the MFA page of the current state")
    void existingSessionRedirect() throws Exception {
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(request.getHeader("Accept")).thenReturn("text/html");
        setUpChallengeAuthentication();

        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(sessionRepository.getSessionId(request)).thenReturn("session-123");
        when(sessionRepository.existsSession("session-123")).thenReturn(true);
        FactorContext factorContext = mock(FactorContext.class);
        when(factorContext.getCurrentState()).thenReturn(MfaState.AWAITING_FACTOR_CHALLENGE_INITIATION);
        when(factorContext.getBooleanAttribute("challengeInitiated")).thenReturn(true);
        when(stateMachineIntegrator.loadFactorContext("session-123")).thenReturn(factorContext);
        when(authUrlProvider.getMfaSelectFactor()).thenReturn("/mfa/select-factor");

        filter.doFilter(request, response, filterChain);

        verify(response).sendRedirect(contains("/contexa/zero-trust/challenge-required"));
        verify(filterChain, never()).doFilter(any(), any());
    }

    @Test
    @DisplayName("A CHALLENGE decided in the request (a synchronous decision) starts a new MFA challenge flow and returns the MFA page when no procedure is in progress")
    void startsTheFlowForADecisionMadeInTheRequest() throws Exception {
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(true);
        FactorContext factorContext = mock(FactorContext.class);
        when(factorContext.getCurrentState()).thenReturn(MfaState.AWAITING_FACTOR_SELECTION);
        when(challengeMfaInitializer.initializeChallengeFlow(request, response, authentication))
                .thenReturn(factorContext);
        when(authUrlProvider.getMfaSelectFactor()).thenReturn("/mfa/select-factor");

        Optional<String> mfaUrl = filter.start(request, response);

        assertThat(mfaUrl).contains("/mfa/select-factor");
        verify(challengeMfaInitializer).initializeChallengeFlow(request, response, authentication);
        verify(lockService).unlock(eq("mfa:challenge:init:testUser"), anyString());
        verify(responseWriter, never()).writeErrorResponse(any(), anyInt(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("With a challenge procedure already started, no new one starts and the MFA page of that procedure is returned")
    void reusesAFlowAlreadyStarted() throws Exception {
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn("mfa-session-1");
        when(sessionRepository.existsSession("mfa-session-1")).thenReturn(true);
        FactorContext started = mock(FactorContext.class);
        when(started.getBooleanAttribute("challengeInitiated")).thenReturn(true);
        when(started.getCurrentState()).thenReturn(MfaState.FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION);
        when(started.getCurrentProcessingFactor()).thenReturn(AuthType.MFA_OTT);
        when(stateMachineIntegrator.loadFactorContext("mfa-session-1")).thenReturn(started);
        when(authUrlProvider.getOttRequestCodeUi()).thenReturn("/mfa/ott/request-code");

        Optional<String> mfaUrl = filter.start(request, response);

        assertThat(mfaUrl).contains("/mfa/ott/request-code");
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        verify(lockService, never()).tryLock(anyString(), anyString(), any());
    }

    @Test
    @DisplayName("Nothing starts while another request is starting the procedure or when the request is not authenticated")
    void startsNothingWhenBusyOrAnonymous() throws Exception {
        assertThat(filter.start(request, response)).as("no authenticated user").isEmpty();

        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(false);

        assertThat(filter.start(request, response)).as("another request is starting it").isEmpty();
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
    }

    private void setUpAuthentication() {
        when(authentication.getName()).thenReturn("testUser");
        SecurityContextImpl securityContext = new SecurityContextImpl();
        securityContext.setAuthentication(authentication);
        SecurityContextHolder.setContext(securityContext);
    }

    @Test
    @DisplayName("Without an MFA flow a page request goes to the notice, which says so and offers the sign-out")
    void challengeWithoutMfaFlowSendsAPageToTheNotice() throws Exception {
        filter.setChallengeProcedureAvailable(false);
        when(request.getRequestURI()).thenReturn("/reports");
        when(request.getContextPath()).thenReturn("/app");
        when(request.getHeader("Accept")).thenReturn("text/html");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(response).sendRedirect("/app/contexa/zero-trust/challenge-required?stepUp=none");
        verify(responseWriter, never()).writeErrorResponse(any(), anyInt(), anyString(), anyString(), any(), any());
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        verify(filterChain, never()).doFilter(request, response);
    }

    @Test
    @DisplayName("Without an MFA flow a CHALLENGE is refused with 401 and no procedure is opened")
    void challengeWithoutMfaFlowIsRefused() throws Exception {
        filter.setChallengeProcedureAvailable(false);
        when(request.getRequestURI()).thenReturn("/api/reports/export");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
        verify(responseWriter).writeErrorResponse(eq(response), eq(401), eq("ZERO_TRUST_CHALLENGE"),
                anyString(), any(), body.capture());
        assertThat(body.getValue()).containsEntry("error", "ZERO_TRUST_CHALLENGE")
                .containsEntry("code", "ZERO_TRUST_CHALLENGE");
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        verify(filterChain, never()).doFilter(request, response);
        assertThat(filter.start(request, response)).isEmpty();
    }

    /**
     * Mode SANDBOX: the application signs its users in itself, so a CHALLENGE starts no Contexa MFA flow
     * (no flow state, no session) and a browser goes to the notice that leads to the verification-only step-up.
     */
    @Test
    @DisplayName("Contexa's step-up pages are not held by a CHALLENGE")
    void stepUpPathPasses() throws Exception {
        when(request.getRequestURI()).thenReturn("/contexa/step-up/passkey/options");

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verifyNoInteractions(actionRepository);
    }

    /** These prefixes let a signed-in user under a CHALLENGE through to the application's own paths of the same name. */
    @Test
    @DisplayName("an application's path that only looks like Contexa's sign-in meets the decision, in either mode")
    void applicationPathsMeetTheDecision() {
        for (String path : List.of("/api/mfa/transfer", "/webauthn/devices", "/mfa/challenge/1", "/login/webauthn-help")) {
            when(request.getRequestURI()).thenReturn(path);
            assertThat(filter.shouldNotFilter(request)).as("FULL, %s", path).isFalse();
        }

        filter.setSandboxStepUp((req, auth, key) -> false);

        for (String path : List.of("/api/mfa/transfer", "/webauthn/devices", "/mfa/challenge/1", "/login/webauthn-help")) {
            when(request.getRequestURI()).thenReturn(path);
            assertThat(filter.shouldNotFilter(request)).as("SANDBOX, %s", path).isFalse();
        }
        for (String path : List.of("/contexa/step-up/passkey/options", "/contexa/zero-trust/blocked", "/logout")) {
            when(request.getRequestURI()).thenReturn(path);
            assertThat(filter.shouldNotFilter(request)).as("SANDBOX, %s", path).isTrue();
        }
    }

    /** A path that only starts like one of Contexa's is the application's, and the decision reaches it. */
    @ParameterizedTest
    @DisplayName("An application path that only starts like Contexa's meets the challenge")
    @ValueSource(strings = {"/logout-report", "/logoutreport", "/logout/report", "/contexa/zero-trust-export",
            "/contexa/step-up-history", "/contexa/api/agent-confirmations-export", "/.well-known/customer-export",
            "/contexa/admin/api/mfa-audit"})
    void anApplicationPathThatOnlyStartsLikeContexasMeetsTheChallenge(String path) {
        when(request.getRequestURI()).thenReturn(path);

        assertThat(filter.shouldNotFilter(request)).isFalse();
    }

    /** What the container resolves to another path never counts as Contexa's, whatever it starts with. */
    @ParameterizedTest
    @DisplayName("A way out of Contexa's paths meets the challenge")
    @ValueSource(strings = {"/logout;x=1", "/logout/..;/owners/1", "/logout/%2e%2e/owners/1",
            "/contexa/zero-trust/..;/..;/owners/1", "/contexa/step-up/../../owners/1",
            "/contexa/api/agent-confirmations/..;/..;/..;/owners/1", "/contexa/admin/api/mfa/..;/..;/..;/..;/owners/1",
            "/.well-known/webauthn/..;/..;/owners/1", "/mfa/select-factor/..;/..;/owners/1",
            "/mfa/select-factor/%2e%2e/%2e%2e/owners/1", "/login/webauthn/..;/..;/owners/1"})
    void aWayOutOfContexasPathsMeetsTheChallenge(String path) {
        when(authUrlProvider.getAllMfaRelatedUrls()).thenReturn(Set.of("/mfa/select-factor"));
        when(authUrlProvider.getSinglePasskeyLoginPage()).thenReturn("/login/webauthn");
        when(request.getRequestURI()).thenReturn(path);

        assertThat(filter.shouldNotFilter(request)).isFalse();
    }

    @ParameterizedTest
    @DisplayName("Contexa's own paths stay out of the challenge")
    @ValueSource(strings = {"/logout", "/logout/", "/contexa/zero-trust", "/contexa/zero-trust/blocked", "/contexa/step-up",
            "/contexa/step-up/passkey/options", "/contexa/api/agent-confirmations", "/contexa/api/agent-confirmations/c-1",
            "/contexa/admin/api/mfa/config", "/.well-known/authzen-configuration", "/.well-known/webauthn",
            "/mfa/select-factor", "/webauthn/register", "/webauthn/register/credential-id", "/contexa/api/mfa/config",
            "/api/mfa/login", "/login/webauthn", "/login/webauthn.js"})
    void contexasOwnPathsStayOutOfTheChallenge(String path) {
        when(authUrlProvider.getAllMfaRelatedUrls()).thenReturn(
                Set.of("/mfa/select-factor", "/webauthn/register", "/contexa/api/mfa/config"));
        when(authUrlProvider.getPrimaryRestLoginProcessing()).thenReturn("/api/mfa/login");
        when(authUrlProvider.getSinglePasskeyLoginPage()).thenReturn("/login/webauthn");
        when(authUrlProvider.getSinglePasskeyLoginProcessing()).thenReturn("/login/webauthn");
        when(request.getRequestURI()).thenReturn(path);

        assertThat(filter.shouldNotFilter(request)).isTrue();
    }

    /** A flow with a URL prefix runs its sign-in under the prefix: the registry names those paths. */
    @Test
    @DisplayName("the sign-in of a flow with a URL prefix is Contexa's, the application's path beside it is not")
    void theSignInOfAPrefixedFlow() {
        when(mfaFlowUrlRegistry.getAllMfaRelatedUrls()).thenReturn(Set.of("/agent/mfa/select-factor"));

        when(request.getRequestURI()).thenReturn("/agent/mfa/select-factor");
        assertThat(filter.shouldNotFilter(request)).isTrue();

        when(request.getRequestURI()).thenReturn("/agent/mfa/select-factor-audit");
        assertThat(filter.shouldNotFilter(request)).isFalse();
    }

    @Test
    @DisplayName("SANDBOX: a browser goes to the notice of Contexa's step-up and no MFA flow starts")
    void sandboxBrowserGoesToTheStepUpNotice() throws Exception {
        filter.setSandboxStepUp((req, auth, key) -> false);
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(request.getHeader("Accept")).thenReturn("text/html");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(response).sendRedirect("/contexa/zero-trust/challenge-required?mfaUrl=%2Fcontexa%2Fstep-up");
        verify(filterChain, never()).doFilter(request, response);
        verifyNoInteractions(challengeMfaInitializer, sessionRepository, lockService);
    }

    @Test
    @DisplayName("SANDBOX: an API client gets 401 with the notice and the step-up, as under FULL")
    void sandboxApiClientGets401WithTheStepUp() throws Exception {
        filter.setSandboxStepUp((req, auth, key) -> false);
        when(request.getRequestURI()).thenReturn("/api/reports/export");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
        verify(responseWriter).writeErrorResponse(eq(response), eq(401), eq("MFA_CHALLENGE_REQUIRED"),
                anyString(), any(), body.capture());
        assertThat(body.getValue()).containsEntry("mfaUrl", "/contexa/step-up")
                .containsEntry("challengeNoticeUrl",
                        "/contexa/zero-trust/challenge-required?mfaUrl=%2Fcontexa%2Fstep-up")
                .containsEntry("error", "MFA_CHALLENGE_REQUIRED")
                .containsEntry("code", "ZERO_TRUST_CHALLENGE");
        verifyNoInteractions(challengeMfaInitializer, sessionRepository, lockService);
    }

    @Test
    @DisplayName("An API client of the MFA flow gets 401 with error and code, as a synchronous decision answers")
    void anApiClientOfTheMfaFlowGetsBothNames() throws Exception {
        when(request.getRequestURI()).thenReturn("/api/reports/export");
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(true);
        FactorContext factorContext = mock(FactorContext.class);
        when(factorContext.getCurrentState()).thenReturn(MfaState.AWAITING_FACTOR_SELECTION);
        when(factorContext.getMfaSessionId()).thenReturn("session-123");
        when(challengeMfaInitializer.initializeChallengeFlow(any(), any(), any())).thenReturn(factorContext);
        when(authUrlProvider.getMfaSelectFactor()).thenReturn("/mfa/select-factor");

        filter.doFilter(request, response, filterChain);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
        verify(responseWriter).writeErrorResponse(eq(response), eq(401), eq("MFA_CHALLENGE_REQUIRED"),
                anyString(), any(), body.capture());
        assertThat(body.getValue()).containsEntry("error", "MFA_CHALLENGE_REQUIRED")
                .containsEntry("code", "ZERO_TRUST_CHALLENGE");
    }

    @Test
    @DisplayName("SANDBOX: the application's own re-authentication after the CHALLENGE lets the request on")
    void sandboxReauthenticationResolvesTheChallenge() throws Exception {
        filter.setSandboxStepUp((req, auth, key) -> "testUser".equals(key));
        when(request.getRequestURI()).thenReturn("/dashboard");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    @DisplayName("SANDBOX: a CHALLENGE decided in the request is answered with the step-up, without a flow")
    void sandboxStartAnswersWithTheStepUp() {
        filter.setSandboxStepUp((req, auth, key) -> false);
        setUpChallengeAuthentication();

        assertThat(filter.start(request, response)).contains("/contexa/step-up");
        verifyNoInteractions(challengeMfaInitializer, sessionRepository, lockService);
    }

    @Test
    @DisplayName("Logout is never held by a CHALLENGE")
    void logoutPasses() throws Exception {
        when(request.getRequestURI()).thenReturn("/logout");

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
    }

    @Test
    @DisplayName("a request the CHALLENGE in force stops is kept in its session")
    void aRequestStoppedByTheChallengeIsKeptInItsSession() throws Exception {
        UnanalysedRequestRecorder unanalysed = mock(UnanalysedRequestRecorder.class);
        filter.setUnanalysedRequestRecorder(unanalysed);
        filter.setChallengeProcedureAvailable(false);
        when(request.getRequestURI()).thenReturn("/api/customers/CUS-0012");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(unanalysed).recordRequest(authentication, ZeroTrustAction.CHALLENGE);
        verify(filterChain, never()).doFilter(request, response);
    }

    @Test
    @DisplayName("a request stopped while the step-up is being opened is kept in its session too")
    void aRequestStoppedWhileTheStepUpOpensIsKeptInItsSession() throws Exception {
        UnanalysedRequestRecorder unanalysed = mock(UnanalysedRequestRecorder.class);
        filter.setUnanalysedRequestRecorder(unanalysed);
        when(request.getRequestURI()).thenReturn("/api/customers/CUS-0012");
        setUpChallengeAuthentication();
        when(sessionRepository.getSessionId(request)).thenReturn(null);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(lockService.tryLock(anyString(), anyString(), any())).thenReturn(false);

        filter.doFilter(request, response, filterChain);

        verify(unanalysed).recordRequest(authentication, ZeroTrustAction.CHALLENGE);
        verify(filterChain, never()).doFilter(any(), any());
    }

    @Test
    @DisplayName("a request the filter lets through is not recorded by it")
    void aRequestLetThroughIsNotRecordedByTheFilter() throws Exception {
        UnanalysedRequestRecorder unanalysed = mock(UnanalysedRequestRecorder.class);
        filter.setUnanalysedRequestRecorder(unanalysed);
        when(request.getRequestURI()).thenReturn("/dashboard");
        when(authentication.isAuthenticated()).thenReturn(true);
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.ALLOW);
        setUpAuthentication();

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verify(unanalysed, never()).recordRequest(any(), any());
    }

    @Test
    @DisplayName("An agent under CHALLENGE is not sent into the people's MFA flow")
    void anAgentUnderChallengeWaitsForItsAccountablePartyInsteadOfMfa() throws Exception {
        when(request.getRequestURI()).thenReturn("/api/reports");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(agentStamp());

        filter.doFilter(request, response, filterChain);

        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        verify(filterChain, never()).doFilter(any(), any());
        verify(responseWriter).writeErrorResponse(eq(response), eq(HttpServletResponse.SC_FORBIDDEN),
                eq(ZeroTrustChallengeFilter.AGENT_CONFIRMATION_REQUIRED), anyString(), eq("/api/reports"), any());
    }

    @Test
    @DisplayName("An agent acting for the user waits on its own CHALLENGE, not the user's")
    void anAgentActingForTheUserReadsItsOwnChallenge() throws Exception {
        when(request.getRequestURI()).thenReturn("/api/reports");
        setUpChallengeAuthentication();
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(
                new DelegationStamp("testUser", "report-agent", true, null, null, null, List.of(), List.of(),
                        null, null, null, null, Map.of()));
        when(actionRepository.getCurrentAction(eq("testUser::agent::report-agent"), any()))
                .thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(actionRepository, never()).getCurrentAction(eq("testUser"), any());
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        verify(responseWriter).writeErrorResponse(eq(response), eq(HttpServletResponse.SC_FORBIDDEN),
                eq(ZeroTrustChallengeFilter.AGENT_CONFIRMATION_REQUIRED), anyString(), eq("/api/reports"), any());
    }

    @Test
    @DisplayName("A CHALLENGE decided in an agent's request starts no MFA flow")
    void aChallengeDecidedInAnAgentsRequestStartsNoMfaFlow() throws Exception {
        setUpChallengeAuthentication();
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(agentStamp());

        assertThat(filter.start(request, response)).isEmpty();
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
    }

    @Test
    @DisplayName("With the confirmation gate an agent's request goes to the gate, a person's does not")
    void anAgentsRequestMeetsTheConfirmationGateAndAPersonsTheMfaFlow() throws Exception {
        AgentConfirmationGate gate = mock(AgentConfirmationGate.class);
        when(gate.filter(any(), any(), any(), any(), any())).thenReturn(false);
        filter.setAgentConfirmationGate(gate);
        UnanalysedRequestRecorder unanalysed = mock(UnanalysedRequestRecorder.class);
        filter.setUnanalysedRequestRecorder(unanalysed);
        when(request.getRequestURI()).thenReturn("/api/reports");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(agentStamp());

        filter.doFilter(request, response, filterChain);

        verify(gate).filter(eq(request), eq(response), eq(filterChain), any(), eq(ZeroTrustAction.CHALLENGE));
        verify(challengeMfaInitializer, never()).initializeChallengeFlow(any(), any(), any());
        // The request the gate stopped under the CHALLENGE is kept in the session as one the filter stopped.
        verify(unanalysed).recordRequest(any(), eq(ZeroTrustAction.CHALLENGE));

        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(null);
        filter.doFilter(request, response, filterChain);
        verify(gate).filter(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("The agent's subject carries the request's tenant, as the decision's subject does")
    void theAgentsSubjectCarriesTheRequestsTenant() throws Exception {
        AgentConfirmationGate gate = mock(AgentConfirmationGate.class);
        when(gate.filter(any(), any(), any(), any(), any())).thenReturn(true);
        filter.setAgentConfirmationGate(gate);
        when(request.getRequestURI()).thenReturn("/api/reports");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(any(), any())).thenReturn(ZeroTrustAction.ALLOW);
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(agentStamp());
        when(request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP)).thenReturn(new AuthenticationStamp(
                "testUser", null, null, true, null, null, null, null, null, null, List.of(),
                Map.of("tenantId", "tenant-a")));

        filter.doFilter(request, response, filterChain);

        ArgumentCaptor<ZeroTrustSubject> subject = ArgumentCaptor.forClass(ZeroTrustSubject.class);
        verify(gate).filter(eq(request), eq(response), eq(filterChain), subject.capture(), eq(ZeroTrustAction.ALLOW));
        assertThat(subject.getValue().tenantId()).isEqualTo("tenant-a");
        assertThat(subject.getValue().agentId()).isEqualTo("report-bot");
    }

    @Test
    @DisplayName("A CHALLENGE decided in an agent's request is answered by the gate, a person's is not")
    void aChallengeDecidedInAnAgentsRequestIsAnsweredByTheGate() throws Exception {
        AgentConfirmationGate gate = mock(AgentConfirmationGate.class);
        when(gate.answerDecidedChallenge(any(), any(), any())).thenReturn(true);
        filter.setAgentConfirmationGate(gate);
        setUpChallengeAuthentication();
        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(agentStamp());

        assertThat(filter.answerAgentChallenge(request, response)).isTrue();
        ArgumentCaptor<ZeroTrustSubject> subject = ArgumentCaptor.forClass(ZeroTrustSubject.class);
        verify(gate).answerDecidedChallenge(eq(request), eq(response), subject.capture());
        assertThat(subject.getValue().agentId()).isEqualTo("report-bot");

        when(request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).thenReturn(null);
        assertThat(filter.answerAgentChallenge(request, response)).isFalse();
        verify(gate).answerDecidedChallenge(any(), any(), any());
    }

    @Test
    @DisplayName("The agent polls its confirmation without meeting its own CHALLENGE")
    void theConfirmationStatusIsNotHeldByTheChallenge() {
        when(request.getRequestURI()).thenReturn("/contexa/api/agent-confirmations/c-1");
        when(request.getContextPath()).thenReturn("");

        assertThat(filter.shouldNotFilter(request)).isTrue();
    }

    @Test
    @DisplayName("the notice of a CHALLENGE loads its own scripts and styles without meeting the CHALLENGE")
    void theScreensOwnFilesAreNotHeldByTheChallenge() {
        when(request.getContextPath()).thenReturn("");
        when(request.getRequestURI()).thenReturn("/contexa/css/main.css");
        assertThat(filter.shouldNotFilter(request)).isTrue();
        when(request.getRequestURI()).thenReturn("/contexa/js/toast.js");
        assertThat(filter.shouldNotFilter(request)).isTrue();
        when(request.getRequestURI()).thenReturn("/contexa/admin/dashboard");
        assertThat(filter.shouldNotFilter(request)).isFalse();
    }

    @Test
    @DisplayName("A non-human SERVICE_CLIENT under CHALLENGE gets 403 SERVICE_VERIFICATION_REQUIRED instead of human step-up")
    void serviceClientUnderChallengeGetsDedicated403InsteadOfHumanStepUp() throws Exception {
        filter.setSandboxStepUp((req, auth, key) -> false);
        when(request.getRequestURI()).thenReturn("/hr/employee-master/search");
        when(request.getHeader("Accept")).thenReturn("*/*");
        setUpChallengeAuthentication();
        when(authentication.getName()).thenReturn("SVC_ERP_SYNC");
        when(actionRepository.getCurrentAction(eq("SVC_ERP_SYNC"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP)).thenReturn(
                new AuthenticationStamp("SVC_ERP_SYNC", "SVC_ERP_SYNC", "SERVICE_CLIENT", true,
                        "CLIENT_CREDENTIALS", "HOST_RESOLVER", null, false, null, null, List.of(), Map.of()));

        filter.doFilter(request, response, filterChain);

        verify(response).setHeader("Retry-After", "60");
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> body = ArgumentCaptor.forClass(Map.class);
        verify(responseWriter).writeErrorResponse(eq(response), eq(HttpServletResponse.SC_FORBIDDEN),
                eq(ZeroTrustChallengeFilter.SERVICE_VERIFICATION_REQUIRED), anyString(), eq("/hr/employee-master/search"),
                body.capture());
        assertThat(body.getValue())
                .containsEntry("error", ZeroTrustChallengeFilter.SERVICE_VERIFICATION_REQUIRED)
                .containsEntry("subjectKind", "SERVICE_CLIENT")
                .doesNotContainKey("mfaUrl");
        verify(response, never()).sendRedirect(anyString());
        assertThat(filter.start(request, response)).isEmpty();
    }

    @Test
    @DisplayName("Non-browser clients (Accept: */* or absent) on non-/api/ paths receive JSON 401 instead of 302 HTML redirect")
    void nonBrowserClientAcceptWildcardGetsJson401NotHtmlRedirect() throws Exception {
        filter.setSandboxStepUp((req, auth, key) -> false);
        when(request.getRequestURI()).thenReturn("/plm/drawing/view");
        when(request.getHeader("Accept")).thenReturn("*/*");
        setUpChallengeAuthentication();
        when(actionRepository.getCurrentAction(eq("testUser"), any())).thenReturn(ZeroTrustAction.CHALLENGE);

        filter.doFilter(request, response, filterChain);

        verify(response, never()).sendRedirect(anyString());
        verify(responseWriter).writeErrorResponse(eq(response), eq(HttpServletResponse.SC_UNAUTHORIZED),
                eq("MFA_CHALLENGE_REQUIRED"), anyString(), eq("/plm/drawing/view"), any());
    }

    @Test
    @DisplayName("Under non-enforcing mode (SHADOW/OBSERVE/DISABLED), non-agent requests skip the decision-store lookup")
    void nonEnforcingNonAgentSkipsDecisionStoreLookup() throws Exception {
        filter.setEnforcing(() -> false);
        when(request.getRequestURI()).thenReturn("/api/owners");
        setUpAuthentication();

        filter.doFilter(request, response, filterChain);

        verify(filterChain).doFilter(request, response);
        verifyNoInteractions(actionRepository);
    }

    private static DelegationStamp agentStamp() {
        return new DelegationStamp("report-bot", "report-bot", false, null, null, null, List.of(), List.of(),
                null, null, null, null, Map.of());
    }

    private void setUpChallengeAuthentication() {
        when(authentication.isAuthenticated()).thenReturn(true);
        List<? extends GrantedAuthority> authorities = List.of(
                new SimpleGrantedAuthority(ZeroTrustAction.CHALLENGE.getGrantedAuthority())
        );
        doReturn(authorities).when(authentication).getAuthorities();
        setUpAuthentication();
    }
}
