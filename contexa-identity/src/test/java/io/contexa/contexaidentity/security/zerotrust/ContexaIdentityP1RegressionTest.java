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

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.security.session.SessionIdResolver;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.DeviceAwareOAuth2AuthorizationService;
import io.contexa.contexaidentity.security.core.bootstrap.configurer.GlobalConfigurer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.filter.BaseAuthenticationFilter;
import io.contexa.contexaidentity.security.handler.logout.OAuth2LogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.ExchangedTokensOfASignOut;
import io.contexa.contexaidentity.security.handler.logout.SessionLogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.ZeroTrustLogoutStrategy;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import io.contexa.contexaidentity.security.statemachine.config.StateMachineProperties;
import io.contexa.contexaidentity.security.statemachine.core.persist.InMemoryStateMachinePersist;
import io.contexa.contexaidentity.security.statemachine.core.service.MfaStateMachineServiceImpl;
import io.contexa.contexaidentity.security.statemachine.core.service.StandaloneMfaStateMachineServiceImpl;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.zerotrust.stepup.InMemoryStepUpOptionsStore;
import io.contexa.contexaidentity.security.zerotrust.stepup.RedisStepUpOptionsStore;
import io.contexa.contexaidentity.security.zerotrust.stepup.SandboxStepUpService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.redisson.api.RKeys;
import org.redisson.api.RSet;
import org.redisson.api.RedissonClient;
import org.redisson.client.codec.StringCodec;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.statemachine.config.StateMachineFactory;
import org.springframework.statemachine.persist.StateMachinePersister;

import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Regression tests for confirmed P1 defects A-06 through A-17.
 */
class ContexaIdentityP1RegressionTest {

    @Test
    @DisplayName("A-06: GlobalConfigurer propagates exceptions instead of failing open")
    void globalConfigurerPropagatesExceptions() {
        GlobalConfigurer configurer = new GlobalConfigurer();
        PlatformConfig config = mock(PlatformConfig.class);
        when(config.getGlobalCustomizer()).thenReturn(http -> {
            throw new IllegalStateException("broken authorization DSL");
        });
        AuthenticationFlowConfig flow = mock(AuthenticationFlowConfig.class);
        when(flow.getTypeName()).thenReturn("form");
        FlowContext fc = new FlowContext(flow, mock(HttpSecurity.class), mock(PlatformContext.class), config);

        assertThatThrownBy(() -> configurer.configure(fc))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("broken authorization DSL");
    }

    @Test
    @DisplayName("A-07: SandboxStepUp.stepUpUrl routes console sessions to CONSOLE_STEP_UP_PATH")
    void sandboxStepUpUrlRoutesConsoleToConsolePath() {
        SandboxStepUp stepUp = (req, auth, key) -> false;

        MockHttpServletRequest appReq = new MockHttpServletRequest("GET", "/orders");
        appReq.setContextPath("/app");
        assertThat(stepUp.stepUpUrl(appReq)).isEqualTo("/app" + SandboxStepUp.STEP_UP_PATH);

        MockHttpServletRequest consoleReq = new MockHttpServletRequest("GET", "/contexa/admin/dashboard");
        consoleReq.setContextPath("/app");
        ConsoleSession.mark(consoleReq);
        assertThat(stepUp.stepUpUrl(consoleReq)).isEqualTo("/app" + SandboxStepUp.CONSOLE_STEP_UP_PATH);
    }

    @Test
    @DisplayName("A-08: SessionLogoutStrategy preserves host HttpSession on console logout")
    void sessionLogoutPreservesHostSessionForConsole() {
        AuthContextProperties props = new AuthContextProperties();
        props.setStateType(StateType.SESSION);
        SessionLogoutStrategy strategy = new SessionLogoutStrategy(null, props);

        MockHttpServletRequest req = new MockHttpServletRequest("POST", ContexaAdminRealm.LOGOUT_URL);
        MockHttpSession session = new MockHttpSession();
        session.setAttribute("HOST_ATTR", "keep-me");
        session.setAttribute(ContexaAdminRealm.CONTEXT_KEY, "admin-ctx");
        session.setAttribute(ContexaAdminRealm.CSRF_KEY, "admin-csrf");
        session.setAttribute(ContexaAdminRealm.SAVED_REQUEST_KEY, "admin-saved");
        req.setSession(session);
        ConsoleSession.mark(req);

        strategy.execute(req, new MockHttpServletResponse(), new TestingAuthenticationToken("admin", null, "ROLE_ADMIN"));

        assertThat(session.isInvalid()).isFalse();
        assertThat(session.getAttribute("HOST_ATTR")).isEqualTo("keep-me");
        assertThat(session.getAttribute(ContexaAdminRealm.CONTEXT_KEY)).isNull();
        assertThat(session.getAttribute(ContexaAdminRealm.CSRF_KEY)).isNull();
        assertThat(session.getAttribute(ContexaAdminRealm.SAVED_REQUEST_KEY)).isNull();
    }

    @Test
    @DisplayName("A-09: ZeroTrustLogoutStrategy isolates console:: key and cleans up OAuth2 logout when authentication is null")
    void zeroTrustLogoutIsolatesConsoleAndHandlesOAuth2WithoutAuthentication() {
        ZeroTrustSecurityService ztService = mock(ZeroTrustSecurityService.class);
        SessionIdResolver resolver = mock(SessionIdResolver.class);
        ZeroTrustLogoutStrategy strategy = new ZeroTrustLogoutStrategy(ztService, resolver);

        // 1. Console logout must call cleanupConsoleOnLogout, never cleanupOnLogout
        MockHttpServletRequest consoleReq = new MockHttpServletRequest("POST", ContexaAdminRealm.LOGOUT_URL);
        ConsoleSession.mark(consoleReq);
        when(resolver.resolve(consoleReq)).thenReturn("sess-console");
        Authentication admin = new TestingAuthenticationToken("alice", null, "ROLE_ADMIN");
        assertThat(strategy.supports(consoleReq, admin)).isTrue();
        strategy.execute(consoleReq, new MockHttpServletResponse(), admin);
        verify(ztService).cleanupConsoleOnLogout("alice", "sess-console");
        verify(ztService, never()).cleanupOnLogout(eq("alice"), any());

        // 2. OAuth2 logout before BearerTokenAuthenticationFilter (authentication == null)
        TokenService tokenService = mock(TokenService.class);
        DeviceAwareOAuth2AuthorizationService authzService = mock(DeviceAwareOAuth2AuthorizationService.class);
        ExchangedTokensOfASignOut exchanged = mock(ExchangedTokensOfASignOut.class);
        OAuth2LogoutStrategy oauth2Logout = new OAuth2LogoutStrategy(tokenService, authzService, exchanged);

        MockHttpServletRequest oauthReq = new MockHttpServletRequest("POST", "/logout");
        when(tokenService.resolveAccessToken(oauthReq)).thenReturn("access-tok-1");
        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, "access-tok-1", Instant.now().minusSeconds(10), Instant.now().plusSeconds(300));
        OAuth2Authorization authorization = OAuth2Authorization.withRegisteredClient(
                        RegisteredClient.withId("c1")
                                .clientId("client")
                                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                                .redirectUri("http://localhost/cb")
                                .build())
                .principalName("bob")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(accessToken, meta -> meta.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME, Map.of("sid", "sid-bob-1")))
                .build();
        when(authzService.findByToken("access-tok-1", OAuth2TokenType.ACCESS_TOKEN)).thenReturn(authorization);

        oauth2Logout.execute(oauthReq, new MockHttpServletResponse(), null);

        assertThat(strategy.supports(oauthReq, null)).isTrue();
        strategy.execute(oauthReq, new MockHttpServletResponse(), null);
        verify(ztService).cleanupOnLogout("bob", "sid-bob-1");
    }

    @Test
    @DisplayName("A-10: MfaStateMachineServiceImpl removes sessionId from Redis keyspace SET on release")
    @SuppressWarnings("unchecked")
    void distributedStateMachineRemovesKeyspaceSetMemberOnRelease() throws Exception {
        RedissonClient redisson = mock(RedissonClient.class);
        RKeys keys = mock(RKeys.class);
        RSet<Object> keyspaceSet = mock(RSet.class);
        when(redisson.getKeys()).thenReturn(keys);
        when(keys.delete("RedisRepositoryStateMachine:sess-1")).thenReturn(1L);
        when(redisson.getSet("RedisRepositoryStateMachine", StringCodec.INSTANCE)).thenReturn(keyspaceSet);

        TestableDistributedService svc = new TestableDistributedService(
                mock(StateMachineFactory.class), mock(StateMachinePersister.class), redisson, new StateMachineProperties());
        svc.release("sess-1");

        verify(keys).delete("RedisRepositoryStateMachine:sess-1");
        verify(keyspaceSet).remove("sess-1");
    }

    @Test
    @DisplayName("A-11: StandaloneMfaStateMachineServiceImpl unlocks cleanly after onReleaseStateMachine and leaves no leaked locks")
    @SuppressWarnings("unchecked")
    void standaloneLockUnlocksCleanlyAndPreventsMapLeak() throws Exception {
        InMemoryStateMachinePersist persist = mock(InMemoryStateMachinePersist.class);
        TestableStandaloneService svc = new TestableStandaloneService(
                mock(StateMachineFactory.class), mock(StateMachinePersister.class), new StateMachineProperties(), persist);

        assertThat(svc.acquire("s1")).isTrue();
        svc.releaseState("s1");
        // Must unlock cleanly without IllegalMonitorStateException and evict lock entry when refs drop to 0
        svc.unlock("s1");

        Field locksField = StandaloneMfaStateMachineServiceImpl.class.getDeclaredField("locks");
        locksField.setAccessible(true);
        Map<?, ?> locksMap = (Map<?, ?>) locksField.get(svc);
        assertThat(locksMap).isEmpty();
    }

    @Test
    @DisplayName("A-13: RedisStepUpOptionsStore.holds absorbs Redis failure instead of throwing HTTP 500")
    void redisStepUpOptionsStoreHoldsAbsorbsOutage() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.hasKey(anyString())).thenThrow(new QueryTimeoutException("Redis down"));
        RedisStepUpOptionsStore store = new RedisStepUpOptionsStore(redis);

        assertThat(store.holds("user-confirmed:alice")).isFalse();
    }

    @Test
    @DisplayName("A-14 & A-15: ChallengeResolution refuses BLOCK; SandboxStepUpService honors release failure and increments BLOCK fail count")
    void challengeResolutionRefusesBlockAndSandboxStepUpTracksBlockFailures() {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.setBlockedFlag("alice");
        ChallengeResolution resolution = new ChallengeResolution(actions, null, null, null, null, null, null);
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/contexa/step-up/code/verify");

        // A-14: releaseChallenge MUST return false when user is BLOCKED
        assertThat(resolution.releaseChallenge("alice", "ctx-1", req, null)).isFalse();

        // A-14: SandboxStepUpService.verifyCode MUST return false when releaseChallenge returns false
        UserRepository users = mock(UserRepository.class);
        Users aliceUser = mock(Users.class);
        when(aliceUser.getId()).thenReturn(42L);
        when(aliceUser.getUsername()).thenReturn("brg_alice");
        when(aliceUser.getEmail()).thenReturn("alice@corp.example");
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("alice")).thenReturn(List.of(aliceUser));

        OneTimeTokenService ott = mock(OneTimeTokenService.class);
        EmailService email = mock(EmailService.class);
        when(email.isMailSenderConfigured()).thenReturn(true);

        ChallengeResolution failingResolution = mock(ChallengeResolution.class);
        when(failingResolution.releaseChallenge(anyString(), any(), any(), any())).thenReturn(false);

        InMemoryZeroTrustActionRepository challengeActions = new InMemoryZeroTrustActionRepository();
        challengeActions.saveAction("alice", ZeroTrustAction.CHALLENGE, Map.of());
        SandboxStepUpService challengeStepUp = new SandboxStepUpService(challengeActions, failingResolution, users,
                "shadow.contexa.local", new InMemoryStepUpOptionsStore(), ott, email, null, null, null, null, null, 5);
        when(ott.consume(any())).thenReturn(new DefaultOneTimeToken("111111", "step-up:42", Instant.now()));
        Authentication alice = new TestingAuthenticationToken("alice", null, "ROLE_USER");
        assertThat(challengeStepUp.verifyCode(req, alice, "111111")).isFalse();

        // A-15: Purpose.BLOCK verification failure increments blockMfaFailCount
        actions.setBlockMfaPending("alice");
        when(ott.consume(any())).thenReturn(null);
        SandboxStepUpService blockStepUp = new SandboxStepUpService(actions, resolution, users,
                "shadow.contexa.local", new InMemoryStepUpOptionsStore(), ott, email, null, null, null, null, null, 5);
        assertThat(blockStepUp.verifyCode(req, alice, "000000")).isFalse();
        assertThat(actions.getBlockMfaFailCount("alice")).isEqualTo(1L);
    }

    @Test
    @DisplayName("A-17: BaseAuthenticationFilter rejects JSON null body as AuthenticationServiceException instead of NPE")
    void baseAuthenticationFilterRejectsJsonNullBodyCleanly() {
        var filter = new BaseAuthenticationFilter(
                AnyRequestMatcher.INSTANCE, mock(AuthenticationManager.class), new AuthContextProperties()) {
            @Override
            protected void successfulAuthentication(HttpServletRequest request, HttpServletResponse response,
                                                    FilterChain chain, Authentication authentication) {
            }

            @Override
            protected void unsuccessfulAuthentication(HttpServletRequest request, HttpServletResponse response,
                                                      AuthenticationException failed) {
            }

            Authentication invokeAttempt(HttpServletRequest request, HttpServletResponse response) {
                return attemptAuthentication(request, response);
            }
        };
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/login");
        req.setContentType("application/json");
        req.setContent("null".getBytes(StandardCharsets.UTF_8));

        assertThatThrownBy(() -> filter.invokeAttempt(req, new MockHttpServletResponse()))
                .isInstanceOf(AuthenticationServiceException.class)
                .hasMessageContaining("Username and password must not be empty");
    }

    private static final class TestableDistributedService extends MfaStateMachineServiceImpl {
        TestableDistributedService(StateMachineFactory<MfaState, MfaEvent> factory,
                                   StateMachinePersister<MfaState, MfaEvent, String> persister,
                                   RedissonClient redissonClient,
                                   StateMachineProperties properties) {
            super(factory, persister, redissonClient, properties);
        }

        void release(String sessionId) {
            onReleaseStateMachine(sessionId);
        }
    }

    private static final class TestableStandaloneService extends StandaloneMfaStateMachineServiceImpl {
        TestableStandaloneService(StateMachineFactory<MfaState, MfaEvent> factory,
                                  StateMachinePersister<MfaState, MfaEvent, String> persister,
                                  StateMachineProperties properties,
                                  InMemoryStateMachinePersist persist) {
            super(factory, persister, properties, persist);
        }

        boolean acquire(String sessionId) throws InterruptedException {
            return tryAcquireLock(sessionId, 1, TimeUnit.SECONDS);
        }

        void releaseState(String sessionId) {
            onReleaseStateMachine(sessionId);
        }

        void unlock(String sessionId) {
            releaseLock(sessionId);
        }
    }
}
