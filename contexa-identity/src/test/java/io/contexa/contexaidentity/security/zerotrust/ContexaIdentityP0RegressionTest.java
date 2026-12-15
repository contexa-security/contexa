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

import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.subject.AgentClientDirectory;
import io.contexa.contexacore.autonomous.execution.ZeroTrustChallengeFlowStarter;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.bootstrap.configurer.MfaPendingAccessControlConfigurer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.config.StateConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.model.MfaDecision;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.AgentAccountMfaPolicyEvaluator;
import io.contexa.contexaidentity.security.filter.MfaPendingAccessControlFilter;
import io.contexa.contexaidentity.security.handler.login.LoginFactsDetails;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import io.contexa.contexaidentity.security.zerotrust.stepup.InMemoryStepUpOptionsStore;
import io.contexa.contexaidentity.security.zerotrust.stepup.SandboxStepUpService;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.dao.QueryTimeoutException;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Regression tests for confirmed P0 security defects A-01 through A-05.
 */
class ContexaIdentityP0RegressionTest {

    @AfterEach
    void cleanUp() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/webauthn/reg%69ster",
            "/webauthn/reg%69ster/options",
            "/webauthn/register;v=1/cred-1",
            "//webauthn/register"
    })
    @DisplayName("A-01: Percent-encoded or matrix-parameterized passkey paths cannot bypass PasskeyRegistrationGate")
    void percentEncodedPasskeyManagementPathsMeetTheGate(String encodedPath) throws Exception {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.setBlockedFlag("alice");
        AuthUrlProvider urls = mock(AuthUrlProvider.class);
        MfaFlowUrlRegistry registry = mock(MfaFlowUrlRegistry.class);
        MfaSessionRepository sessions = mock(MfaSessionRepository.class);
        ZeroTrustChallengeFlowStarter starter = mock(ZeroTrustChallengeFlowStarter.class);
        when(urls.getPasskeyRegistrationUrls()).thenReturn(Set.of("/webauthn/register", "/webauthn/register/options"));
        when(registry.getAllPasskeyRegistrationUrls()).thenReturn(Set.of());
        when(starter.start(any(), any())).thenReturn(Optional.of("/mfa/select-factor"));

        MfaPendingAccessControlFilter filter = new MfaPendingAccessControlFilter(
                urls, registry, sessions, new JsonAuthResponseWriter(ContexaJsonMappers.mapperWithModules()), "/error");
        filter.setPasskeyRegistrationGate(new PasskeyRegistrationGate(actions, () -> true, () -> true), () -> starter);

        TestingAuthenticationToken auth = new TestingAuthenticationToken("alice", null, "ROLE_USER");
        auth.setDetails(new LoginFactsDetails("203.0.113.1", "s1", List.of("password", "otp"), Instant.now()));
        SecurityContextHolder.getContext().setAuthentication(auth);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", encodedPath);
        request.addHeader("Accept", "application/json");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    @DisplayName("A-02: OAuth2 token chain evaluates PasskeyRegistrationGate after BearerTokenAuthenticationFilter and honors mfaCompleted JWT claim")
    void oauth2ChainEnforcesPasskeyGateAfterBearerAuthentication() throws Exception {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        AuthUrlProvider urls = mock(AuthUrlProvider.class);
        MfaFlowUrlRegistry registry = mock(MfaFlowUrlRegistry.class);
        MfaSessionRepository sessions = mock(MfaSessionRepository.class);
        ZeroTrustChallengeFlowStarter starter = mock(ZeroTrustChallengeFlowStarter.class);
        when(urls.getPasskeyRegistrationUrls()).thenReturn(Set.of("/webauthn/register", "/webauthn/register/options"));
        when(registry.getAllPasskeyRegistrationUrls()).thenReturn(Set.of());
        when(starter.start(any(), any())).thenReturn(Optional.of("/mfa/select-factor"));

        MfaPendingAccessControlFilter filter = new MfaPendingAccessControlFilter(
                urls, registry, sessions, new JsonAuthResponseWriter(ContexaJsonMappers.mapperWithModules()), "/error");
        PasskeyRegistrationGate gate = new PasskeyRegistrationGate(actions, () -> true, () -> true);
        filter.setPasskeyRegistrationGate(gate, () -> starter);

        GenericApplicationContext applicationContext = new GenericApplicationContext();
        applicationContext.refresh();
        HttpSecurity http = new HttpSecurity(
                ObjectPostProcessor.identity(),
                new AuthenticationManagerBuilder(ObjectPostProcessor.identity()),
                Map.of(ApplicationContext.class, applicationContext,
                        PathPatternRequestMatcher.Builder.class, PathPatternRequestMatcher.withDefaults()));
        http.oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.decoder(mock(JwtDecoder.class))));
        http.authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated());

        AuthenticationFlowConfig flow = mock(AuthenticationFlowConfig.class);
        when(flow.getStateConfig()).thenReturn(new StateConfig("oauth2", StateType.OAUTH2));
        FlowContext fc = new FlowContext(flow, http, mock(PlatformContext.class), PlatformConfig.builder().build());

        new MfaPendingAccessControlConfigurer(filter).configure(fc);
        DefaultSecurityFilterChain built = http.build();
        List<Filter> filters = built.getFilters();
        int bearerIdx = -1;
        for (int i = 0; i < filters.size(); i++) {
            if (filters.get(i) instanceof BearerTokenAuthenticationFilter) {
                bearerIdx = i;
                break;
            }
        }
        assertThat(bearerIdx).isNotNegative();
        Filter postAuthGate = filters.get(bearerIdx + 1);

        // 1. Before bearer auth: primary filter sees no authentication and passes; after bearer auth with single-factor JWT, post-auth gate blocks
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/webauthn/register/options");
        request.addHeader("Accept", "application/json");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain firstChain = new MockFilterChain();
        filter.doFilter(request, response, firstChain);
        assertThat(firstChain.getRequest()).isNotNull();

        Jwt singleFactorJwt = Jwt.withTokenValue("tok-1").header("alg", "RS256")
                .subject("alice").claim("mfaCompleted", false).build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(singleFactorJwt, AuthorityUtils.createAuthorityList("ROLE_USER")));
        MockFilterChain secondChain = new MockFilterChain();
        postAuthGate.doFilter(request, response, secondChain);
        assertThat(secondChain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(401);

        // 2. With mfaCompleted=true JWT and no restriction, post-auth gate allows
        MockHttpServletRequest verifiedReq = new MockHttpServletRequest("POST", "/webauthn/register/options");
        verifiedReq.addHeader("Accept", "application/json");
        Jwt verifiedJwt = Jwt.withTokenValue("tok-2").header("alg", "RS256")
                .subject("alice").claim("mfaCompleted", true).build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(verifiedJwt, AuthorityUtils.createAuthorityList("ROLE_USER")));
        MockFilterChain verifiedChain = new MockFilterChain();
        postAuthGate.doFilter(verifiedReq, new MockHttpServletResponse(), verifiedChain);
        assertThat(verifiedChain.getRequest()).isNotNull();

        // 2b. With standard MFA login JWT carrying RFC 8176 amr=["pwd","otp","mfa"] (no challengeVerifiedAt/mfaCompleted claim), post-auth gate allows
        MockHttpServletRequest amrVerifiedReq = new MockHttpServletRequest("GET", "/webauthn/register");
        amrVerifiedReq.addHeader("Accept", "text/html");
        Jwt amrMfaJwt = Jwt.withTokenValue("tok-2b").header("alg", "RS256")
                .subject("alice").claim("amr", List.of("pwd", "otp", "mfa")).claim("acr", "AAL2").build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(amrMfaJwt, AuthorityUtils.createAuthorityList("ROLE_USER")));
        MockFilterChain amrVerifiedChain = new MockFilterChain();
        postAuthGate.doFilter(amrVerifiedReq, new MockHttpServletResponse(), amrVerifiedChain);
        assertThat(amrVerifiedChain.getRequest()).isNotNull();

        // 3. With mfaCompleted=true JWT under BLOCK, post-auth gate refuses (403)
        actions.setBlockedFlag("alice");
        MockHttpServletRequest blockedReq = new MockHttpServletRequest("POST", "/webauthn/register/options");
        blockedReq.addHeader("Accept", "application/json");
        MockHttpServletResponse blockedResp = new MockHttpServletResponse();
        MockFilterChain blockedChain = new MockFilterChain();
        postAuthGate.doFilter(blockedReq, blockedResp, blockedChain);
        assertThat(blockedChain.getRequest()).isNull();
        assertThat(blockedResp.getStatus()).isEqualTo(403);
    }

    @Test
    @DisplayName("A-03: PasskeyRegistrationGate isolates console:: decisions from app decisions and honors ContexaIdentity userId")
    void passkeyGateIsolatesConsoleKeyAndUsesResolvedIdentity() {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        PasskeyRegistrationGate gate = new PasskeyRegistrationGate(actions, () -> true, () -> true);

        TestingAuthenticationToken verifiedAdmin = new TestingAuthenticationToken("alice", null, "ROLE_ADMIN");
        verifiedAdmin.setDetails(new LoginFactsDetails("198.51.100.1", "s1", List.of("password", "otp"), Instant.now()));

        // App user "alice" is BLOCKED; console admin "alice" is NOT blocked
        actions.setBlockedFlag(ZeroTrustUserKey.person("alice"));
        MockHttpServletRequest consoleReq = new MockHttpServletRequest("POST", "/contexa/admin/webauthn/register/options");
        ConsoleSession.mark(consoleReq);
        assertThat(gate.verdict(consoleReq, verifiedAdmin)).isEqualTo(PasskeyRegistrationGate.Verdict.OPEN);

        // Console admin "alice" is CHALLENGED -> VERIFY; BLOCKED -> REFUSED
        String consoleKey = ZeroTrustSubject.CONSOLE_KEY + ZeroTrustUserKey.person("alice");
        actions.saveAction(consoleKey, ZeroTrustAction.CHALLENGE, Map.of());
        assertThat(gate.verdict(consoleReq, verifiedAdmin)).isEqualTo(PasskeyRegistrationGate.Verdict.VERIFY);

        actions.setBlockedFlag(consoleKey);
        assertThat(gate.verdict(consoleReq, verifiedAdmin)).isEqualTo(PasskeyRegistrationGate.Verdict.REFUSED);

        // Resolved ContexaIdentity userId differs from authentication.getName()
        actions.setBlockedFlag(ZeroTrustUserKey.person("mapped-user-42"));
        MockHttpServletRequest mappedReq = new MockHttpServletRequest("POST", "/webauthn/register/options");
        mappedReq.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY,
                ContexaIdentity.resolved(ContexaSubject.of("mapped-user-42", "mapped@corp.example").build(),
                        ContexaIdentity.Source.RESOLVER, Set.of(), verifiedAdmin));
        TestingAuthenticationToken displayAuth = new TestingAuthenticationToken("display-name", null, "ROLE_USER");
        displayAuth.setDetails(new LoginFactsDetails("198.51.100.1", "s2", List.of("password", "otp"), Instant.now()));
        assertThat(gate.verdict(mappedReq, displayAuth)).isEqualTo(PasskeyRegistrationGate.Verdict.REFUSED);
    }

    @Test
    @DisplayName("A-04: Subsequent CHALLENGE after a prior host reauthentication release cannot be auto-bypassed via stale challengeHold")
    void subsequentChallengeRequiresFreshHostReauthentication() throws Exception {
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        ChallengeResolution resolution = new ChallengeResolution(actions, null, null, null, null, null, null);
        SandboxStepUpService stepUp = new SandboxStepUpService(actions, resolution, mock(UserRepository.class),
                "shadow.contexa.local", new InMemoryStepUpOptionsStore(), null, null, null, null, null, null,
                "/login?prompt=login", 5);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        String context = SessionFingerprintUtil.generateContextBindingHash(request);
        Authentication auth = new TestingAuthenticationToken("alice", null, "ROLE_USER");

        // 1. CHALLENGE #1 at T0
        actions.saveAction("alice", ZeroTrustAction.CHALLENGE, Map.of());
        Thread.sleep(15);

        // 2. Host re-authenticates at T1 (> T0) -> releases CHALLENGE #1 and creates challengeHold(since=T0)
        Instant t1 = Instant.now();
        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP,
                new AuthenticationStamp("alice", "alice", "HUMAN_USER", true, "MFA", "HOST", "HIGH",
                        true, t1, "s1", List.of("ROLE_USER"), Map.of()));
        assertThat(stepUp.resolvedByHostReauthentication(request, auth, "alice")).isTrue();
        assertThat(actions.challengeHeldSince("alice")).isNotNull();

        Thread.sleep(15);

        // 3. New CHALLENGE #2 arrives at T5 (> T1) while old challengeHold(T0) still exists
        actions.saveAction("alice", ZeroTrustAction.CHALLENGE, Map.of());
        assertThat(actions.getCurrentAction("alice", context)).isEqualTo(ZeroTrustAction.CHALLENGE);

        // 4. Same stale host re-auth stamp (T1) MUST NOT bypass CHALLENGE #2
        assertThat(stepUp.resolvedByHostReauthentication(request, auth, "alice")).isFalse();
        assertThat(actions.getCurrentAction("alice", context)).isEqualTo(ZeroTrustAction.CHALLENGE);

        // 5. Fresh host re-auth at T6 (> T5) releases CHALLENGE #2
        Thread.sleep(15);
        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP,
                new AuthenticationStamp("alice", "alice", "HUMAN_USER", true, "MFA", "HOST", "HIGH",
                        true, Instant.now(), "s1", List.of("ROLE_USER"), Map.of()));
        assertThat(stepUp.resolvedByHostReauthentication(request, auth, "alice")).isTrue();
        assertThat(actions.getCurrentAction("alice", context)).isEqualTo(ZeroTrustAction.ALLOW);
    }

    @Test
    @DisplayName("A-05: AgentAccountMfaPolicyEvaluator fails closed on Redis outage, honors BLOCK flag & agentId key, and skips console flow")
    @SuppressWarnings("unchecked")
    void agentEvaluatorFailsClosedAndIsolatesConsoleFlow() {
        // 1. Real ZeroTrustActionRedisRepository failing on Redis read -> MUST fail closed (BLOCKED), never NO_MFA_REQUIRED
        RedisTemplate<String, Object> redisTemplate = mock(RedisTemplate.class);
        StringRedisTemplate stringRedisTemplate = mock(StringRedisTemplate.class);
        ValueOperations<String, String> valueOps = mock(ValueOperations.class);
        when(stringRedisTemplate.opsForValue()).thenReturn(valueOps);
        when(valueOps.get(anyString())).thenThrow(new QueryTimeoutException("Redis timed out"));

        ZeroTrustActionRedisRepository redisRepo = new ZeroTrustActionRedisRepository(redisTemplate, stringRedisTemplate);
        AgentAccountMfaPolicyEvaluator redisEvaluator = new AgentAccountMfaPolicyEvaluator(redisRepo,
                provider((tenantId, account) -> "svc-report".equals(account) ? Optional.of("report-bot") : Optional.empty()));

        FactorContext agentCtx = mock(FactorContext.class);
        when(agentCtx.getUsername()).thenReturn("svc-report");
        assertThat(redisEvaluator.evaluatePolicy(agentCtx).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        // 2. DB-restored BLOCK flag (without analysis hash) and agentId key BLOCK both refuse agent sign-in
        InMemoryZeroTrustActionRepository inMemory = new InMemoryZeroTrustActionRepository();
        inMemory.setBlockedFlag(ZeroTrustUserKey.person("report-bot"));
        AgentAccountMfaPolicyEvaluator inMemoryEvaluator = new AgentAccountMfaPolicyEvaluator(inMemory,
                provider((tenantId, account) -> "svc-report".equals(account) ? Optional.of("report-bot") : Optional.empty()));
        assertThat(inMemoryEvaluator.evaluatePolicy(agentCtx).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        // 3. Console admin flow is NOT supported even if username collides with an agent account
        FactorContext adminFlowCtx = mock(FactorContext.class);
        when(adminFlowCtx.getUsername()).thenReturn("svc-report");
        when(adminFlowCtx.getFlowTypeName()).thenReturn(ContexaSignInRealm.adminFlowTypeName());
        assertThat(inMemoryEvaluator.supports(adminFlowCtx)).isFalse();

        MockHttpServletRequest consoleReq = new MockHttpServletRequest("POST", "/contexa/admin/login");
        ConsoleSession.mark(consoleReq);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(consoleReq));
        assertThat(inMemoryEvaluator.supports(agentCtx)).isFalse();
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<AgentClientDirectory> provider(AgentClientDirectory directory) {
        ObjectProvider<AgentClientDirectory> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(directory);
        return provider;
    }
}
