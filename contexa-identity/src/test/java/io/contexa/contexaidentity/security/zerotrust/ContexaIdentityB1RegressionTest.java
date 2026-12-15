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
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.HeldBean;
import io.contexa.contexacore.security.ContexaUserStore;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.adapter.auth.FormAuthenticationAdapter;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.OAuth2CookieTokenSupport;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationProvider;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationToken;
import io.contexa.contexaidentity.security.core.bootstrap.customizer.PasskeyFilterCustomizer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.StateConfig;
import io.contexa.contexaidentity.security.core.dsl.configurer.impl.RestAuthenticationConfigurer;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.filter.RestAuthenticationFilter;
import io.contexa.contexaidentity.security.filter.RestAuthenticationToken;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.handler.PlatformAuthenticationSuccessHandler;
import io.contexa.contexaidentity.security.handler.SessionBasedSuccessHandler;
import io.contexa.contexaidentity.security.handler.StepScopedSuccessHandler;
import io.contexa.contexaidentity.security.handler.login.LoginFactsDetails;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.token.wrapper.CapturedTokenEndpointResponse;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.zerotrust.stepup.InMemoryStepUpOptionsStore;
import io.contexa.contexaidentity.security.zerotrust.stepup.StepUpOptionsStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.http.ResponseCookie;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.FormLoginConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.NoOpPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.security.web.context.NullSecurityContextRepository;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.TransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Regression tests for conditional defects B-01 through B-07.
 */
class ContexaIdentityB1RegressionTest {

    @Test
    @DisplayName("B-01: AuthenticatedUserGrantAuthenticationProvider uses host UserDetailsService in HOST_OWNED mode")
    @SuppressWarnings({"unchecked", "rawtypes"})
    void authenticatedUserGrantUsesHostUserDetailsService() {
        OAuth2AuthorizationService authzService = mock(OAuth2AuthorizationService.class);
        OAuth2TokenGenerator tokenGenerator = mock(OAuth2TokenGenerator.class);
        UserRepository userRepository = mock(UserRepository.class);
        TransactionTemplate txTemplate = mock(TransactionTemplate.class);
        doAnswer(inv -> {
            inv.<Consumer<TransactionStatus>>getArgument(0).accept(null);
            return null;
        }).when(txTemplate).executeWithoutResult(any());

        UserDetailsService hostUsers = new InMemoryUserDetailsManager(
                User.withUsername("host-alice").password("{noop}pw").roles("HOST_MEMBER").build());
        OAuth2AccessToken issued = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, "host-jwt", Instant.now(), Instant.now().plusSeconds(300));
        when(tokenGenerator.generate(any())).thenReturn(issued);

        AuthenticatedUserGrantAuthenticationProvider provider = new AuthenticatedUserGrantAuthenticationProvider(
                authzService, tokenGenerator, userRepository, txTemplate, hostUsers);

        RegisteredClient client = RegisteredClient.withId("c1")
                .clientId("internal")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER)
                .scope("read")
                .build();
        OAuth2ClientAuthenticationToken clientPrincipal = new OAuth2ClientAuthenticationToken(
                client, ClientAuthenticationMethod.CLIENT_SECRET_BASIC, "secret");
        AuthenticatedUserGrantAuthenticationToken grant = new AuthenticatedUserGrantAuthenticationToken(
                clientPrincipal, "host-alice", null, Map.of());

        AuthorizationServerContext serverContext = mock(AuthorizationServerContext.class);
        when(serverContext.getIssuer()).thenReturn("https://test-issuer.example.com");
        AuthorizationServerContextHolder.setContext(serverContext);
        Authentication result;
        try {
            result = provider.authenticate(grant);
        } finally {
            AuthorizationServerContextHolder.resetContext();
        }

        assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
        verify(userRepository, never()).findByUsernameWithGroupsRolesAndPermissions(anyString());
    }

    @Test
    @DisplayName("B-03: AbstractRestAuthenticationConfigurer uses host PasswordEncoder under FULL + HOST_OWNED even when contexaPasswordEncoder HeldBean exists")
    @SuppressWarnings("unchecked")
    void restConfigurerUsesHostPasswordEncoderUnderHostOwned() {
        ApplicationContext context = mock(ApplicationContext.class);
        Environment hostOwnedEnv = new MockEnvironment()
                .withProperty("contexa.ai.security.mode", "FULL")
                .withProperty("contexa.bridge.ownership", "HOST_OWNED");
        when(context.getEnvironment()).thenReturn(hostOwnedEnv);

        UserDetailsService hostStore = new InMemoryUserDetailsManager(
                User.withUsername("alice").password("plain-secret").roles("USER").build());
        ObjectProvider<UserDetailsService> storeProvider = mock(ObjectProvider.class);
        when(storeProvider.getIfUnique()).thenReturn(hostStore);
        when(context.getBeanProvider(UserDetailsService.class)).thenReturn(storeProvider);

        PasswordEncoder contexaEncoder = mock(PasswordEncoder.class);
        when(contexaEncoder.matches(any(), any())).thenReturn(false);
        when(context.containsBean("contexaPasswordEncoder")).thenReturn(true);
        when(context.getBean("contexaPasswordEncoder")).thenReturn(new HeldBean<>(contexaEncoder));
        when(context.getBean(PasswordEncoder.class)).thenReturn(NoOpPasswordEncoder.getInstance());

        HttpSecurity http = mock(HttpSecurity.class);
        ReflectionTestUtils.invokeMethod(
                new RestAuthenticationConfigurer<HttpSecurity>(),
                "beforeFilterCreation", http, mock(AuthenticationManager.class), context);

        ArgumentCaptor<AuthenticationProvider> captor = ArgumentCaptor.forClass(AuthenticationProvider.class);
        verify(http).authenticationProvider(captor.capture());

        Authentication auth = captor.getValue()
                .authenticate(RestAuthenticationToken.unauthenticated("alice", "plain-secret"));
        assertThat(auth.isAuthenticated()).isTrue();
    }

    @Test
    @DisplayName("B-04: PasskeyFilterCustomizer injects Contexa user store for admin flow session strategy")
    @SuppressWarnings("unchecked")
    void passkeyCustomizerUsesAdminStoreForAdminFlow() {
        ApplicationContext context = mock(ApplicationContext.class);
        Environment hostOwnedEnv = new MockEnvironment()
                .withProperty("contexa.ai.security.mode", "SANDBOX")
                .withProperty("contexa.bridge.ownership", "HOST_OWNED");
        when(context.getEnvironment()).thenReturn(hostOwnedEnv);

        UserDetailsService hostStore = mock(UserDetailsService.class);
        UserDetailsService contexaStore = mock(UserDetailsService.class);
        ObjectProvider<UserDetailsService> storeProvider = mock(ObjectProvider.class);
        when(storeProvider.getIfUnique()).thenReturn(hostStore);
        when(context.getBeanProvider(UserDetailsService.class)).thenReturn(storeProvider);
        when(context.containsBean(ContexaUserStore.BEAN_NAME)).thenReturn(true);
        when(context.getBean(ContexaUserStore.BEAN_NAME)).thenReturn(new HeldBean<>(contexaStore));
        when(context.getBean(AuthContextProperties.class)).thenReturn(new AuthContextProperties());

        WebAuthnAuthenticationFilter passkeyFilter = new WebAuthnAuthenticationFilter();
        DefaultSecurityFilterChain chain = new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE, passkeyFilter);
        AuthenticationFlowConfig adminFlow = mock(AuthenticationFlowConfig.class);
        when(adminFlow.getTypeName()).thenReturn(ContexaSignInRealm.adminFlowTypeName());
        when(adminFlow.getStateConfig()).thenReturn(new StateConfig("session", StateType.SESSION));

        new PasskeyFilterCustomizer().replaceHandlers(
                chain, adminFlow, context, false, mock(SessionAuthenticationStrategy.class));

        Object strategy = ReflectionTestUtils.getField(passkeyFilter, "sessionStrategy");
        assertThat(ReflectionTestUtils.getField(strategy, "users")).isSameAs(contexaStore);
    }

    @Test
    @DisplayName("B-05 & B-06: RestAuthenticationFilter works without TokenService and records LoginFactsDetails; FormAdapter wraps custom handler with StepScopedSuccessHandler")
    void restFilterWorksWithoutTokenServiceAndRecordsLoginFacts() throws Exception {
        PlatformAuthenticationSuccessHandler successHandler = mock(PlatformAuthenticationSuccessHandler.class);
        RestAuthenticationFilter filter = new RestAuthenticationFilter(
                AnyRequestMatcher.INSTANCE,
                mock(AuthenticationManager.class),
                new AuthContextProperties(),
                null,
                mock(AuthResponseWriter.class));
        filter.setSuccessHandler(successHandler);
        filter.setSecurityContextRepository(new NullSecurityContextRepository());

        RestAuthenticationToken authenticated = RestAuthenticationToken.authenticated("alice", List.of());
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/login");
        filter.successfulAuthentication(request, new MockHttpServletResponse(), new MockFilterChain(), authenticated);

        assertThat(authenticated.getDetails()).isInstanceOf(LoginFactsDetails.class);
        verify(successHandler).onAuthenticationSuccess(any(), any(), any());

        // B-06: FormAuthenticationAdapter wraps custom success handler inside StepScopedSuccessHandler
        FormOptions opts = mock(FormOptions.class);
        PlatformAuthenticationSuccessHandler customHandler = mock(PlatformAuthenticationSuccessHandler.class);
        when(opts.getLoginProcessingUrl()).thenReturn("/login");
        when(opts.getSuccessHandler()).thenReturn(customHandler);
        SessionBasedSuccessHandler platformHandler = mock(SessionBasedSuccessHandler.class);
        @SuppressWarnings("unchecked")
        FormLoginConfigurer<HttpSecurity> configurer = mock(FormLoginConfigurer.class);
        when(configurer.loginProcessingUrl(any())).thenReturn(configurer);
        when(configurer.authenticationDetailsSource(any())).thenReturn(configurer);

        ReflectionTestUtils.invokeMethod(new FormAuthenticationAdapter(), "configureFormAuthentication",
                configurer, opts, platformHandler, mock(PlatformAuthenticationFailureHandler.class));

        ArgumentCaptor<AuthenticationSuccessHandler> captor =
                ArgumentCaptor.forClass(AuthenticationSuccessHandler.class);
        verify(configurer).successHandler(captor.capture());
        assertThat(captor.getValue()).isInstanceOf(StepScopedSuccessHandler.class);
    }

    @Test
    @DisplayName("B-07: CapturedTokenEndpointResponse isolates outer headers and OAuth2CookieTokenSupport coalesces concurrent tab refreshes")
    void capturedResponseIsolatesHeadersAndCookieRefreshCoalescesConcurrentTabs() throws Exception {
        // 1. Header isolation
        MockHttpServletResponse outer = new MockHttpServletResponse();
        outer.setContentType("text/html;charset=UTF-8");
        CapturedTokenEndpointResponse captured = new CapturedTokenEndpointResponse(outer);
        captured.setHeader("Cache-Control", "no-store");
        captured.addHeader("Pragma", "no-cache");
        captured.setContentType("application/json");

        assertThat(outer.getHeader("Cache-Control")).isNull();
        assertThat(outer.getHeader("Pragma")).isNull();
        assertThat(outer.getContentType()).isEqualTo("text/html;charset=UTF-8");

        // 2. Concurrent multi-tab refresh coalescing
        TokenService tokenService = mock(TokenService.class);
        AtomicInteger calls = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch proceed = new CountDownLatch(1);
        when(tokenService.resolveRefreshToken(any())).thenReturn("shared-refresh-tok");
        when(tokenService.refresh("shared-refresh-tok")).thenAnswer(inv -> {
            calls.incrementAndGet();
            entered.countDown();
            proceed.await(5, TimeUnit.SECONDS);
            return new TokenService.RefreshResult("new-access", "new-refresh");
        });
        when(tokenService.prepareTokensForTransport("new-access", "new-refresh"))
                .thenReturn(TokenTransportResult.builder().cookiesToSet(List.of(
                        ResponseCookie.from("accessToken", "new-access").path("/").build())).build());

        OAuth2CookieTokenSupport support = new OAuth2CookieTokenSupport(tokenService);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Boolean> tab1 = pool.submit(() ->
                    support.refreshCookies(new MockHttpServletRequest(), new MockHttpServletResponse(), null));
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            Future<Boolean> tab2 = pool.submit(() ->
                    support.refreshCookies(new MockHttpServletRequest(), new MockHttpServletResponse(), null));
            Thread.sleep(50);
            proceed.countDown();

            assertThat(tab1.get(5, TimeUnit.SECONDS)).isTrue();
            assertThat(tab2.get(5, TimeUnit.SECONDS)).isTrue();
            verify(tokenService, times(1)).refresh("shared-refresh-tok");
            assertThat(calls.get()).isEqualTo(1);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("B-07 distributed: two separate nodes sharing StepUpOptionsStore coalesce simultaneous multi-tab cookie refresh to 1 rotation")
    void distributedCookieRefreshCoalescesAcrossSeparateNodes() throws Exception {
        StepUpOptionsStore sharedStore = new InMemoryStepUpOptionsStore();
        TokenService tokenService = mock(TokenService.class);
        AtomicInteger calls = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch proceed = new CountDownLatch(1);
        when(tokenService.resolveRefreshToken(any())).thenReturn("dist-refresh-tok");
        when(tokenService.refresh("dist-refresh-tok")).thenAnswer(inv -> {
            calls.incrementAndGet();
            entered.countDown();
            proceed.await(5, TimeUnit.SECONDS);
            return new TokenService.RefreshResult("dist-new-access", "dist-new-refresh");
        });
        when(tokenService.prepareTokensForTransport("dist-new-access", "dist-new-refresh"))
                .thenReturn(TokenTransportResult.builder().cookiesToSet(List.of(
                        ResponseCookie.from("accessToken", "dist-new-access").path("/").build(),
                        ResponseCookie.from("refreshToken", "dist-new-refresh").path("/").build())).build());

        // Two completely separate node instances (distinct JVM local caches), sharing only StepUpOptionsStore
        OAuth2CookieTokenSupport node1 = new OAuth2CookieTokenSupport(tokenService, sharedStore);
        OAuth2CookieTokenSupport node2 = new OAuth2CookieTokenSupport(tokenService, sharedStore);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            MockHttpServletResponse resp1 = new MockHttpServletResponse();
            MockHttpServletResponse resp2 = new MockHttpServletResponse();
            Future<Boolean> tabOnNode1 = pool.submit(() -> node1.refreshCookies(new MockHttpServletRequest(), resp1, null));
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            Future<Boolean> tabOnNode2 = pool.submit(() -> node2.refreshCookies(new MockHttpServletRequest(), resp2, null));
            Thread.sleep(60);
            proceed.countDown();

            assertThat(tabOnNode1.get(5, TimeUnit.SECONDS)).isTrue();
            assertThat(tabOnNode2.get(5, TimeUnit.SECONDS)).isTrue();
            assertThat(calls.get()).isEqualTo(1);
            assertThat(resp1.getHeaders("Set-Cookie")).anyMatch(h -> h.contains("dist-new-access"));
            assertThat(resp2.getHeaders("Set-Cookie")).anyMatch(h -> h.contains("dist-new-access"));
        } finally {
            pool.shutdownNow();
        }
    }
}
