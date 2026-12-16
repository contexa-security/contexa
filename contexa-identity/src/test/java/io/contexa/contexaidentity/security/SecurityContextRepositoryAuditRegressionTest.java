/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexaidentity.security;

import io.contexa.contexacommon.enums.OAuth2ServerMode;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.UnifiedCustomUserDetails;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.security.AIOAuth2SecurityContextRepository;
import io.contexa.contexacore.security.AISessionSecurityContextRepository;
import io.contexa.contexacore.security.SessionAccountRefresher;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.DeviceAwareOAuth2AuthorizationService;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.OAuth2StateConfigurer;
import io.contexa.contexaidentity.security.core.bootstrap.SecurityFilterChainRegistrar;
import io.contexa.contexaidentity.security.core.bootstrap.customizer.PasskeyFilterCustomizer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.StateConfig;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPendingSessionMarker;
import io.contexa.contexaidentity.security.filter.MfaPendingAccessControlFilter;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.handler.MfaFactorProcessingSuccessHandler;
import io.contexa.contexaidentity.security.handler.OAuth2SingleAuthFailureHandler;
import io.contexa.contexaidentity.security.handler.OAuth2SingleAuthSuccessHandler;
import io.contexa.contexaidentity.security.handler.PasskeyAuthentications;
import io.contexa.contexaidentity.security.handler.logout.CompositeLogoutHandler;
import io.contexa.contexaidentity.security.handler.logout.ExchangedTokensOfASignOut;
import io.contexa.contexaidentity.security.handler.logout.LogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.MfaFlowLogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.OAuth2LogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.SessionLogoutStrategy;
import io.contexa.contexaidentity.security.handler.logout.ZeroTrustLogoutStrategy;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.statemachine.core.service.MfaStateMachineService;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfTokenRepository;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class SecurityContextRepositoryAuditRegressionTest {

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @SuppressWarnings("unchecked")
    void passkeyFilterCustomizerBindsChainRepositoryAndRespectsHostOwnedConversion() throws Exception {
        WebAuthnAuthenticationFilter filter = new WebAuthnAuthenticationFilter();
        DefaultSecurityFilterChain chain = new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE, filter);
        AuthenticationFlowConfig flow = mock(AuthenticationFlowConfig.class);
        when(flow.getTypeName()).thenReturn("passkey");
        when(flow.getStateConfig()).thenReturn(new StateConfig("session", StateType.SESSION));

        ApplicationContext appContext = mock(ApplicationContext.class);
        ObjectProvider<UserDetailsService> stores = mock(ObjectProvider.class);
        when(stores.getIfUnique()).thenReturn(mock(UserDetailsService.class));
        when(appContext.getBeanProvider(UserDetailsService.class)).thenReturn(stores);
        when(appContext.getBean(AuthContextProperties.class)).thenReturn(new AuthContextProperties());
        when(appContext.getBean(OAuth2SingleAuthSuccessHandler.class)).thenReturn(mock(OAuth2SingleAuthSuccessHandler.class));
        when(appContext.getBean(OAuth2SingleAuthFailureHandler.class)).thenReturn(mock(OAuth2SingleAuthFailureHandler.class));
        when(appContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty(ContexaOperatingProfile.PROP_OWNERSHIP, "HOST_OWNED"));

        SecurityContextRepository adminRepo = mock(SecurityContextRepository.class);
        new PasskeyFilterCustomizer().replaceHandlers(chain, flow, appContext, false, null, adminRepo);

        assertThat(ReflectionTestUtils.getField(filter, "securityContextRepository")).isSameAs(adminRepo);

        PublicKeyCredentialUserEntity entity = ImmutablePublicKeyCredentialUserEntity.builder()
                .id(new Bytes("u1".getBytes(StandardCharsets.UTF_8)))
                .name("alice")
                .displayName("Alice")
                .build();
        Authentication passkeyAuth = new TestingAuthenticationToken(entity, null, "ROLE_USER");
        AtomicReference<Authentication> receivedHost = new AtomicReference<>();
        AuthenticationSuccessHandler hostWrapped = PasskeyAuthentications.asContexaAccountFirst(
                (req, res, auth) -> receivedHost.set(auth), false, adminRepo);
        hostWrapped.onAuthenticationSuccess(new MockHttpServletRequest(), new MockHttpServletResponse(), passkeyAuth);
        assertThat(receivedHost.get().getPrincipal()).isSameAs(entity);
        verify(adminRepo, never()).saveContext(any(), any(), any());

        AtomicReference<Authentication> receivedContexa = new AtomicReference<>();
        AuthenticationSuccessHandler contexaWrapped = PasskeyAuthentications.asContexaAccountFirst(
                (req, res, auth) -> receivedContexa.set(auth), true, adminRepo);
        contexaWrapped.onAuthenticationSuccess(new MockHttpServletRequest(), new MockHttpServletResponse(), passkeyAuth);
        assertThat(receivedContexa.get().getPrincipal()).isInstanceOf(UnifiedCustomUserDetails.class);
        verify(adminRepo).saveContext(any(), any(), any());
    }

    @Test
    void mfaFactorSuccessHandlerSkipsContexaAccountConversionForHostOwnedNonConsole() {
        ApplicationContext hostContext = mock(ApplicationContext.class);
        when(hostContext.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty(ContexaOperatingProfile.PROP_OWNERSHIP, "HOST_OWNED"));
        MfaFactorProcessingSuccessHandler handler = new MfaFactorProcessingSuccessHandler(
                mock(MfaStateMachineIntegrator.class), mock(AuthResponseWriter.class), new AuthContextProperties(),
                mock(MfaSessionRepository.class), mock(TokenService.class), mock(AuthUrlProvider.class),
                mock(MfaFlowUrlRegistry.class), mock(ZeroTrustEventPublisher.class),
                mock(ZeroTrustActionRepository.class), mock(SecurityLearningService.class), hostContext,
                mock(IBlockedUserRecorder.class), mock(BlockMfaStateStore.class),
                mock(CentralAuditFacade.class), mock(BlockingSignalBroadcaster.class));

        PublicKeyCredentialUserEntity entity = ImmutablePublicKeyCredentialUserEntity.builder()
                .id(new Bytes("u1".getBytes(StandardCharsets.UTF_8)))
                .name("alice")
                .displayName("Alice")
                .build();
        Authentication passkeyAuth = new TestingAuthenticationToken(entity, null, "ROLE_USER");

        Authentication hostResult = ReflectionTestUtils.invokeMethod(
                handler, "replaceWithSerializableAuthentication", passkeyAuth, new MockHttpServletRequest());
        assertThat(hostResult.getPrincipal()).isSameAs(entity);

        MockHttpServletRequest consoleReq = new MockHttpServletRequest();
        ConsoleSession.mark(consoleReq);
        Authentication consoleResult = ReflectionTestUtils.invokeMethod(
                handler, "replaceWithSerializableAuthentication", passkeyAuth, consoleReq);
        assertThat(consoleResult.getPrincipal()).isInstanceOf(UnifiedCustomUserDetails.class);
    }

    @Test
    @SuppressWarnings("unchecked")
    void logoutStrategiesAndPendingFilterIsolateConsoleAndApplicationRealms() throws Exception {
        OAuth2LogoutStrategy oauth2Logout = new OAuth2LogoutStrategy(
                mock(TokenService.class), mock(DeviceAwareOAuth2AuthorizationService.class),
                mock(ExchangedTokensOfASignOut.class));
        MockHttpServletRequest consoleReq = new MockHttpServletRequest();
        ConsoleSession.mark(consoleReq);
        assertThat(oauth2Logout.supports(consoleReq, null)).isFalse();

        TokenService tokenService = mock(TokenService.class);
        CompositeLogoutHandler composite = new CompositeLogoutHandler(
                List.of(mock(LogoutStrategy.class)), tokenService, mock(ZeroTrustSecurityService.class), null);
        composite.logout(consoleReq, new MockHttpServletResponse(), null);
        verify(tokenService, never()).prepareClearTokens();

        MfaSessionRepository mfaRepo = mock(MfaSessionRepository.class);
        ObjectProvider<MfaSessionRepository> mfaRepoProvider = mock(ObjectProvider.class);
        when(mfaRepoProvider.getIfAvailable()).thenReturn(mfaRepo);
        ObjectProvider<MfaStateMachineService> smProvider = mock(ObjectProvider.class);
        MfaFlowLogoutStrategy mfaLogout = new MfaFlowLogoutStrategy(mfaRepoProvider, smProvider);

        MockHttpSession appPendingSession = new MockHttpSession();
        consoleReq.setSession(appPendingSession);
        MfaPendingSessionMarker.mark(consoleReq, "mfa", StateType.SESSION);
        mfaLogout.execute(consoleReq, new MockHttpServletResponse(), null);
        verify(mfaRepo, never()).removeSession(any(), any(), any());

        MockHttpServletRequest appReqWithAdminPending = new MockHttpServletRequest("GET", "/app/home");
        MockHttpSession adminPendingSession = new MockHttpSession();
        appReqWithAdminPending.setSession(adminPendingSession);
        MfaPendingSessionMarker.mark(appReqWithAdminPending, ContexaSignInRealm.adminFlowTypeName(), StateType.SESSION);
        mfaLogout.execute(appReqWithAdminPending, new MockHttpServletResponse(), null);
        verify(mfaRepo, never()).removeSession(any(), any(), any());

        MfaPendingAccessControlFilter pendingFilter = new MfaPendingAccessControlFilter(
                mock(AuthUrlProvider.class), mock(MfaFlowUrlRegistry.class),
                mfaRepo, mock(AuthResponseWriter.class), "/error");
        SecurityContextHolder.setContext(new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))));
        FilterChain chain = mock(FilterChain.class);
        pendingFilter.doFilter(consoleReq, new MockHttpServletResponse(), chain);
        verify(chain).doFilter(eq(consoleReq), any());

        SessionLogoutStrategy sessionLogout = new SessionLogoutStrategy(
                mock(CsrfTokenRepository.class), new AuthContextProperties());
        MockHttpSession shared = new MockHttpSession();
        String sharedInitialId = shared.getId();
        shared.setAttribute(ContexaAdminRealm.CONTEXT_KEY, "admin-ctx");
        shared.setAttribute(SessionAccountRefresher.versionAttribute(ContexaAdminRealm.CONTEXT_KEY), 3L);
        shared.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, "app-ctx");
        MockHttpServletRequest sharedConsoleLogout = new MockHttpServletRequest("POST", "/contexa/admin/logout");
        ConsoleSession.mark(sharedConsoleLogout);
        sharedConsoleLogout.setSession(shared);
        MfaPendingSessionMarker.mark(sharedConsoleLogout, "mfa", StateType.SESSION);
        sessionLogout.execute(sharedConsoleLogout, new MockHttpServletResponse(), null);
        assertThat(shared.isInvalid()).isFalse();
        assertThat(shared.getAttribute(ContexaAdminRealm.CONTEXT_KEY)).isNull();
        assertThat(shared.getAttribute(SessionAccountRefresher.versionAttribute(ContexaAdminRealm.CONTEXT_KEY))).isNull();
        assertThat(shared.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isEqualTo("app-ctx");
        assertThat(MfaPendingSessionMarker.getPendingFlowTypeName(sharedConsoleLogout)).isEqualTo("mfa");

        shared.setAttribute(ContexaAdminRealm.CONTEXT_KEY, "admin-ctx");
        MockHttpServletRequest sharedAppLogout = new MockHttpServletRequest("POST", "/logout");
        sharedAppLogout.setSession(shared);
        sessionLogout.execute(sharedAppLogout, new MockHttpServletResponse(), null);
        assertThat(shared.isInvalid()).isFalse();
        assertThat(shared.getId()).isNotEqualTo(sharedInitialId);
        assertThat(shared.getAttribute(ContexaAdminRealm.CONTEXT_KEY)).isEqualTo("admin-ctx");
        assertThat(shared.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isNull();
        assertThat(sharedAppLogout.getAttribute(SessionLogoutStrategy.INVALIDATED_SESSION_ID_ATTRIBUTE))
                .isEqualTo(sharedInitialId);
    }

    @Test
    void zeroTrustLogoutStrategyInvalidatesJtiAndRecordedSessionId() {
        ZeroTrustSecurityService zt = mock(ZeroTrustSecurityService.class);
        ZeroTrustLogoutStrategy strategy = new ZeroTrustLogoutStrategy(zt, null);
        Authentication auth = new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")));

        MockHttpServletRequest jtiReq = new MockHttpServletRequest("POST", "/logout");
        jtiReq.setAttribute(OAuth2LogoutStrategy.LOGOUT_TOKEN_ID_ATTRIBUTE, "jti-123");
        strategy.execute(jtiReq, new MockHttpServletResponse(), auth);
        verify(zt).cleanupOnLogout("alice", "jti-123");
        verify(zt).invalidateSession("jti-123", "alice", "User logout");

        MockHttpServletRequest sidOnlyReq = new MockHttpServletRequest("POST", "/logout");
        sidOnlyReq.setAttribute(OAuth2LogoutStrategy.LOGOUT_SESSION_ID_ATTRIBUTE, "sid-only");
        strategy.execute(sidOnlyReq, new MockHttpServletResponse(), auth);
        verify(zt).cleanupOnLogout("alice", "sid-only");
        verify(zt, never()).invalidateSession(eq("sid-only"), any(), any());

        MockHttpServletRequest sessionReq = new MockHttpServletRequest("POST", "/logout");
        sessionReq.setAttribute(SessionLogoutStrategy.INVALIDATED_SESSION_ID_ATTRIBUTE, "sess-ended");
        strategy.execute(sessionReq, new MockHttpServletResponse(), auth);
        verify(zt).invalidateSession("sess-ended", "alice", "User logout");
    }

    @Test
    @SuppressWarnings("unchecked")
    void oauth2ConfigurerFailsFastWithoutRepositoryAndRegistrarRestoresSessionRepository() throws Exception {
        HttpSecurity httpNoCtx = mock(HttpSecurity.class);
        OAuth2StateConfigurer noCtx = new OAuth2StateConfigurer(OAuth2ServerMode.RESOURCE_SERVER);
        noCtx.setBuilder(httpNoCtx);
        when(httpNoCtx.oauth2ResourceServer(any())).thenReturn(httpNoCtx);
        assertThatThrownBy(() -> noCtx.init(httpNoCtx)).isInstanceOf(IllegalStateException.class);

        HttpSecurity httpNoBean = mock(HttpSecurity.class);
        ApplicationContext emptyCtx = mock(ApplicationContext.class);
        when(httpNoBean.getSharedObject(ApplicationContext.class)).thenReturn(emptyCtx);
        when(emptyCtx.getBean(AuthContextProperties.class)).thenReturn(new AuthContextProperties());
        when(emptyCtx.getBeanNamesForType(BearerTokenResolver.class)).thenReturn(new String[0]);
        when(emptyCtx.getBeanProvider(BearerTokenResolver.class)).thenReturn(mock(ObjectProvider.class));
        when(emptyCtx.containsBean(AIOAuth2SecurityContextRepository.BEAN_NAME)).thenReturn(false);
        when(httpNoBean.oauth2ResourceServer(any())).thenReturn(httpNoBean);
        OAuth2StateConfigurer noBean = new OAuth2StateConfigurer(OAuth2ServerMode.RESOURCE_SERVER);
        noBean.setBuilder(httpNoBean);
        assertThatThrownBy(() -> noBean.init(httpNoBean)).isInstanceOf(NoSuchBeanDefinitionException.class);

        HttpSecurity httpSession = mock(HttpSecurity.class);
        ApplicationContext ctx = mock(ApplicationContext.class);
        AISessionSecurityContextRepository aiRepo = mock(AISessionSecurityContextRepository.class);
        when(ctx.containsBean(AISessionSecurityContextRepository.BEAN_NAME)).thenReturn(true);
        when(ctx.getBean(AISessionSecurityContextRepository.BEAN_NAME)).thenReturn(aiRepo);
        when(httpSession.getSharedObject(SecurityContextRepository.class))
                .thenReturn(new HttpSessionSecurityContextRepository());
        AuthenticationFlowConfig flow = mock(AuthenticationFlowConfig.class);
        when(flow.getTypeName()).thenReturn("form");
        when(flow.getStateConfig()).thenReturn(new StateConfig("session", StateType.SESSION));

        ReflectionTestUtils.invokeMethod(
                SecurityFilterChainRegistrar.class, "ensureSessionSecurityContextRepository",
                httpSession, flow, ctx);

        verify(httpSession).setSharedObject(SecurityContextRepository.class, aiRepo);
    }
}
