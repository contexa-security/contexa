/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexacore.security;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.domain.UserDto;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.MfaPendingSession;
import io.contexa.contexacommon.security.UnifiedCustomUserDetails;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacore.autonomous.blocking.InMemoryBlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.utils.ThreatScoreUtil;
import io.contexa.contexacore.properties.SecuritySessionProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.security.async.AsyncSecurityContextProvider;
import io.contexa.contexacore.security.session.InMemorySessionIdResolver;
import io.contexa.contexacore.security.zerotrust.InMemoryZeroTrustSecurityService;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpSession;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.authentication.RememberMeAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.context.HttpRequestResponseHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.test.util.ReflectionTestUtils;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AISessionAndOAuth2AuditRegressionTest {

    private static final String ADMIN_CONTEXT_KEY = "CONTEXA_ADMIN_SECURITY_CONTEXT";

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    private SecurityZeroTrustProperties enabledProperties() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.setEnabled(true);
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        return properties;
    }

    @Test
    void separateAdminLogoutPreservesSharedSessionAndAllowsAdminReLogin() {
        SecurityZeroTrustProperties properties = enabledProperties();
        InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                mock(ThreatScoreUtil.class), properties,
                new InMemoryZeroTrustActionRepository(), new InMemoryBlockingSignalBroadcaster());
        AISecurityContextSupport support = new AISecurityContextSupport(
                properties, service, new InMemorySessionIdResolver(new SecuritySessionProperties()));

        AISessionSecurityContextRepository appRepo = new AISessionSecurityContextRepository(support, null, null);
        AISessionSecurityContextRepository adminRepo = new AISessionSecurityContextRepository(support, null, null);
        adminRepo.setSpringSecurityContextKey(ADMIN_CONTEXT_KEY);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockHttpSession session = new MockHttpSession();
        String initialId = session.getId();
        request.setSession(session);

        Authentication appAuth = new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        Authentication adminAuth = new UsernamePasswordAuthenticationToken(
                "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));

        appRepo.saveContext(new SecurityContextImpl(appAuth), request, response);
        adminRepo.saveContext(new SecurityContextImpl(adminAuth), request, response);

        adminRepo.saveContext(new SecurityContextImpl(), request, response);

        assertThat(session.isInvalid()).isFalse();
        assertThat(session.getId()).isNotEqualTo(initialId);
        assertThat(session.getAttribute(ADMIN_CONTEXT_KEY)).isNull();
        assertThat(appRepo.loadDeferredContext(request).get().getAuthentication().getName()).isEqualTo("alice");
        assertThat(service.isSessionInvalidated(initialId)).isFalse();
        assertThat(service.isSessionInvalidated(ADMIN_CONTEXT_KEY + ":" + initialId)).isTrue();

        Authentication reLoginAdmin = new UsernamePasswordAuthenticationToken(
                "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN")));
        adminRepo.saveContext(new SecurityContextImpl(reLoginAdmin), request, response);
        assertThat(adminRepo.loadDeferredContext(request).get().getAuthentication().getName()).isEqualTo("admin");
    }

    @Test
    void separateAdminEndSessionOnInvalidationPreservesApplicationContext() {
        SecurityZeroTrustProperties properties = enabledProperties();
        InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                mock(ThreatScoreUtil.class), properties,
                new InMemoryZeroTrustActionRepository(), new InMemoryBlockingSignalBroadcaster());
        AISecurityContextSupport support = new AISecurityContextSupport(
                properties, service, new InMemorySessionIdResolver(new SecuritySessionProperties()));

        AISessionSecurityContextRepository appRepo = new AISessionSecurityContextRepository(support, null, null);
        AISessionSecurityContextRepository adminRepo = new AISessionSecurityContextRepository(support, null, null);
        adminRepo.setSpringSecurityContextKey(ADMIN_CONTEXT_KEY);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/contexa/admin");
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                        "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")))));
        session.setAttribute(ADMIN_CONTEXT_KEY,
                new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                        "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN")))));

        service.invalidateSession(ADMIN_CONTEXT_KEY + ":" + session.getId(), "console::admin", "forced");

        assertThat(adminRepo.loadDeferredContext(request).get().getAuthentication()).isNull();
        assertThat(session.isInvalid()).isFalse();
        assertThat(session.getAttribute(ADMIN_CONTEXT_KEY)).isNull();
        assertThat(appRepo.loadDeferredContext(request).get().getAuthentication().getName()).isEqualTo("alice");
    }

    @Test
    void sessionAccountRefresherTracksVersionPerContextKeyAndPreservesRememberMe() {
        SecurityContextDataStore store = mock(SecurityContextDataStore.class);
        AtomicLong version = new AtomicLong(1L);
        when(store.authoritiesVersion()).thenAnswer(inv -> version.get());

        UserDetailsService accounts = username -> new UnifiedCustomUserDetails(
                UserDto.builder().username(username).password("pw").enabled(true).build(),
                Set.of(new SimpleGrantedAuthority("ROLE_REFRESHED")));

        SessionAccountRefresher refresher = new SessionAccountRefresher(store, accounts);
        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpSession session = new MockHttpSession();
        request.setSession(session);

        refresher.signedIn(request, HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
        refresher.signedIn(request, ADMIN_CONTEXT_KEY);

        UnifiedCustomUserDetails initialUser = new UnifiedCustomUserDetails(
                UserDto.builder().username("alice").password("pw").enabled(true).build(),
                Set.of(new SimpleGrantedAuthority("ROLE_USER")));
        RememberMeAuthenticationToken rememberMe = new RememberMeAuthenticationToken(
                "secret-key", initialUser, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        int expectedKeyHash = rememberMe.getKeyHash();

        SecurityContext appCtx = new SecurityContextImpl(rememberMe);
        SecurityContext adminCtx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                new UnifiedCustomUserDetails(
                        UserDto.builder().username("admin").password("pw").enabled(true).build(),
                        Set.of(new SimpleGrantedAuthority("ROLE_ADMIN"))),
                "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));

        version.set(2L);
        assertThat(refresher.refresh(appCtx, request,
                HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY))
                .isEqualTo(SessionAccountRefresher.Outcome.REFRESHED);

        assertThat(appCtx.getAuthentication()).isInstanceOf(RememberMeAuthenticationToken.class);
        RememberMeAuthenticationToken refreshedRememberMe = (RememberMeAuthenticationToken) appCtx.getAuthentication();
        assertThat(refresherVersion(session, HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY))
                .isEqualTo(2L);
        assertThat(refresherVersion(session, ADMIN_CONTEXT_KEY)).isEqualTo(1L);
        assertThat(refreshedRememberMe.getKeyHash()).isEqualTo(expectedKeyHash);
        assertThat(refreshedRememberMe.getAuthorities()).extracting("authority")
                .containsExactly("ROLE_REFRESHED");

        assertThat(refresher.refresh(adminCtx, request, ADMIN_CONTEXT_KEY))
                .isEqualTo(SessionAccountRefresher.Outcome.REFRESHED);
        assertThat(refresherVersion(session, ADMIN_CONTEXT_KEY)).isEqualTo(2L);
    }

    private static Object refresherVersion(HttpSession session, String contextKey) {
        return session.getAttribute(SessionAccountRefresher.versionAttribute(contextKey));
    }

    @Test
    void staleSessionCookieWithoutServerSessionDoesNotBlockNewLoginOrPoisonTracking() {
        SecurityZeroTrustProperties properties = enabledProperties();
        SecuritySessionProperties sessionProperties = new SecuritySessionProperties();
        ZeroTrustSecurityService service = mock(ZeroTrustSecurityService.class);
        when(service.isSessionInvalidated("stale-cookie-id")).thenReturn(true);
        SecurityContextDataStore store = mock(SecurityContextDataStore.class);

        AISessionSecurityContextRepository repository = new AISessionSecurityContextRepository(
                new AISecurityContextSupport(properties, service, new InMemorySessionIdResolver(sessionProperties)),
                store, null);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
        request.setCookies(new Cookie(sessionProperties.getCookie().getName(), "stale-cookie-id"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        assertThat(repository.loadDeferredContext(request).get().getAuthentication()).isNull();
        verify(service, never()).isSessionInvalidated("stale-cookie-id");

        Authentication auth = new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        repository.saveContext(new SecurityContextImpl(auth), request, response);

        HttpSession created = request.getSession(false);
        assertThat(created).isNotNull();
        assertThat(created.getId()).isNotEqualTo("stale-cookie-id");
        verify(store).trackUserSession("alice", created.getId());
        verify(store, never()).trackUserSession(any(), eq("stale-cookie-id"));
    }

    @Test
    void zeroTrustAdjustmentUsesRequestScopedCopySoOriginalAuthoritiesRecover() {
        SecurityZeroTrustProperties properties = enabledProperties();
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.saveAction("alice", ZeroTrustAction.CHALLENGE, Map.of());
        InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                mock(ThreatScoreUtil.class), properties, actions, new InMemoryBlockingSignalBroadcaster());
        AISessionSecurityContextRepository repository = new AISessionSecurityContextRepository(
                new AISecurityContextSupport(properties, service, new InMemorySessionIdResolver(new SecuritySessionProperties())),
                null, null);

        Authentication original = new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")));
        SecurityContext stored = new SecurityContextImpl(original);
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, stored);

        MockHttpServletRequest challengeReq = new MockHttpServletRequest("GET", "/orders");
        challengeReq.setSession(session);
        SecurityContext challengeCtx = repository.loadDeferredContext(challengeReq).get();
        assertThat(challengeCtx).isNotSameAs(stored);
        assertThat(challengeCtx.getAuthentication().getAuthorities()).extracting("authority")
                .contains(ZeroTrustAction.CHALLENGE.getGrantedAuthority());
        assertThat(stored.getAuthentication().getAuthorities()).extracting("authority")
                .containsExactly("ROLE_USER");

        actions.saveAction("alice", ZeroTrustAction.ALLOW, Map.of());
        service.invalidateDecisionCache("alice");

        MockHttpServletRequest allowReq = new MockHttpServletRequest("GET", "/orders");
        allowReq.setSession(session);
        SecurityContext allowCtx = repository.loadDeferredContext(allowReq).get();
        assertThat(allowCtx.getAuthentication().getAuthorities()).extracting("authority")
                .containsExactly("ROLE_USER");
    }

    @Test
    @SuppressWarnings("deprecation")
    void deprecatedLoadContextAlsoRejectsInvalidatedSessions() {
        SecurityZeroTrustProperties properties = enabledProperties();
        InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                mock(ThreatScoreUtil.class), properties,
                new InMemoryZeroTrustActionRepository(), new InMemoryBlockingSignalBroadcaster());
        AISessionSecurityContextRepository repository = new AISessionSecurityContextRepository(
                new AISecurityContextSupport(properties, service, new InMemorySessionIdResolver(new SecuritySessionProperties())),
                null, null);

        MockHttpSession session = new MockHttpSession();
        session.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                        "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")))));
        service.invalidateSession(session.getId(), "alice", "forced");

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setSession(session);
        SecurityContext loaded = repository.loadContext(new HttpRequestResponseHolder(request, new MockHttpServletResponse()));
        assertThat(loaded.getAuthentication()).isNull();
        assertThat(session.isInvalid()).isTrue();
    }

    @Test
    void mfaPendingDelaysTrackingUntilFinalizingAndUpdateCacheHonorsConfiguredInterval() {
        SecurityZeroTrustProperties properties = enabledProperties();
        properties.getRedis().setUpdateIntervalSeconds(600);
        SecurityContextDataStore store = mock(SecurityContextDataStore.class);
        AsyncSecurityContextProvider asyncProvider = mock(AsyncSecurityContextProvider.class);
        AISessionSecurityContextRepository repository = new AISessionSecurityContextRepository(
                new AISecurityContextSupport(properties, mock(ZeroTrustSecurityService.class), null),
                store, asyncProvider);

        @SuppressWarnings("unchecked")
        Cache<String, Instant> cache = (Cache<String, Instant>) ReflectionTestUtils.getField(
                repository, "lastRedisUpdateCache");
        assertThat(cache).isNotNull();
        assertThat(cache.policy().expireAfterWrite().orElseThrow().getExpiresAfter(TimeUnit.SECONDS))
                .isEqualTo(600L);

        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mfa/login");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockHttpSession session = new MockHttpSession();
        session.setAttribute(MfaPendingSession.ATTRIBUTE, "mfa");
        request.setSession(session);
        Authentication auth = new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER")));

        repository.saveContext(new SecurityContextImpl(auth), request, response);
        verify(store, never()).trackUserSession(any(), any());
        verify(asyncProvider, never()).saveAuthenticationForAsync(any(), any());

        request.setAttribute(MfaPendingSession.FINALIZING_ATTRIBUTE, Boolean.TRUE);
        repository.saveContext(new SecurityContextImpl(auth), request, response);
        verify(store).trackUserSession("alice", session.getId());
        verify(asyncProvider).saveAuthenticationForAsync(auth, session.getId());
    }

    @Test
    void shadowAndDisabledModesSkipAuthorityMutationButKeepSessionTracking() {
        for (SecurityZeroTrustProperties.EnforcementMode mode : List.of(
                SecurityZeroTrustProperties.EnforcementMode.SHADOW,
                SecurityZeroTrustProperties.EnforcementMode.DISABLED)) {
            SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
            properties.setEnabled(true);
            properties.setMode(mode);
            InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
            actions.saveAction("alice", ZeroTrustAction.BLOCK, Map.of());
            InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                    mock(ThreatScoreUtil.class), properties, actions, new InMemoryBlockingSignalBroadcaster());

            SecurityContext ctx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                    "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER"))));
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
            service.applyZeroTrustToContext(ctx, "alice", "sess-" + mode.name(), request);

            assertThat(ctx.getAuthentication().getAuthorities()).extracting("authority")
                    .containsExactly("ROLE_USER");
            assertThat(request.getAttribute("contexa.zeroTrustAction")).isNull();

            service.invalidateAllUserSessions("alice", "forced");
            assertThat(service.isSessionInvalidated("sess-" + mode.name())).isTrue();
        }
    }

    @Test
    void sessionTrackingIsolatesConsoleAdminAndNormalizesUserCase() {
        SecurityZeroTrustProperties properties = enabledProperties();
        InMemoryZeroTrustSecurityService service = new InMemoryZeroTrustSecurityService(
                mock(ThreatScoreUtil.class), properties,
                new InMemoryZeroTrustActionRepository(), new InMemoryBlockingSignalBroadcaster());

        MockHttpServletRequest consoleReq = new MockHttpServletRequest("GET", "/contexa/admin");
        ConsoleSession.mark(consoleReq);
        SecurityContext consoleCtx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))));
        service.applyZeroTrustToContext(consoleCtx, "admin", "console-sess", consoleReq);

        SecurityContext hostAdminCtx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                "admin", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER"))));
        service.applyZeroTrustToContext(hostAdminCtx, "admin", "host-admin-sess",
                new MockHttpServletRequest("GET", "/app"));

        service.invalidateAllUserSessions("admin", "host-forced");
        assertThat(service.isSessionInvalidated("host-admin-sess")).isTrue();
        assertThat(service.isSessionInvalidated("console-sess")).isFalse();

        SecurityContext mixedCaseCtx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                "Alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER"))));
        service.applyZeroTrustToContext(mixedCaseCtx, "Alice", "alice-sess",
                new MockHttpServletRequest("GET", "/app"));
        service.invalidateAllUserSessions("alice", "case-insensitive-forced");
        assertThat(service.isSessionInvalidated("alice-sess")).isTrue();
    }

    @Test
    void oauth2RepositoryPrefersContexaIdentityAndFilterClearsRequestAttributeAndRejectsNullRepo() throws Exception {
        assertThatThrownBy(() -> new AIOAuth2ZeroTrustFilter(null))
                .isInstanceOf(IllegalArgumentException.class);

        SecurityZeroTrustProperties properties = enabledProperties();
        ZeroTrustSecurityService service = mock(ZeroTrustSecurityService.class);
        AIOAuth2SecurityContextRepository repository = new AIOAuth2SecurityContextRepository(
                new AISecurityContextSupport(properties, service, null));

        Jwt jwt = Jwt.withTokenValue("tok").header("alg", "none")
                .claim("sub", "jwt-sub").claim("jti", "jti-1").build();
        JwtAuthenticationToken auth = new JwtAuthenticationToken(
                jwt, List.of(new SimpleGrantedAuthority("SCOPE_read")));
        SecurityContextHolder.setContext(new SecurityContextImpl(auth));

        ContexaIdentity resolved = mock(ContexaIdentity.class);
        when(resolved.isResolved()).thenReturn(true);
        when(resolved.getUserId()).thenReturn("mapped-alice");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/orders");
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, resolved);

        repository.applyZeroTrustToCurrentContext(request);
        verify(service).applyZeroTrustToContext(any(), eq("mapped-alice"), eq("jti-1"), eq(request));

        AIOAuth2SecurityContextRepository rejectingRepo = mock(AIOAuth2SecurityContextRepository.class);
        doThrow(new InvalidBearerTokenException("revoked"))
                .when(rejectingRepo).applyZeroTrustToCurrentContext(any());
        AIOAuth2ZeroTrustFilter filter = new AIOAuth2ZeroTrustFilter(rejectingRepo);
        request.setAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME,
                SecurityContextHolder.getContext());
        MockHttpServletResponse response = new MockHttpServletResponse();
        FilterChain chain = mock(FilterChain.class);

        filter.doFilter(request, response, chain);

        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(request.getAttribute(RequestAttributeSecurityContextRepository.DEFAULT_REQUEST_ATTR_NAME)).isNull();
        verify(chain, never()).doFilter(any(), any());
    }
}
