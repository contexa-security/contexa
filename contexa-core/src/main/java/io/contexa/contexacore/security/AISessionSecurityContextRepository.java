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
package io.contexa.contexacore.security;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacommon.security.MfaPendingSession;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.security.async.AsyncSecurityContextProvider;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.DeferredSecurityContext;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpRequestResponseHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.util.StringUtils;

import java.time.Instant;
import java.util.concurrent.TimeUnit;

/**
 * Session-based SecurityContextRepository with Zero Trust integration.
 * Applies Zero Trust verification during DeferredSecurityContext loading
 * for session-managed authentication flows (Form Login, MFA, etc.).
 *
 * @see AISecurityContextSupport
 * @see AIOAuth2SecurityContextRepository
 */
@Slf4j
public class AISessionSecurityContextRepository extends HttpSessionSecurityContextRepository
        implements AISecurityContextRepository {

    /** The bean of the repository of the application's users' flows; Contexa's code takes it by this name. */
    public static final String BEAN_NAME = "contexaAiSessionSecurityContextRepository";

    /** The bean of the repository of Contexa's administrators' flow, stored under its own session attribute. */
    public static final String ADMIN_BEAN_NAME = "contexaAdminSessionSecurityContextRepository";

    private static final String CONTEXT_KEY = "SPRING_SECURITY_CONTEXT";

    private final AISecurityContextSupport support;
    private final SecurityContextDataStore securityContextDataStore;
    private final AsyncSecurityContextProvider asyncSecurityContextProvider;

    private final Cache<String, Boolean> invalidatedSessionsCache;
    private final Cache<String, Instant> lastRedisUpdateCache;
    private final Cache<String, String> previousAuthCache;
    private SessionAccountRefresher accountRefresher;
    /** The session attribute this repository keeps its context in, read where it is written again. */
    private String contextKey = CONTEXT_KEY;

    public AISessionSecurityContextRepository(
            AISecurityContextSupport support,
            @Nullable SecurityContextDataStore securityContextDataStore,
            @Nullable AsyncSecurityContextProvider asyncSecurityContextProvider) {
        super();
        this.support = support;
        this.securityContextDataStore = securityContextDataStore;
        this.asyncSecurityContextProvider = asyncSecurityContextProvider;
        this.setAllowSessionCreation(true);
        this.setDisableUrlRewriting(true);
        this.setSpringSecurityContextKey(CONTEXT_KEY);

        SecurityZeroTrustProperties properties = support.getProperties();
        this.invalidatedSessionsCache = ContexaCaffeine.newBuilder()
                .maximumSize(10000)
                .expireAfterWrite(properties.getCache().getInvalidatedTtlMinutes(), TimeUnit.MINUTES)
                .build();

        long updateCacheTtlSeconds = Math.max(300L, properties.getRedis().getUpdateIntervalSeconds());
        this.lastRedisUpdateCache = ContexaCaffeine.newBuilder()
                .maximumSize(10000)
                .expireAfterWrite(updateCacheTtlSeconds, TimeUnit.SECONDS)
                .build();

        this.previousAuthCache = ContexaCaffeine.newBuilder()
                .maximumSize(10000)
                .expireAfterAccess(properties.getCache().getSessionTtlMinutes(), TimeUnit.MINUTES)
                .build();
    }

    /** Keeps open sessions in step with their accounts; without it a session keeps what it signed in with. */
    /** A repository of Contexa's administrators keeps its context under a key of its own, apart from the application's. */
    @Override
    public void setSpringSecurityContextKey(String springSecurityContextKey) {
        super.setSpringSecurityContextKey(springSecurityContextKey);
        this.contextKey = springSecurityContextKey;
    }

    public void setAccountRefresher(SessionAccountRefresher accountRefresher) {
        this.accountRefresher = accountRefresher;
    }

    @Override
    @SuppressWarnings("deprecation")
    public SecurityContext loadContext(HttpRequestResponseHolder requestResponseHolder) {
        SecurityContext context = super.loadContext(requestResponseHolder);
        if (!support.isEnabled()) {
            return context;
        }
        return evaluateLoadedContext(context, requestResponseHolder.getRequest()).context();
    }

    @Override
    public DeferredSecurityContext loadDeferredContext(HttpServletRequest request) {
        DeferredSecurityContext parentContext = super.loadDeferredContext(request);
        if (!support.isEnabled()) {
            return parentContext;
        }
        return new ZeroTrustDeferredSecurityContext(parentContext, request);
    }

    @Override
    public void saveContext(SecurityContext context, HttpServletRequest request, HttpServletResponse response) {
        String existingSessionId = currentSessionId(request);
        Authentication incomingAuth = context.getAuthentication();
        if (support.isEnabled() && existingSessionId != null && isInvalidated(existingSessionId)) {
            if (!isSeparateContext() || !support.isActuallyAuthenticated(incomingAuth) || !rotateSharedSessionId(request)) {
                return;
            }
        }

        super.saveContext(context, request, response);

        String sessionId = currentSessionId(request);
        if (support.isEnabled() && sessionId != null) {
            Authentication auth = context.getAuthentication();

            try {
                if (support.isActuallyAuthenticated(auth)) {
                    if (MfaPendingSession.isAwaitingCompletion(request)) {
                        return;
                    }
                    if (accountRefresher != null) {
                        accountRefresher.signedIn(request, contextKey);
                    }
                    String userId = resolveUserId(request, auth);
                    String scopedKey = invalidationKey(sessionId);
                    previousAuthCache.put(scopedKey, userId);
                    if (!isSeparateContext()) {
                        saveAsyncAuthenticationContext(auth, sessionId);
                    }

                    if (support.getProperties().getSession().isTrackingEnabled() && shouldUpdateRedis(scopedKey)) {
                        trackSessionInRedis(scopedUserKey(userId), sessionId);
                        lastRedisUpdateCache.put(scopedKey, Instant.now());
                    }

                } else if (isLogoutDetected(auth, sessionId)) {
                    String scopedKey = invalidationKey(sessionId);
                    String previousUserId = previousAuthCache.getIfPresent(scopedKey);
                    if (previousUserId != null) {
                        handleLogout(previousUserId, sessionId, request);
                        previousAuthCache.invalidate(scopedKey);
                    }
                }

            } catch (Exception e) {
                String userId = auth != null ? auth.getName() : "unknown";
                log.error("[ZeroTrust] Error during Zero Trust context update for user: {}", userId, e);
            }
        }
    }

    @Override
    public void invalidateAllUserSessions(String userId, String reason) {
        support.invalidateAllUserSessions(userId, reason);
    }

    private boolean isSeparateContext() {
        return !CONTEXT_KEY.equals(this.contextKey);
    }

    private String invalidationKey(String sessionId) {
        return isSeparateContext() ? this.contextKey + ":" + sessionId : sessionId;
    }

    private String scopedUserKey(String userId) {
        return isSeparateContext() ? ZeroTrustSubject.CONSOLE_KEY + ZeroTrustUserKey.person(userId) : userId;
    }

    @Nullable
    private static String currentSessionId(@Nullable HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        try {
            HttpSession session = request.getSession(false);
            return session != null ? session.getId() : null;
        } catch (IllegalStateException invalidated) {
            return null;
        }
    }

    private static String resolveUserId(@Nullable HttpServletRequest request, Authentication auth) {
        String resolved = ContexaIdentity.userId(request, auth);
        return StringUtils.hasText(resolved) ? resolved : auth.getName();
    }

    private boolean isInvalidated(String sessionId) {
        String key = invalidationKey(sessionId);
        if (Boolean.TRUE.equals(invalidatedSessionsCache.getIfPresent(key))) {
            return true;
        }
        if (support.isSessionInvalidated(key)) {
            invalidatedSessionsCache.put(key, true);
            return true;
        }
        return false;
    }

    private static boolean rotateSharedSessionId(@Nullable HttpServletRequest request) {
        if (request == null) {
            return false;
        }
        try {
            if (request.getSession(false) == null) {
                return false;
            }
            request.changeSessionId();
            return true;
        } catch (IllegalStateException ignored) {
            return false;
        }
    }

    private boolean isLogoutDetected(Authentication auth, String sessionId) {
        String previousUserId = previousAuthCache.getIfPresent(invalidationKey(sessionId));
        if (previousUserId == null) {
            return false;
        }
        return !support.isActuallyAuthenticated(auth);
    }

    private boolean shouldUpdateRedis(String cacheKey) {
        Instant lastUpdate = lastRedisUpdateCache.getIfPresent(cacheKey);
        if (lastUpdate == null) {
            return true;
        }
        return Instant.now().isAfter(lastUpdate.plusSeconds(support.getProperties().getRedis().getUpdateIntervalSeconds()));
    }

    private void trackSessionInRedis(String userId, String sessionId) {
        if (securityContextDataStore == null) {
            return;
        }
        securityContextDataStore.trackUserSession(userId, sessionId);
    }

    private void handleLogout(String userId, String sessionId, HttpServletRequest request) {
        try {
            String key = invalidationKey(sessionId);
            lastRedisUpdateCache.invalidate(key);
            if (!isSeparateContext()) {
                invalidatedSessionsCache.put(key, true);
                removeAsyncAuthenticationContext(userId, sessionId);
                support.invalidateSession(key, userId, "User logout");
            } else if (rotateSharedSessionId(request)) {
                invalidatedSessionsCache.put(key, true);
                support.invalidateSession(key, scopedUserKey(userId), "User logout");
            }
        } catch (Exception e) {
            log.error("[ZeroTrust] Error handling logout for user: {}", userId, e);
        }
    }

    private void saveAsyncAuthenticationContext(Authentication auth, String sessionId) {
        if (asyncSecurityContextProvider != null) {
            try {
                asyncSecurityContextProvider.saveAuthenticationForAsync(auth, sessionId);
            } catch (Exception e) {
                log.error("[ZeroTrust] Failed to save async authentication context", e);
            }
        }
    }

    private void removeAsyncAuthenticationContext(String userId, String sessionId) {
        if (asyncSecurityContextProvider != null) {
            try {
                asyncSecurityContextProvider.removeAuthentication(userId, sessionId);
            } catch (Exception e) {
                log.error("[ZeroTrust] Failed to remove async authentication context for userId: {}", userId, e);
            }
        }
    }

    private record EvaluatedContext(SecurityContext context, boolean generated) {
    }

    private EvaluatedContext evaluateLoadedContext(SecurityContext context, HttpServletRequest request) {
        Authentication auth = context.getAuthentication();
        String existingSessionId = currentSessionId(request);
        if (existingSessionId == null && auth == null) {
            return new EvaluatedContext(context, false);
        }
        String identifier = existingSessionId != null ? existingSessionId : support.resolveIdentifier(request, auth);

        if (identifier != null && isInvalidated(identifier)) {
            return new EvaluatedContext(endSession(identifier, auth, request), true);
        }

        if (auth != null && support.getTrustResolver().isAuthenticated(auth)) {
            if (accountRefresher != null && accountRefresher.refresh(context, request, contextKey)
                    == SessionAccountRefresher.Outcome.ACCOUNT_ENDED) {
                return new EvaluatedContext(endSession(identifier, auth, request), true);
            }
            Authentication currentAuth = context.getAuthentication();
            // Apply Zero Trust adjustments to a request-scoped copy so the SecurityContext kept in HttpSession
            // retains its original Authentication and authorities across restriction/release transitions.
            SecurityContext requestContext = SecurityContextHolder.createEmptyContext();
            requestContext.setAuthentication(currentAuth);
            if (currentAuth != null) {
                String userId = resolveUserId(request, currentAuth);
                support.applyZeroTrust(requestContext, userId, identifier, request);
            }
            return new EvaluatedContext(requestContext, false);
        }

        return new EvaluatedContext(context, false);
    }

    private SecurityContext endSession(@Nullable String identifier, @Nullable Authentication auth,
                                       HttpServletRequest request) {
        if (isSeparateContext()) {
            HttpSession session = request.getSession(false);
            if (session != null) {
                try {
                    session.removeAttribute(contextKey);
                    session.removeAttribute(SessionAccountRefresher.versionAttribute(contextKey));
                } catch (IllegalStateException ignored) {
                    // Another request may have already invalidated this session.
                }
            }
            if (identifier != null) {
                String key = invalidationKey(identifier);
                lastRedisUpdateCache.invalidate(key);
                previousAuthCache.invalidate(key);
                if (rotateSharedSessionId(request)) {
                    invalidatedSessionsCache.put(key, true);
                }
            }
        } else {
            if (identifier != null) {
                invalidatedSessionsCache.put(identifier, true);
                lastRedisUpdateCache.invalidate(identifier);
                previousAuthCache.invalidate(identifier);
                if (auth != null) {
                    removeAsyncAuthenticationContext(auth.getName(), identifier);
                }
            }
            HttpSession session = request.getSession(false);
            if (session != null) {
                try {
                    session.invalidate();
                } catch (IllegalStateException ignored) {
                    // Another request may have already invalidated this session.
                }
            }
        }
        return SecurityContextHolder.createEmptyContext();
    }

    private class ZeroTrustDeferredSecurityContext implements DeferredSecurityContext {
        private final DeferredSecurityContext parentContext;
        private final HttpServletRequest request;
        private SecurityContext cachedContext;
        private boolean loaded = false;
        private boolean generated = false;

        public ZeroTrustDeferredSecurityContext(DeferredSecurityContext parentContext, HttpServletRequest request) {
            this.parentContext = parentContext;
            this.request = request;
        }

        @Override
        public SecurityContext get() {
            if (!loaded) {
                EvaluatedContext evaluated = evaluateLoadedContext(parentContext.get(), request);
                cachedContext = evaluated.context();
                generated = evaluated.generated();
                loaded = true;
            }
            return cachedContext;
        }

        @Override
        public boolean isGenerated() {
            get();
            return generated || parentContext.isGenerated();
        }
    }
}
