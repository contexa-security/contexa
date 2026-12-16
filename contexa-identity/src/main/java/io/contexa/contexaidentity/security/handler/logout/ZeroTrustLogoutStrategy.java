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
package io.contexa.contexaidentity.security.handler.logout;

import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacore.security.session.SessionIdResolver;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.util.StringUtils;

@Slf4j
public class ZeroTrustLogoutStrategy implements LogoutStrategy {

    private final ZeroTrustSecurityService zeroTrustSecurityService;
    private final SessionIdResolver sessionIdResolver;

    public ZeroTrustLogoutStrategy(
            ZeroTrustSecurityService zeroTrustSecurityService,
            SessionIdResolver sessionIdResolver) {
        this.zeroTrustSecurityService = zeroTrustSecurityService;
        this.sessionIdResolver = sessionIdResolver;
    }

    @Override
    public boolean supports(HttpServletRequest request, Authentication authentication) {
        if (authentication != null && authentication.isAuthenticated()) {
            return true;
        }
        return request != null
                && request.getAttribute(OAuth2LogoutStrategy.LOGOUT_PRINCIPAL_ATTRIBUTE) instanceof String principal
                && StringUtils.hasText(principal);
    }

    @Override
    public void execute(HttpServletRequest request, HttpServletResponse response,
                        Authentication authentication) {
        String userId = resolveUserId(request, authentication);
        if (!StringUtils.hasText(userId)) {
            return;
        }
        String sessionId = resolveSessionId(request);
        String tokenId = resolveTokenId(request);
        String invalidatedSessionId = resolveInvalidatedSessionId(request);
        try {
            if (ConsoleSession.of(request)) {
                zeroTrustSecurityService.cleanupConsoleOnLogout(userId, sessionId);
            } else {
                zeroTrustSecurityService.cleanupOnLogout(userId, sessionId);
                if (tokenId != null) {
                    if (!tokenId.equals(sessionId)) {
                        zeroTrustSecurityService.cleanupOnLogout(userId, tokenId);
                    }
                    zeroTrustSecurityService.invalidateSession(tokenId, userId, "User logout");
                }
                if (invalidatedSessionId != null && !invalidatedSessionId.equals(tokenId)) {
                    zeroTrustSecurityService.invalidateSession(invalidatedSessionId, userId, "User logout");
                }
            }
        } catch (Exception e) {
            log.error("[ZeroTrust] Failed to cleanup Redis on logout: userId={}", userId, e);
        }
    }

    private String resolveUserId(HttpServletRequest request, Authentication authentication) {
        if (authentication != null && authentication.isAuthenticated()) {
            String resolved = ContexaIdentity.userId(request, authentication);
            return StringUtils.hasText(resolved) ? resolved : authentication.getName();
        }
        if (request != null
                && request.getAttribute(OAuth2LogoutStrategy.LOGOUT_PRINCIPAL_ATTRIBUTE) instanceof String principal
                && StringUtils.hasText(principal)) {
            return principal;
        }
        return null;
    }

    private String resolveSessionId(HttpServletRequest request) {
        String sessionId = sessionIdResolver != null ? sessionIdResolver.resolve(request) : null;
        if (StringUtils.hasText(sessionId)) {
            return sessionId;
        }
        String tokenId = resolveTokenId(request);
        if (tokenId != null) {
            return tokenId;
        }
        if (request != null
                && request.getAttribute(OAuth2LogoutStrategy.LOGOUT_SESSION_ID_ATTRIBUTE) instanceof String tokenSid
                && StringUtils.hasText(tokenSid)) {
            return tokenSid;
        }
        return null;
    }

    private static String resolveTokenId(HttpServletRequest request) {
        if (request != null
                && request.getAttribute(OAuth2LogoutStrategy.LOGOUT_TOKEN_ID_ATTRIBUTE) instanceof String jti
                && StringUtils.hasText(jti)) {
            return jti;
        }
        return null;
    }

    private static String resolveInvalidatedSessionId(HttpServletRequest request) {
        if (request != null
                && request.getAttribute(SessionLogoutStrategy.INVALIDATED_SESSION_ID_ATTRIBUTE) instanceof String sid
                && StringUtils.hasText(sid)) {
            return sid;
        }
        return null;
    }
}
