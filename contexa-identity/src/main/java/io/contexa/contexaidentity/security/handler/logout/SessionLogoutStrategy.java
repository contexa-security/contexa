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

import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.csrf.CsrfTokenRepository;

@Slf4j
public class SessionLogoutStrategy implements LogoutStrategy {

    /**
     * Request attribute set by {@code SessionStateAdapter} when a request is logged out through a
     * session-backed flow, so hybrid apps whose global {@code contexa.auth.state-type} is {@code OAUTH2}
     * still execute session cleanup on their session flows.
     */
    public static final String SESSION_FLOW_LOGOUT_ATTRIBUTE =
            SessionLogoutStrategy.class.getName() + ".SESSION_FLOW";

    private final CsrfTokenRepository csrfTokenRepository;
    private final AuthContextProperties properties;

    public SessionLogoutStrategy(CsrfTokenRepository csrfTokenRepository, AuthContextProperties properties) {
        this.csrfTokenRepository = csrfTokenRepository;
        this.properties = properties;
    }

    @Override
    public boolean supports(HttpServletRequest request, Authentication authentication) {
        if (authentication instanceof JwtAuthenticationToken) {
            return false;
        }
        if (ConsoleSession.of(request)
                || Boolean.TRUE.equals(request.getAttribute(SESSION_FLOW_LOGOUT_ATTRIBUTE))) {
            return true;
        }
        return properties.getStateType() == StateType.SESSION;
    }

    @Override
    public void execute(HttpServletRequest request, HttpServletResponse response, Authentication authentication) {
        HttpSession session = request.getSession(false);
        if (ConsoleSession.of(request)) {
            if (session != null) {
                session.removeAttribute(ContexaAdminRealm.CONTEXT_KEY);
                session.removeAttribute(ContexaAdminRealm.CSRF_KEY);
                session.removeAttribute(ContexaAdminRealm.SAVED_REQUEST_KEY);
            }
            SecurityContextHolder.clearContext();
            return;
        }
        if (session != null) {
            session.invalidate();
        }

        if (csrfTokenRepository != null) {
            csrfTokenRepository.saveToken(null, request, response);
        }

        SecurityContextHolder.clearContext();
    }
}
