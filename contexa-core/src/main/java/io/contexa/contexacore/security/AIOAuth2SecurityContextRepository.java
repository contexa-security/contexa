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

import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.util.StringUtils;

/**
 * OAuth2 token-based Zero Trust repository.
 * Invoked by AIOAuth2ZeroTrustFilter after BearerTokenAuthenticationFilter
 * to apply Zero Trust verification to JWT-authenticated requests.
 *
 * <p>This is NOT registered as a SecurityContextRepository in the filter chain.
 * OAuth2 Resource Server chains use {@code RequestAttributeSecurityContextRepository} (stateless per request).
 * Zero Trust is applied via the dedicated filter instead.
 *
 * @see AIOAuth2ZeroTrustFilter
 * @see AISecurityContextSupport
 */
@Slf4j
public class AIOAuth2SecurityContextRepository implements AISecurityContextRepository {

    /** The bean name under which Contexa holds this repository; OAuth2 configurers resolve it by name. */
    public static final String BEAN_NAME = "contexaAiOAuth2SecurityContextRepository";

    private final AISecurityContextSupport support;

    public AIOAuth2SecurityContextRepository(AISecurityContextSupport support) {
        this.support = support;
    }

    /**
     * Apply Zero Trust verification to the current SecurityContext.
     * Called after BearerTokenAuthenticationFilter has set the authentication.
     * Extracts userId from the authenticated principal and delegates to
     * ZeroTrustSecurityService for authority adjustment.
     */
    public void applyZeroTrustToCurrentContext(HttpServletRequest request) {
        SecurityContext context = SecurityContextHolder.getContext();
        Authentication auth = context.getAuthentication();

        if (!(auth instanceof JwtAuthenticationToken jwtAuth)
                || !support.isEnabled() || !support.isActuallyAuthenticated(auth)) {
            return;
        }

        String resolved = ContexaIdentity.userId(request, auth);
        String userId = StringUtils.hasText(resolved) ? resolved : auth.getName();
        String identifier = support.resolveIdentifier(request, auth);

        if (identifier != null && support.isSessionInvalidated(identifier)) {
            throw new InvalidBearerTokenException("The token context has been invalidated");
        }

        support.applyZeroTrust(context, userId, identifier, request);
        Authentication adjusted = context.getAuthentication();
        if (adjusted != auth && adjusted != null) {
            JwtAuthenticationToken adjustedJwt = new JwtAuthenticationToken(
                    jwtAuth.getToken(), adjusted.getAuthorities(), jwtAuth.getName());
            adjustedJwt.setDetails(jwtAuth.getDetails());
            context.setAuthentication(adjustedJwt);
        }
    }

    @Override
    public void invalidateAllUserSessions(String userId, String reason) {
        support.invalidateAllUserSessions(userId, reason);
    }
}
