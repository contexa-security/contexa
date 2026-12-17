/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationToken;

/**
 * Wraps Spring Security's {@link OAuth2RefreshTokenAuthenticationProvider} to trigger RFC 9700 section 4.14.2
 * authorization family revocation when a previously rotated refresh token is replayed at the token endpoint.
 */
final class RefreshTokenReuseDetectingAuthenticationProvider implements AuthenticationProvider {

    private final OAuth2RefreshTokenAuthenticationProvider delegate;
    private final DeviceAwareOAuth2AuthorizationService authorizationService;

    RefreshTokenReuseDetectingAuthenticationProvider(OAuth2RefreshTokenAuthenticationProvider delegate,
                                                     DeviceAwareOAuth2AuthorizationService authorizationService) {
        this.delegate = delegate;
        this.authorizationService = authorizationService;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        try {
            return delegate.authenticate(authentication);
        } catch (OAuth2AuthenticationException ex) {
            if (authentication instanceof OAuth2RefreshTokenAuthenticationToken refreshToken
                    && ex.getError() != null
                    && OAuth2ErrorCodes.INVALID_GRANT.equals(ex.getError().getErrorCode())) {
                authorizationService.revokeFamilyIfRotatedRefreshToken(refreshToken.getRefreshToken());
            }
            throw ex;
        }
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return delegate.supports(authentication);
    }
}
