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
package io.contexa.contexaidentity.security.token.service;

import io.contexa.contexaidentity.security.handler.login.LoginFactClaims;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexaidentity.security.token.dto.TokenPair;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.token.transport.TokenTransportStrategy;
import io.contexa.contexaidentity.security.token.validator.TokenValidator;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Slf4j
public class OAuth2TokenService implements TokenService {

    private final OAuth2AuthorizedClientManager authorizedClientManager;
    private final ClientRegistrationRepository clientRegistrationRepository;
    private final OAuth2AuthorizationService authorizationService;
    private final TokenValidator tokenValidator;
    private final AuthContextProperties properties;
    private final ObjectMapper objectMapper;
    private final TokenTransportStrategy transportStrategy;
    private volatile ZeroTrustActionRepository zeroTrustActionRepository;
    private volatile AccountTokenGuard accountGuard;
    private volatile RegisteredClientRepository registeredClients;

    private static final String CLIENT_REGISTRATION_ID = "aidc-internal";

    /**
     * Error code of a refresh refused because the user must complete a zero trust MFA challenge first.
     */
    public static final String MFA_CHALLENGE_REQUIRED_ERROR = "mfa_challenge_required";

    public OAuth2TokenService(
            OAuth2AuthorizedClientManager authorizedClientManager,
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizationService authorizationService,
            TokenValidator tokenValidator,
            AuthContextProperties properties,
            ObjectMapper objectMapper,
            TokenTransportStrategy transportStrategy) {

        Assert.notNull(authorizedClientManager, "authorizedClientManager cannot be null");
        Assert.notNull(clientRegistrationRepository, "clientRegistrationRepository cannot be null");
        Assert.notNull(authorizationService, "authorizationService cannot be null");
        Assert.notNull(tokenValidator, "tokenValidator cannot be null");
        Assert.notNull(properties, "properties cannot be null");
        Assert.notNull(objectMapper, "objectMapper cannot be null");

        this.authorizedClientManager = authorizedClientManager;
        this.clientRegistrationRepository = clientRegistrationRepository;
        this.authorizationService = authorizationService;
        this.tokenValidator = tokenValidator;
        this.properties = properties;
        this.objectMapper = objectMapper;
        this.transportStrategy = transportStrategy;
    }

    public TokenPair createTokenPair(Authentication authentication, @Nullable String deviceId) {
        Assert.notNull(authentication, "authentication cannot be null");

        OAuth2AuthorizeRequest.Builder builder = OAuth2AuthorizeRequest
                .withClientRegistrationId(CLIENT_REGISTRATION_ID)
                .principal(authentication);

        if (deviceId != null) {
            builder.attribute("device_id", deviceId);
        }
        LoginFactClaims.of(authentication).forEach(builder::attribute);

        addCurrentRequestAttributes(builder);

        OAuth2AuthorizeRequest authorizeRequest = builder.build();
        OAuth2AuthorizedClient authorizedClient = authorizedClientManager.authorize(authorizeRequest);

        if (authorizedClient == null) {
            log.error("Failed to obtain OAuth2AuthorizedClient for user: {}", authentication.getName());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("token_request_failed", "Failed to authorize client", null));
        }

        OAuth2AccessToken accessToken = authorizedClient.getAccessToken();
        OAuth2RefreshToken refreshToken = authorizedClient.getRefreshToken();

        return TokenPair.builder()
                .accessToken(accessToken.getTokenValue())
                .refreshToken(refreshToken != null ? refreshToken.getTokenValue() : null)
                .accessTokenExpiresAt(accessToken.getExpiresAt())
                .refreshTokenExpiresAt(refreshToken != null ? refreshToken.getExpiresAt() : null)
                .scope(accessToken.getScopes() != null ? String.join(" ", accessToken.getScopes()) : null)
                .build();
    }

    @Override
    public TokenPair createTokenPair(Authentication authentication, @Nullable String deviceId,
                                     HttpServletRequest request, HttpServletResponse response) {
        Assert.notNull(authentication, "authentication cannot be null");
        Assert.notNull(request, "request cannot be null");
        Assert.notNull(response, "response cannot be null");

        OAuth2AuthorizeRequest.Builder builder = OAuth2AuthorizeRequest
                .withClientRegistrationId(CLIENT_REGISTRATION_ID)
                .principal(authentication);

        if (deviceId != null) {
            builder.attribute("device_id", deviceId);
        }
        LoginFactClaims.of(authentication).forEach(builder::attribute);

        builder.attribute(HttpServletRequest.class.getName(), request);
        builder.attribute(HttpServletResponse.class.getName(), response);

        OAuth2AuthorizeRequest authorizeRequest = builder.build();
        OAuth2AuthorizedClient authorizedClient = authorizedClientManager.authorize(authorizeRequest);

        if (authorizedClient == null) {
            log.error("Failed to obtain OAuth2AuthorizedClient for user: {}", authentication.getName());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("token_request_failed", "Failed to authorize client", null));
        }

        OAuth2AccessToken accessToken = authorizedClient.getAccessToken();
        OAuth2RefreshToken refreshToken = authorizedClient.getRefreshToken();

        return TokenPair.builder()
                .accessToken(accessToken.getTokenValue())
                .refreshToken(refreshToken != null ? refreshToken.getTokenValue() : null)
                .accessTokenExpiresAt(accessToken.getExpiresAt())
                .refreshTokenExpiresAt(refreshToken != null ? refreshToken.getExpiresAt() : null)
                .scope(accessToken.getScopes() != null ? String.join(" ", accessToken.getScopes()) : null)
                .build();
    }

    @Override
    public String createAccessToken(Authentication authentication, String deviceId) {
        return createTokenPair(authentication, deviceId).getAccessToken();
    }

    @Override
    public String createRefreshToken(Authentication authentication, String deviceId) {
        return createTokenPair(authentication, deviceId).getRefreshToken();
    }

    @Override
    public RefreshResult refresh(String refreshToken) {
        Assert.hasText(refreshToken, "refreshToken cannot be empty");

        OAuth2Authorization authorization = authorizationService.findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN);
        if (authorization == null) {
            log.warn("OAuth2Authorization not found for refresh token");
            presentUnknownRefreshToken(refreshToken);
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("invalid_token", "Authorization not found", null));
        }
        refuseTokenOfAnotherClient(authorization);

        OAuth2Authorization.Token<OAuth2RefreshToken> refreshTokenMeta = authorization.getRefreshToken();
        if (refreshTokenMeta == null || refreshTokenMeta.isInvalidated()) {
            log.warn("Refresh token is invalidated");
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("invalid_token", "Refresh token is invalidated", null));
        }

        if (refreshTokenMeta.isExpired()) {
            log.warn("Refresh token is expired");
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("invalid_token", "Refresh token is expired", null));
        }

        OAuth2Authorization.Token<OAuth2AccessToken> accessTokenMeta = authorization.getAccessToken();
        if (accessTokenMeta == null) {
            log.error("OAuth2Authorization has no access token for refresh");
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("invalid_token", "Authorization has no access token", null));
        }

        String principalName = authorization.getPrincipalName();
        rejectWhenZeroTrustForbidsRefresh(principalName);
        OAuth2AccessToken heldAccessToken = heldAccessToken(accessTokenMeta, principalName);

        ClientRegistration clientRegistration = clientRegistrationRepository.findByRegistrationId(CLIENT_REGISTRATION_ID);
        if (clientRegistration == null) {
            log.error("ClientRegistration not found: {}", CLIENT_REGISTRATION_ID);
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("server_error", "Client registration not configured", null));
        }

        List<GrantedAuthority> authorities = authorization.getAuthorizedScopes().stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toList());

        Authentication authentication = new UsernamePasswordAuthenticationToken(
                principalName, null, authorities);

        // Hand the presented refresh token to the Spring refresh provider explicitly; the Spring
        // Authorization Server then validates and rotates it through its refresh_token grant.
        OAuth2AuthorizedClient currentClient = new OAuth2AuthorizedClient(
                clientRegistration, principalName, heldAccessToken, refreshTokenMeta.getToken());

        OAuth2AuthorizeRequest.Builder builder = OAuth2AuthorizeRequest
                .withAuthorizedClient(currentClient)
                .principal(authentication);
        addCurrentRequestAttributes(builder);

        OAuth2AuthorizedClient refreshedClient = authorizedClientManager.authorize(builder.build());

        if (refreshedClient == null) {
            log.error("OAuth2AuthorizedClientManager failed to refresh token");
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("refresh_failed", "Failed to refresh token", null));
        }

        String newAccessToken = refreshedClient.getAccessToken().getTokenValue();
        OAuth2RefreshToken newRefreshTokenObj = refreshedClient.getRefreshToken();
        String newRefreshToken = (newRefreshTokenObj != null)
                ? newRefreshTokenObj.getTokenValue()
                : refreshToken;

        return new RefreshResult(newAccessToken, newRefreshToken);
    }

    /**
     * Sends a refresh token that no authorization holds through the refresh_token grant like any other, for the token
     * endpoint to refuse. A rotated token is not in the store any more, and the endpoint's refresh provider is the one
     * place that recognizes its reuse and revokes what was issued from it (RFC 9700 section 4.14.2). The endpoint's
     * refusal ({@code invalid_grant}) reaches the caller.
     */
    private void presentUnknownRefreshToken(String refreshToken) {
        ClientRegistration clientRegistration = clientRegistrationRepository.findByRegistrationId(CLIENT_REGISTRATION_ID);
        if (clientRegistration == null) {
            return;
        }
        // The token names nobody, and Spring's client sends the grant only when the access token it holds is due.
        Authentication nobody = new AnonymousAuthenticationToken(CLIENT_REGISTRATION_ID, "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        OAuth2AccessToken dueAccessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "none",
                Instant.EPOCH, Instant.EPOCH.plusSeconds(1));
        OAuth2AuthorizeRequest.Builder builder = OAuth2AuthorizeRequest
                .withAuthorizedClient(new OAuth2AuthorizedClient(clientRegistration, nobody.getName(), dueAccessToken,
                        new OAuth2RefreshToken(refreshToken, null)))
                .principal(nobody);
        addCurrentRequestAttributes(builder);
        authorizedClientManager.authorize(builder.build());
    }

    public void setZeroTrustActionRepository(@Nullable ZeroTrustActionRepository zeroTrustActionRepository) {
        this.zeroTrustActionRepository = zeroTrustActionRepository;
    }

    public void setAccountGuard(@Nullable AccountTokenGuard accountGuard) {
        this.accountGuard = accountGuard;
    }

    public void setRegisteredClients(@Nullable RegisteredClientRepository registeredClients) {
        this.registeredClients = registeredClients;
    }

    private void rejectWhenZeroTrustForbidsRefresh(String principalName) {
        AccountTokenGuard.refuseWhileRestricted(this.zeroTrustActionRepository, principalName);
    }

    /**
     * Only what the internal client was issued is renewed here: the caller authenticates as no client, and the internal
     * client answers for it. The token endpoint refuses another client's token, but a still valid access token never gets
     * that far, and would go to whoever holds the refresh token without the secret of its client. Answered as a token that
     * is not there: the caller learns nothing of tokens it has no client for.
     */
    private void refuseTokenOfAnotherClient(OAuth2Authorization authorization) {
        RegisteredClientRepository clients = this.registeredClients;
        if (clients == null) {
            return;
        }
        ClientRegistration internal = clientRegistrationRepository.findByRegistrationId(CLIENT_REGISTRATION_ID);
        if (internal == null) {
            return;
        }
        RegisteredClient issuedTo = clients.findById(authorization.getRegisteredClientId());
        if (issuedTo == null || !internal.getClientId().equals(issuedTo.getClientId())) {
            log.warn("A refresh token of another client was refused: registeredClientId={}",
                    authorization.getRegisteredClientId());
            throw new OAuth2AuthenticationException(
                    new OAuth2Error("invalid_token", "Authorization not found", null));
        }
    }

    /**
     * The access token to hand Spring's client, which renews only what is due and gives back a token that is still good.
     * That answer would reach neither the token endpoint nor its checks, so the account is read here. A token that still
     * names a right the account lost is marked due, for the grant to replace it: given back, it would go on saying so.
     */
    private OAuth2AccessToken heldAccessToken(OAuth2Authorization.Token<OAuth2AccessToken> held, String principalName) {
        OAuth2AccessToken token = held.getToken();
        if (held.isInvalidated()) {
            return new OAuth2AccessToken(token.getTokenType(), token.getTokenValue(), Instant.EPOCH,
                    Instant.EPOCH.plusSeconds(1), token.getScopes());
        }
        AccountTokenGuard guard = this.accountGuard;
        if (guard == null) {
            return token;
        }
        UserDetails account = guard.activeAccount(principalName);
        Map<String, Object> claims = held.getClaims();
        if (claims == null || !AccountTokenGuard.namesRightsBeyond(claims.get(AccountTokenGuard.ROLES_CLAIM), account)) {
            return token;
        }
        return new OAuth2AccessToken(token.getTokenType(), token.getTokenValue(), Instant.EPOCH, Instant.EPOCH.plusSeconds(1),
                token.getScopes());
    }

    private void addCurrentRequestAttributes(OAuth2AuthorizeRequest.Builder builder) {
        try {
            ServletRequestAttributes requestAttributes = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();

            if (requestAttributes != null) {
                HttpServletRequest req = requestAttributes.getRequest();
                HttpServletResponse res = requestAttributes.getResponse();

                builder.attribute(HttpServletRequest.class.getName(), req);
                builder.attribute(HttpServletResponse.class.getName(), res);
            }
        } catch (Exception ex) {
            log.error("Failed to extract HttpServletRequest/Response from RequestContextHolder", ex);
        }
    }

    @Override
    public boolean validateAccessToken(String accessToken) {
        return tokenValidator.validateAccessToken(accessToken);
    }

    @Override
    public boolean validateRefreshToken(String refreshToken) {
        return tokenValidator.validateRefreshToken(refreshToken);
    }

    @Override
    public void invalidateRefreshToken(String refreshToken) {
        tokenValidator.invalidateRefreshToken(refreshToken);
    }

    @Override
    public Authentication getAuthentication(String token) {
        return tokenValidator.getAuthentication(token);
    }

    @Override
    public boolean shouldRotateRefreshToken(String refreshToken) {
        return tokenValidator.shouldRotateRefreshToken(refreshToken);
    }

    @Override
    public ObjectMapper getObjectMapper() {
        return this.objectMapper;
    }

    @Override
    public TokenTransportResult prepareTokensForTransport(String accessToken, @Nullable String refreshToken) {
        if (transportStrategy != null) {
            return transportStrategy.prepareTokensForWrite(accessToken, refreshToken);
        }

        return TokenTransportResult.builder()
                .body(Map.of(
                        "access_token", accessToken,
                        "token_type", "Bearer",
                        "refresh_token", refreshToken != null ? refreshToken : ""
                ))
                .build();
    }

    @Override
    public TokenTransportResult prepareClearTokens() {
        if (transportStrategy != null) {
            return transportStrategy.prepareTokensForClear();
        }

        return TokenTransportResult.builder().build();
    }

    @Override
    public String resolveAccessToken(HttpServletRequest request) {
        return transportStrategy.resolveAccessToken(request);
    }

    @Override
    public String resolveRefreshToken(HttpServletRequest request) {
        return transportStrategy.resolveRefreshToken(request);
    }

    @Override
    public AuthContextProperties properties() {
        return this.properties;
    }
}
