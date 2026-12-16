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
package io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant;

import org.springframework.util.StringUtils;
import java.util.Map;
import java.util.LinkedHashMap;
import io.contexa.contexaidentity.security.handler.login.LoginFactClaims;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.oauth2.core.*;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.DefaultOAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

import java.security.Principal;
import java.util.*;
import java.util.stream.Collectors;

@Slf4j
public class AuthenticatedUserGrantAuthenticationProvider implements AuthenticationProvider {

    private static final String ERROR_URI = "https://datatracker.ietf.org/doc/html/rfc6749#section-5.2";
    private static final String DEFAULT_SCOPE = "read";

    private final OAuth2TokenGenerator<?> tokenGenerator;
    private final OAuth2AuthorizationService authorizationService;
    private final UserRepository userRepository;
    private final TransactionTemplate transactionTemplate;
    @Nullable
    private final UserDetailsService userDetailsService;

    public AuthenticatedUserGrantAuthenticationProvider(
            OAuth2AuthorizationService authorizationService,
            OAuth2TokenGenerator<?> tokenGenerator,
            UserRepository userRepository,
            TransactionTemplate transactionTemplate) {
        this(authorizationService, tokenGenerator, userRepository, transactionTemplate, null);
    }

    public AuthenticatedUserGrantAuthenticationProvider(
            OAuth2AuthorizationService authorizationService,
            OAuth2TokenGenerator<?> tokenGenerator,
            UserRepository userRepository,
            TransactionTemplate transactionTemplate,
            @Nullable UserDetailsService userDetailsService) {

        Assert.notNull(authorizationService, "authorizationService cannot be null");
        Assert.notNull(tokenGenerator, "tokenGenerator cannot be null");
        Assert.notNull(userRepository, "userRepository cannot be null");
        Assert.notNull(transactionTemplate, "transactionTemplate cannot be null");
        this.authorizationService = authorizationService;
        this.tokenGenerator = tokenGenerator;
        this.userRepository = userRepository;
        this.transactionTemplate = transactionTemplate;
        this.userDetailsService = userDetailsService;
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {
        AuthenticatedUserGrantAuthenticationToken authenticationToken =
                (AuthenticatedUserGrantAuthenticationToken) authentication;

        OAuth2ClientAuthenticationToken clientPrincipal =
                getAuthenticatedClientElseThrowInvalidClient(authenticationToken);
        RegisteredClient registeredClient = clientPrincipal.getRegisteredClient();

        if (registeredClient == null) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
        }
        if (!registeredClient.getAuthorizationGrantTypes().contains(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER)) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }

        String username = authenticationToken.getUsername();
        Set<String> authorizedScopes = resolveAuthorizedScopes(authenticationToken, registeredClient);
        Authentication userAuthentication = userDetailsService != null
                ? createAuthenticatedHostUser(loadHostUser(username), authorizedScopes)
                : createAuthenticatedUser(loadUserFromDatabase(username), authorizedScopes);

        DefaultOAuth2TokenContext.Builder tokenContextBuilder = DefaultOAuth2TokenContext.builder()
                .registeredClient(registeredClient)
                .principal(userAuthentication)
                .authorizationServerContext(AuthorizationServerContextHolder.getContext())
                .authorizedScopes(authorizedScopes)
                .authorizationGrantType(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER)
                .tokenType(OAuth2TokenType.ACCESS_TOKEN)
                .authorizationGrant(authenticationToken);

        if (authenticationToken.getDeviceId() != null) {
            tokenContextBuilder.put("device_id", authenticationToken.getDeviceId());
        }
        // The login facts reach the token through the grant (its parameters), which the token engine hands the
        // claims customizer; they are kept on the authorization below for a refreshed token.
        Map<String, String> loginFacts = loginFactsOf(authenticationToken);

        OAuth2TokenContext tokenContext = tokenContextBuilder.build();
        OAuth2Token generatedAccessToken = this.tokenGenerator.generate(tokenContext);
        if (generatedAccessToken == null) {
            OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
                    "The token generator failed to generate the access token.", ERROR_URI);
            throw new OAuth2AuthenticationException(error);
        }

        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                generatedAccessToken.getTokenValue(),
                generatedAccessToken.getIssuedAt(),
                generatedAccessToken.getExpiresAt(),
                tokenContext.getAuthorizedScopes());

        OAuth2RefreshToken refreshToken = null;
        if (registeredClient.getAuthorizationGrantTypes().contains(AuthorizationGrantType.REFRESH_TOKEN) &&
                !clientPrincipal.getClientAuthenticationMethod().equals(ClientAuthenticationMethod.NONE)) {

            tokenContext = tokenContextBuilder
                    .tokenType(OAuth2TokenType.REFRESH_TOKEN)
                    .build();

            OAuth2Token generatedRefreshToken = this.tokenGenerator.generate(tokenContext);
            if (!(generatedRefreshToken instanceof OAuth2RefreshToken)) {
                OAuth2Error error = new OAuth2Error(OAuth2ErrorCodes.SERVER_ERROR,
                        "The token generator failed to generate the refresh token.", ERROR_URI);
                throw new OAuth2AuthenticationException(error);
            }

            refreshToken = (OAuth2RefreshToken) generatedRefreshToken;
        }

        OAuth2Authorization.Builder authorizationBuilder = OAuth2Authorization
                .withRegisteredClient(registeredClient)
                .principalName(userAuthentication.getName())
                .authorizationGrantType(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER)
                .authorizedScopes(authorizedScopes)
                .attribute(Principal.class.getName(), userAuthentication);

        if (authenticationToken.getDeviceId() != null) {
            authorizationBuilder.attribute("device_id", authenticationToken.getDeviceId());
        }
        loginFacts.forEach(authorizationBuilder::attribute);

        if (generatedAccessToken instanceof ClaimAccessor) {
            authorizationBuilder.token(accessToken, (metadata) ->
                    metadata.put(OAuth2Authorization.Token.CLAIMS_METADATA_NAME,
                            ((ClaimAccessor) generatedAccessToken).getClaims()));
        } else {
            authorizationBuilder.accessToken(accessToken);
        }

        if (refreshToken != null) {
            authorizationBuilder.refreshToken(refreshToken);
        }

        OAuth2Authorization authorization = authorizationBuilder.build();

        transactionTemplate.executeWithoutResult(status -> {
            this.authorizationService.save(authorization);
        });

        return new OAuth2AccessTokenAuthenticationToken(
                registeredClient, clientPrincipal, accessToken, refreshToken, Collections.emptyMap());
    }

    @Override
    public boolean supports(Class<?> authentication) {
        return AuthenticatedUserGrantAuthenticationToken.class.isAssignableFrom(authentication);
    }

    private static OAuth2ClientAuthenticationToken getAuthenticatedClientElseThrowInvalidClient(
            Authentication authentication) {

        OAuth2ClientAuthenticationToken clientPrincipal = null;
        if (OAuth2ClientAuthenticationToken.class.isAssignableFrom(authentication.getPrincipal().getClass())) {
            clientPrincipal = (OAuth2ClientAuthenticationToken) authentication.getPrincipal();
        }

        if (clientPrincipal != null && clientPrincipal.isAuthenticated()) {
            return clientPrincipal;
        }

        throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_CLIENT);
    }

    private Set<String> resolveAuthorizedScopes(AuthenticatedUserGrantAuthenticationToken token,
                                                 RegisteredClient registeredClient) {
        Set<String> allowedScopes = registeredClient.getScopes();
        Object scopeParam = token.getAdditionalParameters().get("scope");
        if (scopeParam instanceof String scopeStr && !scopeStr.isBlank()) {
            Set<String> requestedScopes = new LinkedHashSet<>(Arrays.asList(scopeStr.trim().split("\\s+")));
            Set<String> invalidScopes = requestedScopes.stream()
                    .filter(scope -> !allowedScopes.contains(scope))
                    .collect(Collectors.toCollection(LinkedHashSet::new));
            if (!invalidScopes.isEmpty()) {
                OAuth2Error error = new OAuth2Error(
                        OAuth2ErrorCodes.INVALID_SCOPE,
                        "Invalid scope(s): " + String.join(" ", invalidScopes),
                        ERROR_URI);
                throw new OAuth2AuthenticationException(error);
            }
            return requestedScopes;
        }
        if (allowedScopes.contains(DEFAULT_SCOPE)) {
            // Stored with the token's claims: Spring's allowlist reads a LinkedHashSet back, not what Set.of makes.
            return new LinkedHashSet<>(List.of(DEFAULT_SCOPE));
        }
        return Collections.emptySet();
    }

    private Map<String, String> loginFactsOf(AuthenticatedUserGrantAuthenticationToken authenticationToken) {
        Map<String, String> loginFacts = new LinkedHashMap<>();
        Map<String, Object> parameters = authenticationToken.getAdditionalParameters();
        for (String name : LoginFactClaims.NAMES) {
            Object value = parameters != null ? parameters.get(name) : null;
            if (value != null && StringUtils.hasText(value.toString())) {
                loginFacts.put(name, value.toString());
            }
        }
        return loginFacts;
    }

    private UserDetails loadHostUser(String username) {
        try {
            UserDetails details = userDetailsService.loadUserByUsername(username);
            if (details == null || !details.isEnabled() || !details.isAccountNonLocked()
                    || !details.isAccountNonExpired() || !details.isCredentialsNonExpired()) {
                throw new OAuth2AuthenticationException(
                        new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                                "User account is not active: " + username, ERROR_URI));
            }
            return details;
        } catch (UsernameNotFoundException ex) {
            log.error("Host user not found in UserDetailsService: {}", username);
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                            "User not found: " + username, ERROR_URI));
        }
    }

    private Authentication createAuthenticatedHostUser(UserDetails userDetails, Set<String> scopes) {
        List<GrantedAuthority> allAuthorities = new ArrayList<>();
        if (userDetails.getAuthorities() != null) {
            userDetails.getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .filter(StringUtils::hasText)
                    .map(MfaGrantedAuthority::new)
                    .forEach(allAuthorities::add);
        }
        if (scopes != null && !scopes.isEmpty()) {
            scopes.forEach(scope -> allAuthorities.add(new MfaGrantedAuthority("SCOPE_" + scope)));
        }
        return new UsernamePasswordAuthenticationToken(userDetails.getUsername(), null, allAuthorities);
    }

    private Users loadUserFromDatabase(String username) {
        Users user = userRepository.findByUsernameWithGroupsRolesAndPermissions(username)
                .orElseThrow(() -> {
                    log.error("User not found in database: {}", username);
                    return new OAuth2AuthenticationException(
                            new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                                    "User not found: " + username, ERROR_URI));
                });
        if (!user.isEnabled() || user.isAccountLocked() || user.isCredentialsExpired()) {
            throw new OAuth2AuthenticationException(
                    new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                            "User account is not active: " + username, ERROR_URI));
        }
        return user;
    }

    private Authentication createAuthenticatedUser(Users user, Set<String> scopes) {

        List<GrantedAuthority> allAuthorities = new ArrayList<>();
        user.getRoleNames().stream()
                .map(MfaGrantedAuthority::new)
                .forEach(allAuthorities::add);

        if (scopes != null && !scopes.isEmpty()) {
            scopes.forEach(scope ->
                    allAuthorities.add(new MfaGrantedAuthority("SCOPE_" + scope)));
        }

        return new UsernamePasswordAuthenticationToken(
                user.getUsername(),
                null,
                allAuthorities);
    }
}
