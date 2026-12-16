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

import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.mockito.ArgumentCaptor;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AccessTokenAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

import static org.mockito.Mockito.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AuthenticatedUserGrantAuthenticationProviderTest {

    @Mock
    private OAuth2AuthorizationService authorizationService;

    @Mock
    private OAuth2TokenGenerator<OAuth2Token> tokenGenerator;

    @Mock
    private UserRepository userRepository;

    @Mock
    private TransactionTemplate transactionTemplate;

    private AuthenticatedUserGrantAuthenticationProvider provider;

    @BeforeEach
    void setUp() {
        provider = new AuthenticatedUserGrantAuthenticationProvider(
                authorizationService, tokenGenerator, userRepository, transactionTemplate);

        // Make transactionTemplate execute the callback immediately
        doAnswer(invocation -> {
            @SuppressWarnings("unchecked")
            Consumer<Object> action = (Consumer<Object>) invocation.getArgument(0);
            action.accept(null);
            return null;
        }).when(transactionTemplate).executeWithoutResult(any());

        // Set up AuthorizationServerContext so DefaultOAuth2TokenContext.builder().build() won't throw
        AuthorizationServerContext serverContext = mock(AuthorizationServerContext.class);
        when(serverContext.getIssuer()).thenReturn("https://test-issuer.example.com");
        AuthorizationServerContextHolder.setContext(serverContext);
    }

    @AfterEach
    void tearDown() {
        AuthorizationServerContextHolder.resetContext();
    }

    @Nested
    @DisplayName("Constructor validation tests")
    class ConstructorTests {

        @Test
        @DisplayName("Constructor with null authorizationService should throw")
        void nullAuthorizationServiceThrows() {
            assertThatThrownBy(() -> new AuthenticatedUserGrantAuthenticationProvider(
                    null, tokenGenerator, userRepository, transactionTemplate))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("authorizationService cannot be null");
        }

        @Test
        @DisplayName("Constructor with null tokenGenerator should throw")
        void nullTokenGeneratorThrows() {
            assertThatThrownBy(() -> new AuthenticatedUserGrantAuthenticationProvider(
                    authorizationService, null, userRepository, transactionTemplate))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("tokenGenerator cannot be null");
        }

        @Test
        @DisplayName("Constructor with null userRepository should throw")
        void nullUserRepositoryThrows() {
            assertThatThrownBy(() -> new AuthenticatedUserGrantAuthenticationProvider(
                    authorizationService, tokenGenerator, null, transactionTemplate))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("userRepository cannot be null");
        }

        @Test
        @DisplayName("Constructor with null transactionTemplate should throw")
        void nullTransactionTemplateThrows() {
            assertThatThrownBy(() -> new AuthenticatedUserGrantAuthenticationProvider(
                    authorizationService, tokenGenerator, userRepository, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("transactionTemplate cannot be null");
        }
    }

    @Nested
    @DisplayName("supports() method tests")
    class SupportsTests {

        @Test
        @DisplayName("supports should return true for AuthenticatedUserGrantAuthenticationToken")
        void supportsAuthenticatedUserGrantToken() {
            assertThat(provider.supports(AuthenticatedUserGrantAuthenticationToken.class)).isTrue();
        }

        @Test
        @DisplayName("supports should return false for unrelated Authentication class")
        void doesNotSupportOtherAuthenticationTypes() {
            assertThat(provider.supports(Authentication.class)).isFalse();
        }
    }

    @Nested
    @DisplayName("Client validation tests")
    class ClientValidationTests {

        @Test
        @DisplayName("Unauthenticated client principal should throw INVALID_CLIENT")
        void unauthenticatedClientThrows() {
            OAuth2ClientAuthenticationToken unauthenticated = mock(OAuth2ClientAuthenticationToken.class);
            when(unauthenticated.isAuthenticated()).thenReturn(false);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    unauthenticated, "testuser", null, Collections.emptyMap());

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("invalid_client");
                    });
        }

        @Test
        @DisplayName("Null registered client should throw INVALID_CLIENT")
        void nullRegisteredClientThrows() {
            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(null);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("invalid_client");
                    });
        }

        @Test
        @DisplayName("Client without AUTHENTICATED_USER grant type should throw UNAUTHORIZED_CLIENT")
        void clientWithoutGrantTypeThrows() {
            RegisteredClient registeredClient = mock(RegisteredClient.class);
            when(registeredClient.getAuthorizationGrantTypes()).thenReturn(
                    Set.of(AuthorizationGrantType.CLIENT_CREDENTIALS));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("unauthorized_client");
                    });
        }
    }

    @Nested
    @DisplayName("User not found tests")
    class UserNotFoundTests {

        @Test
        @DisplayName("User not found in database should throw INVALID_GRANT")
        void userNotFoundThrows() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);

            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("nonexistent"))
                    .thenReturn(Optional.empty());

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "nonexistent", null, Collections.emptyMap());

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("invalid_grant");
                        assertThat(oauthEx.getError().getDescription()).contains("User not found");
                    });
        }

        @Test
        @DisplayName("Disabled, locked, or credentials-expired database user should throw INVALID_GRANT")
        void inactiveDatabaseUsersThrow() {
            for (int mode = 0; mode < 3; mode++) {
                RegisteredClient registeredClient = createValidRegisteredClient();
                OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
                Users user = createMockUser("inactive");
                if (mode == 0) {
                    when(user.isEnabled()).thenReturn(false);
                } else if (mode == 1) {
                    when(user.isAccountLocked()).thenReturn(true);
                } else {
                    when(user.isCredentialsExpired()).thenReturn(true);
                }
                when(userRepository.findByUsernameWithGroupsRolesAndPermissions("inactive"))
                        .thenReturn(Optional.of(user));

                AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                        clientPrincipal, "inactive", null, Collections.emptyMap());

                assertThatThrownBy(() -> provider.authenticate(token))
                        .isInstanceOf(OAuth2AuthenticationException.class)
                        .satisfies(ex -> assertThat(((OAuth2AuthenticationException) ex).getError().getErrorCode())
                                .isEqualTo("invalid_grant"));
            }
        }
    }

    @Nested
    @DisplayName("Scope intersection tests")
    class ScopeTests {

        @Test
        @DisplayName("Requested scopes should be accepted when all are allowed")
        void requestedScopesAcceptedWhenAllowed() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getScopes()).thenReturn(Set.of("read", "write", "admin"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            // Disable refresh token for simplicity
            when(clientPrincipal.getClientAuthenticationMethod())
                    .thenReturn(ClientAuthenticationMethod.NONE);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            OAuth2AccessToken generatedAccessToken = createMockAccessToken(Set.of("read", "write"));
            when(tokenGenerator.generate(any(OAuth2TokenContext.class))).thenReturn(generatedAccessToken);

            Map<String, Object> additionalParams = new HashMap<>();
            additionalParams.put("scope", "read write");

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, additionalParams);

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
            OAuth2AccessTokenAuthenticationToken accessTokenResult =
                    (OAuth2AccessTokenAuthenticationToken) result;
            assertThat(accessTokenResult.getAccessToken().getScopes())
                    .containsExactlyInAnyOrder("read", "write");
        }

        @Test
        @DisplayName("Invalid requested scope should throw INVALID_SCOPE")
        void invalidRequestedScopeThrows() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getScopes()).thenReturn(Set.of("read", "write", "admin"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            Map<String, Object> additionalParams = new HashMap<>();
            additionalParams.put("scope", "read delete");

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, additionalParams);

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("invalid_scope");
                        assertThat(oauthEx.getError().getDescription()).contains("delete");
                    });
        }

        @Test
        @DisplayName("Login facts of the internal request should reach the token and stay on the authorization")
        void loginFactsReachTheTokenAndStayOnTheAuthorization() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getScopes()).thenReturn(Set.of("read"));
            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            when(clientPrincipal.getClientAuthenticationMethod()).thenReturn(ClientAuthenticationMethod.NONE);
            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser")).thenReturn(Optional.of(user));
            when(tokenGenerator.generate(any(OAuth2TokenContext.class))).thenReturn(createMockAccessToken(Set.of("read")));

            Map<String, Object> additionalParams = new HashMap<>();
            additionalParams.put("auth_time", "1711276200");
            additionalParams.put("amr", "pwd otp mfa");
            additionalParams.put("acr", "AAL2");

            provider.authenticate(new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, additionalParams));

            ArgumentCaptor<OAuth2TokenContext> tokenContext = ArgumentCaptor.forClass(OAuth2TokenContext.class);
            verify(tokenGenerator).generate(tokenContext.capture());
            // The token engine hands the claims customizer the grant, which carries the login facts.
            AuthenticatedUserGrantAuthenticationToken grant =
                    (AuthenticatedUserGrantAuthenticationToken) tokenContext.getValue().getAuthorizationGrant();
            assertThat(grant.getAdditionalParameters()).containsEntry("auth_time", "1711276200")
                    .containsEntry("amr", "pwd otp mfa");
            ArgumentCaptor<OAuth2Authorization> saved = ArgumentCaptor.forClass(OAuth2Authorization.class);
            verify(authorizationService).save(saved.capture());
            assertThat((Object) saved.getValue().getAttribute("acr")).isEqualTo("AAL2");
            assertThat((Object) saved.getValue().getAttribute("auth_time")).isEqualTo("1711276200");
        }

        @Test
        @DisplayName("No requested scope should use default read scope")
        void noRequestedScopeUsesDefaultReadScope() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getScopes()).thenReturn(Set.of("read", "write"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            when(clientPrincipal.getClientAuthenticationMethod())
                    .thenReturn(ClientAuthenticationMethod.NONE);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            OAuth2AccessToken generatedAccessToken = createMockAccessToken(Set.of("read"));
            when(tokenGenerator.generate(any(OAuth2TokenContext.class))).thenReturn(generatedAccessToken);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
            OAuth2AccessTokenAuthenticationToken accessTokenResult =
                    (OAuth2AccessTokenAuthenticationToken) result;
            assertThat(accessTokenResult.getAccessToken().getScopes())
                    .containsExactly("read");
        }
    }

    @Nested
    @DisplayName("Refresh token conditional generation tests")
    class RefreshTokenTests {

        @Test
        @DisplayName("Client with REFRESH_TOKEN grant and non-NONE auth method should generate refresh token")
        void generatesRefreshTokenWhenConditionsMet() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getAuthorizationGrantTypes()).thenReturn(
                    Set.of(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER,
                            AuthorizationGrantType.REFRESH_TOKEN));
            when(registeredClient.getScopes()).thenReturn(Set.of("read"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            when(clientPrincipal.getClientAuthenticationMethod())
                    .thenReturn(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            OAuth2AccessToken generatedAccessToken = createMockAccessToken(Set.of("read"));
            OAuth2RefreshToken refreshTokenGenerated = new OAuth2RefreshToken(
                    "refresh-token-value", Instant.now(), Instant.now().plusSeconds(3600));

            when(tokenGenerator.generate(any(OAuth2TokenContext.class)))
                    .thenReturn(generatedAccessToken)
                    .thenReturn(refreshTokenGenerated);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
            OAuth2AccessTokenAuthenticationToken accessTokenResult =
                    (OAuth2AccessTokenAuthenticationToken) result;
            assertThat(accessTokenResult.getRefreshToken()).isNotNull();
            assertThat(accessTokenResult.getRefreshToken().getTokenValue())
                    .isEqualTo("refresh-token-value");
        }

        @Test
        @DisplayName("Client with NONE auth method should not generate refresh token")
        void noRefreshTokenForNoneAuthMethod() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getAuthorizationGrantTypes()).thenReturn(
                    Set.of(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER,
                            AuthorizationGrantType.REFRESH_TOKEN));
            when(registeredClient.getScopes()).thenReturn(Set.of("read"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            when(clientPrincipal.getClientAuthenticationMethod())
                    .thenReturn(ClientAuthenticationMethod.NONE);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            OAuth2AccessToken generatedAccessToken = createMockAccessToken(Set.of("read"));
            when(tokenGenerator.generate(any(OAuth2TokenContext.class)))
                    .thenReturn(generatedAccessToken);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
            OAuth2AccessTokenAuthenticationToken accessTokenResult =
                    (OAuth2AccessTokenAuthenticationToken) result;
            assertThat(accessTokenResult.getRefreshToken()).isNull();
        }

        @Test
        @DisplayName("Client without REFRESH_TOKEN grant type should not generate refresh token")
        void noRefreshTokenWithoutGrantType() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            // Only AUTHENTICATED_USER, no REFRESH_TOKEN
            when(registeredClient.getAuthorizationGrantTypes()).thenReturn(
                    Set.of(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER));
            when(registeredClient.getScopes()).thenReturn(Set.of("read"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);
            when(clientPrincipal.getClientAuthenticationMethod())
                    .thenReturn(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            OAuth2AccessToken generatedAccessToken = createMockAccessToken(Set.of("read"));
            when(tokenGenerator.generate(any(OAuth2TokenContext.class)))
                    .thenReturn(generatedAccessToken);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            Authentication result = provider.authenticate(token);

            assertThat(result).isInstanceOf(OAuth2AccessTokenAuthenticationToken.class);
            OAuth2AccessTokenAuthenticationToken accessTokenResult =
                    (OAuth2AccessTokenAuthenticationToken) result;
            assertThat(accessTokenResult.getRefreshToken()).isNull();
        }
    }

    @Nested
    @DisplayName("Token generation failure tests")
    class TokenGenerationTests {

        @Test
        @DisplayName("Null access token from generator should throw SERVER_ERROR")
        void nullAccessTokenThrows() {
            RegisteredClient registeredClient = createValidRegisteredClient();
            when(registeredClient.getScopes()).thenReturn(Set.of("read"));

            OAuth2ClientAuthenticationToken clientPrincipal = createAuthenticatedClient(registeredClient);

            Users user = createMockUser("testuser");
            when(userRepository.findByUsernameWithGroupsRolesAndPermissions("testuser"))
                    .thenReturn(Optional.of(user));

            when(tokenGenerator.generate(any(OAuth2TokenContext.class))).thenReturn(null);

            AuthenticatedUserGrantAuthenticationToken token = new AuthenticatedUserGrantAuthenticationToken(
                    clientPrincipal, "testuser", null, Collections.emptyMap());

            assertThatThrownBy(() -> provider.authenticate(token))
                    .isInstanceOf(OAuth2AuthenticationException.class)
                    .satisfies(ex -> {
                        OAuth2AuthenticationException oauthEx = (OAuth2AuthenticationException) ex;
                        assertThat(oauthEx.getError().getErrorCode()).isEqualTo("server_error");
                        assertThat(oauthEx.getError().getDescription())
                                .contains("failed to generate the access token");
                    });
        }
    }

    // -- helper methods --

    private OAuth2ClientAuthenticationToken createAuthenticatedClient(RegisteredClient registeredClient) {
        OAuth2ClientAuthenticationToken clientPrincipal = mock(OAuth2ClientAuthenticationToken.class);
        when(clientPrincipal.isAuthenticated()).thenReturn(true);
        when(clientPrincipal.getRegisteredClient()).thenReturn(registeredClient);
        when(clientPrincipal.getClientAuthenticationMethod())
                .thenReturn(ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
        return clientPrincipal;
    }

    private RegisteredClient createValidRegisteredClient() {
        RegisteredClient registeredClient = mock(RegisteredClient.class);
        when(registeredClient.getAuthorizationGrantTypes()).thenReturn(
                Set.of(AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER));
        when(registeredClient.getScopes()).thenReturn(Set.of("read", "write"));
        when(registeredClient.getId()).thenReturn("test-client-id");
        return registeredClient;
    }

    private Users createMockUser(String username) {
        Users user = mock(Users.class);
        when(user.getUsername()).thenReturn(username);
        when(user.getRoleNames()).thenReturn(List.of("ROLE_USER"));
        when(user.isEnabled()).thenReturn(true);
        return user;
    }

    private OAuth2AccessToken createMockAccessToken(Set<String> scopes) {
        Instant now = Instant.now();
        return new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER,
                "test-access-token-value",
                now,
                now.plusSeconds(3600),
                scopes);
    }
}
