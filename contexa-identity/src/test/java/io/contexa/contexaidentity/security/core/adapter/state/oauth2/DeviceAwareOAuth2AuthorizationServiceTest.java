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
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.zerotrust.stepup.InMemoryStepUpOptionsStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.PreparedStatementCallback;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class DeviceAwareOAuth2AuthorizationServiceTest {

    private static final RegisteredClient CLIENT = RegisteredClient.withId("internal-client-id")
            .clientId("internal-client")
            .clientSecret("{noop}secret")
            .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
            .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
            .build();

    private final Map<String, OAuth2Authorization> stored = new HashMap<>();
    private OAuth2AuthorizationService delegate;
    private JdbcTemplate jdbcTemplate;
    private AuthContextProperties properties;
    private DeviceAwareOAuth2AuthorizationService service;

    @BeforeEach
    void setUp() {
        delegate = mock(OAuth2AuthorizationService.class);
        jdbcTemplate = mock(JdbcTemplate.class);
        properties = new AuthContextProperties();
        when(delegate.findById(anyString())).thenAnswer(invocation -> stored.get(invocation.<String>getArgument(0)));
        when(jdbcTemplate.queryForList(anyString(), eq(String.class), anyString()))
                .thenAnswer(invocation -> List.copyOf(stored.keySet()));
        service = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties);
    }

    @Test
    @DisplayName("A new login invalidates the earlier login when multiple logins are not allowed")
    void newLoginInvalidatesEarlierLogin() {
        properties.setAllowMultipleLogins(false);
        OAuth2Authorization first = authorization("first", "refresh-1", Instant.now().minusSeconds(60));
        stored.put(first.getId(), first);

        service.save(authorization("second", "refresh-2", Instant.now()));

        ArgumentCaptor<OAuth2Authorization> saved = ArgumentCaptor.forClass(OAuth2Authorization.class);
        verify(delegate, atLeastOnce()).save(saved.capture());
        assertThat(saved.getAllValues())
                .anySatisfy(authorization -> {
                    assertThat(authorization.getId()).isEqualTo("first");
                    assertThat(authorization.getRefreshToken().isInvalidated()).isTrue();
                });
    }

    @Test
    @DisplayName("Rotating the refresh token of an existing login does not count as a new login")
    void updateOfExistingAuthorizationSkipsLoginLimit() {
        properties.setAllowMultipleLogins(true);
        properties.setMaxConcurrentLogins(2);
        OAuth2Authorization deviceA = authorization("device-a", "refresh-a", Instant.now().minusSeconds(120));
        OAuth2Authorization deviceB = authorization("device-b", "refresh-b", Instant.now().minusSeconds(60));
        stored.put(deviceA.getId(), deviceA);
        stored.put(deviceB.getId(), deviceB);

        OAuth2Authorization rotatedB = authorization("device-b", "refresh-b-rotated", Instant.now());
        service.save(rotatedB);

        verify(jdbcTemplate, never()).queryForList(anyString(), eq(String.class), anyString());
        ArgumentCaptor<OAuth2Authorization> saved = ArgumentCaptor.forClass(OAuth2Authorization.class);
        verify(delegate).save(saved.capture());
        assertThat(saved.getValue()).isSameAs(rotatedB);
    }

    @Test
    @DisplayName("A stored login that cannot be read is removed and leaves the transaction of the new login alone")
    void unreadableLoginLeavesTheTransactionOfTheNewLoginAlone() {
        PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
        when(transactions.getTransaction(any())).thenAnswer(invocation -> new SimpleTransactionStatus(false));
        service = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties, new TransactionTemplate(transactions));
        when(jdbcTemplate.queryForList(anyString(), eq(String.class), anyString())).thenReturn(List.of("unreadable"));
        when(delegate.findById("unreadable")).thenThrow(new IllegalArgumentException("Unexpected character ('\\' (code 92))"));

        OAuth2Authorization login = authorization("new-login", "refresh-new", Instant.now());
        service.save(login);

        verify(transactions, never()).rollback(any());
        verify(jdbcTemplate).update(contains("DELETE FROM ctxa_oauth2_authorization"), eq("unreadable"));
        verify(delegate).save(login);
    }

    @Test
    @DisplayName("A new login takes the lock on the person before it reads the earlier logins, and stores itself after")
    void newLoginLocksThePersonBeforeItReadsTheEarlierLogins() {
        PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
        when(transactions.getTransaction(any())).thenAnswer(invocation -> new SimpleTransactionStatus(true));
        service = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties, new TransactionTemplate(transactions));
        properties.setAllowMultipleLogins(false);
        OAuth2Authorization login = authorization("new-login", "refresh-new", Instant.now());

        service.save(login);

        InOrder order = inOrder(jdbcTemplate, delegate);
        order.verify(jdbcTemplate).execute(contains("pg_advisory_xact_lock"), any(PreparedStatementCallback.class));
        order.verify(jdbcTemplate).queryForList(anyString(), eq(String.class), anyString());
        order.verify(delegate).save(login);
    }

    @Test
    @DisplayName("An update of a stored login takes no lock on the person")
    void updateOfAStoredLoginTakesNoLock() {
        PlatformTransactionManager transactions = mock(PlatformTransactionManager.class);
        when(transactions.getTransaction(any())).thenAnswer(invocation -> new SimpleTransactionStatus(true));
        service = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties, new TransactionTemplate(transactions));
        OAuth2Authorization known = authorization("known", "refresh-known", Instant.now().minusSeconds(60));
        stored.put(known.getId(), known);

        service.save(authorization("known", "refresh-rotated", Instant.now()));

        verify(jdbcTemplate, never()).execute(anyString(), any(PreparedStatementCallback.class));
    }

    @Test
    @DisplayName("Replaying a rotated refresh token across nodes revokes the entire authorization family (RFC 9700)")
    void replayingRotatedRefreshTokenAcrossNodesRevokesFamily() {
        InMemoryStepUpOptionsStore shared = new InMemoryStepUpOptionsStore();
        DeviceAwareOAuth2AuthorizationService node1 = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties);
        DeviceAwareOAuth2AuthorizationService node2 = new DeviceAwareOAuth2AuthorizationService(delegate, jdbcTemplate, properties);
        node1.setRotatedRefreshTokenStore(shared);
        node2.setRotatedRefreshTokenStore(shared);
        when(delegate.findById(anyString())).thenAnswer(invocation -> stored.get(invocation.<String>getArgument(0)));
        doAnswer(invocation -> {
            OAuth2Authorization auth = invocation.getArgument(0);
            stored.put(auth.getId(), auth);
            return null;
        }).when(delegate).save(any(OAuth2Authorization.class));

        OAuth2Authorization initial = authorization("fam-1", "rt-1", Instant.now().minusSeconds(60));
        stored.put(initial.getId(), initial);
        node1.save(authorization("fam-1", "rt-2", Instant.now()));

        // Unknown token triggers no revocation
        assertThat(node2.revokeFamilyIfRotatedRefreshToken("rt-never-issued")).isFalse();
        assertThat(stored.get("fam-1").getRefreshToken().isInvalidated()).isFalse();

        // Replay of rotated rt-1 on node2 invalidates rt-2 and at-2
        assertThat(node2.revokeFamilyIfRotatedRefreshToken("rt-1")).isTrue();
        assertThat(stored.get("fam-1").getRefreshToken().isInvalidated()).isTrue();
        assertThat(stored.get("fam-1").getAccessToken().isInvalidated()).isTrue();
    }

    private static OAuth2Authorization authorization(String id, String refreshTokenValue, Instant issuedAt) {
        return OAuth2Authorization.withRegisteredClient(CLIENT)
                .id(id)
                .principalName("alice")
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .accessToken(new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER,
                        "access-" + refreshTokenValue, issuedAt, issuedAt.plusSeconds(3600)))
                .refreshToken(new OAuth2RefreshToken(refreshTokenValue, issuedAt, issuedAt.plusSeconds(86400)))
                .build();
    }
}
