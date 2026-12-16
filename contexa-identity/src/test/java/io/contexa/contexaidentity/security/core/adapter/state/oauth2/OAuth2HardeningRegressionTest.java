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

import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationAuthorizer;
import io.contexa.contexaidentity.security.agent.OAuth2AgentConfirmationAuthorizer;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.zerotrust.stepup.StepUpOptionsStore;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.util.matcher.RequestMatcher;

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class OAuth2HardeningRegressionTest {

    @Test
    void cookieRefreshSharedStoreEncryptsTokensAndSharesAcrossNodes() {
        InMemoryStepUpStore shared = new InMemoryStepUpStore();
        TokenService tokenService = mock(TokenService.class);
        when(tokenService.resolveRefreshToken(any())).thenReturn("raw-refresh-token-123");
        when(tokenService.refresh("raw-refresh-token-123"))
                .thenReturn(new TokenService.RefreshResult("secret-access-new", "secret-refresh-new"));
        when(tokenService.prepareTokensForTransport(anyString(), anyString()))
                .thenReturn(mock(TokenTransportResult.class));

        OAuth2CookieTokenSupport nodeA = new OAuth2CookieTokenSupport(tokenService, shared);
        OAuth2CookieTokenSupport nodeB = new OAuth2CookieTokenSupport(tokenService, shared);

        assertThat(nodeA.refreshCookies(new MockHttpServletRequest(), new MockHttpServletResponse(), null)).isTrue();
        assertThat(shared.values.values()).hasSize(1);
        String stored = (String) shared.values.values().iterator().next();
        assertThat(stored).startsWith("enc:v1:")
                .doesNotContain("secret-access-new")
                .doesNotContain("secret-refresh-new");

        assertThat(nodeB.refreshCookies(new MockHttpServletRequest(), new MockHttpServletResponse(), null)).isTrue();
        verify(tokenService, times(1)).refresh("raw-refresh-token-123");
    }

    @Test
    void oauth2ConfirmationAuthorizerRemovesAuthorizationOnConsume() {
        OAuth2AuthorizationService authorizations = mock(OAuth2AuthorizationService.class);
        RegisteredClientRepository clients = mock(RegisteredClientRepository.class);
        AgentConfirmationAuthorizer fallback = mock(AgentConfirmationAuthorizer.class);
        OAuth2Authorization recorded = mock(OAuth2Authorization.class);
        when(authorizations.findById("auth-1")).thenReturn(recorded);

        OAuth2AgentConfirmationAuthorizer authorizer = new OAuth2AgentConfirmationAuthorizer(
                authorizations, clients, null, fallback);
        Instant now = Instant.parse("2026-12-17T00:00:00Z");
        AgentConfirmation used = new AgentConfirmation(
                "c1", null, "DELEGATED_AGENT", "alice", "bot-1", null, "alice",
                "h", "POST", "/x", AgentConfirmation.DECISION_CHALLENGE, null, null,
                AgentConfirmation.Status.USED, now, now.plusSeconds(60), now, "alice", null,
                OAuth2AgentConfirmationAuthorizer.PREFIX + "auth-1", now, 0L);

        authorizer.consumed(used);
        verify(authorizations).remove(recorded);
        verify(authorizations, never()).save(any());
    }

    @Test
    void tokenRequestScopeMatchesProtectedResourceMetadata() {
        RequestMatcher matcher = TokenRequestScope.matcher(
                new DefaultBearerTokenResolver(), null, List.of(), List.of());
        MockHttpServletRequest prm = new MockHttpServletRequest("GET", "/.well-known/oauth-protected-resource");
        assertThat(matcher.matches(prm)).isTrue();
    }

    private static final class InMemoryStepUpStore implements StepUpOptionsStore {
        final Map<String, Serializable> values = new ConcurrentHashMap<>();

        @Override
        public void put(String key, Serializable value) {
            values.put(key, value);
        }

        @Override
        @SuppressWarnings("unchecked")
        public <T extends Serializable> T peek(String key, Class<T> type) {
            Serializable val = values.get(key);
            return type.isInstance(val) ? (T) val : null;
        }

        @Override
        public boolean claim(String key, Duration holdFor) {
            return true;
        }

        @Override
        public void release(String key) {
        }

        @Override
        public long increment(String key, Duration holdFor) {
            return 1L;
        }

        @Override
        public void clearCount(String key) {
        }

        @Override
        public boolean holds(String key) {
            return values.containsKey(key);
        }

        @Override
        @SuppressWarnings("unchecked")
        public <T extends Serializable> T take(String key, Class<T> type) {
            Serializable val = values.remove(key);
            return type.isInstance(val) ? (T) val : null;
        }
    }
}
