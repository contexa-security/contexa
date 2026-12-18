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

import io.contexa.contexacommon.enums.OAuth2ServerMode;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.subject.AgentClientDirectory;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.AgentAccountMfaPolicyEvaluator;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

import java.time.Instant;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AgentRedteamV5IdentityRegressionTest {

    @Test
    void refusesSuspendedIntermediateActorWhileLeavingPlainInternalPersonTokenUntouched() {
        AtomicInteger asked = new AtomicInteger();
        AgentClientDirectory directory = new AgentClientDirectory() {
            @Override
            public Optional<String> activeAgentForClient(String tenantId, String clientId) {
                return Optional.empty();
            }

            @Override
            public boolean suspendedAgentClient(String tenantId, String clientId) {
                asked.incrementAndGet();
                return "evil-mid".equals(clientId) || "evil-cid".equals(clientId);
            }
        };
        OAuth2JwtAuthenticationConverter converter = converterWith(directory);

        // Plain internal person token without act MUST NOT query directory
        int before = asked.get();
        converter.convert(jwt(Map.of("sub", "alice", "client_id", "default-client", "scope", "read")));
        assertThat(asked.get()).isEqualTo(before);

        // Suspended intermediate actor in act.act.sub must be refused even when outer client_id is healthy
        Map<String, Object> nested = Map.of("sub", "good-outer", "act", Map.of("sub", "evil-mid"));
        assertThatThrownBy(() -> converter.convert(jwt(Map.of("sub", "alice", "client_id", "good-outer", "act", nested))))
                .isInstanceOf(InvalidBearerTokenException.class);

        // Suspended second client_id claim alongside healthy azp must be refused
        Map<String, Object> dual = new LinkedHashMap<>();
        dual.put("sub", "alice");
        dual.put("azp", "good-azp");
        dual.put("client_id", "evil-cid");
        assertThatThrownBy(() -> converter.convert(jwt(dual)))
                .isInstanceOf(InvalidBearerTokenException.class);

        // 11-hop actor chain must be refused
        Map<String, Object> deep = Map.of("sub", "hop-11");
        for (int i = 10; i >= 1; i--) {
            deep = Map.of("sub", "hop-" + i, "act", deep);
        }
        Map<String, Object> deepClaims = Map.of("sub", "alice", "client_id", "good-outer", "act", deep);
        assertThatThrownBy(() -> converter.convert(jwt(deepClaims)))
                .isInstanceOf(InvalidBearerTokenException.class);
    }

    @Test
    @SuppressWarnings("unchecked")
    void mfaPolicyEvaluatorResolvesTenantScopedAgentAccountViaDirectoryTenant() {
        AgentClientDirectory directory = new AgentClientDirectory() {
            @Override
            public Optional<String> activeAgentForClient(String tenantId, String clientId) {
                return "tenant-a".equals(tenantId) && "bot-a".equals(clientId)
                        ? Optional.of("agent-a") : Optional.empty();
            }

            @Override
            public Optional<String> tenantOfClient(String clientId) {
                return "bot-a".equals(clientId) ? Optional.of("tenant-a") : Optional.empty();
            }
        };
        ObjectProvider<AgentClientDirectory> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(directory);
        AgentAccountMfaPolicyEvaluator evaluator = new AgentAccountMfaPolicyEvaluator(
                mock(ZeroTrustActionRepository.class), provider);
        FactorContext ctx = mock(FactorContext.class);
        when(ctx.getUsername()).thenReturn("bot-a");
        assertThat(evaluator.supports(ctx)).isTrue();
    }

    @SuppressWarnings({"unchecked", "rawtypes"})
    private OAuth2JwtAuthenticationConverter converterWith(AgentClientDirectory directory) {
        AuthContextProperties properties = new AuthContextProperties();
        properties.setOauth2ServerMode(OAuth2ServerMode.RESOURCE_SERVER);
        ApplicationContext context = mock(ApplicationContext.class);
        HttpSecurity http = mock(HttpSecurity.class);
        when(http.getSharedObject(ApplicationContext.class)).thenReturn(context);
        UserDetailsService uds = mock(UserDetailsService.class);
        UserDetails ud = mock(UserDetails.class);
        when(ud.isEnabled()).thenReturn(true);
        when(ud.getAuthorities()).thenReturn((Collection) List.of(new SimpleGrantedAuthority("ROLE_USER")));
        when(uds.loadUserByUsername("alice")).thenReturn(ud);
        ObjectProvider<UserDetailsService> udsP = mock(ObjectProvider.class);
        when(udsP.getIfUnique()).thenReturn(uds);
        when(context.getBeanProvider(UserDetailsService.class)).thenReturn(udsP);
        ObjectProvider<AuthContextProperties> propP = mock(ObjectProvider.class);
        when(propP.getIfAvailable()).thenReturn(properties);
        when(context.getBeanProvider(AuthContextProperties.class)).thenReturn(propP);
        ObjectProvider<AgentClientDirectory> dirP = mock(ObjectProvider.class);
        when(dirP.getIfAvailable()).thenReturn(directory);
        when(context.getBeanProvider(AgentClientDirectory.class)).thenReturn(dirP);
        ObjectProvider<BridgeProperties> bridgeP = mock(ObjectProvider.class);
        when(bridgeP.getIfAvailable()).thenReturn(new BridgeProperties());
        when(context.getBeanProvider(BridgeProperties.class)).thenReturn(bridgeP);
        return new OAuth2JwtAuthenticationConverter(http);
    }

    private static Jwt jwt(Map<String, Object> claims) {
        return Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .claims(c -> c.putAll(claims))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
    }
}
