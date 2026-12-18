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
package io.contexa.contexacommon.bridge.resolver;

import io.contexa.contexacommon.security.bridge.AgentTokenClaims;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.resolver.TokenDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class AgentRedteamV5TokenRegressionTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    void elevenHopActorChainReportsDepthAboveMaxInsteadOfSilentTruncation() {
        Map<String, Object> act = Map.of("sub", "hop-11");
        for (int i = 10; i >= 1; i--) {
            act = Map.of("sub", "hop-" + i, "act", act);
        }
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("sub", "alice");
        claims.put("client_id", "agent-1");
        claims.put("act", act);
        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "RS256")
                .claims(c -> c.putAll(claims))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, List.of()));
        DelegationStamp stamp = new TokenDelegationStampResolver()
                .resolve(null, null, new BridgeProperties())
                .orElseThrow();
        Object depth = stamp.attributes().get("delegationChainDepth");
        assertThat(depth).isInstanceOf(Integer.class);
        assertThat((Integer) depth).isGreaterThan(10);
    }

    @Test
    void appSubjectTypeWithoutActAndDistinctSubIsRecognizedAsClientOwnToken() {
        Map<String, Object> claims = Map.of(
                "sub", "agent-sp-1",
                "azp", "agent-app-1",
                "idtyp", "app");
        assertThat(AgentTokenClaims.isClientOwnToken(claims, new BridgeProperties.Delegation.Token())).isTrue();
    }
}
