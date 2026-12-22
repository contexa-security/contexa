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
package io.contexa.autoconfigure.identity;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.DeviceAwareOAuth2AuthorizationService;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.OAuth2StateAdapter;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationToken;
import io.contexa.contexaidentity.security.token.wrapper.OAuth2TokenRequestWrapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.time.Duration;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * The reuse of a rotated refresh token on the real chain (RFC 9700 section 4.14.2), at both doors a refresh token is
 * renewed at: Spring's token endpoint and Contexa's refresh entry point, which token cookies share. Whether the tokens
 * issued since are revoked must not depend on the token exchange setting, which edits the same provider list.
 */
class RotatedRefreshTokenReuseTest {

    private final ObjectMapper json = ContexaJsonMappers.mapper();
    private AnnotationConfigWebApplicationContext context;
    private MockMvc mvc;

    private enum Door {
        TOKEN_ENDPOINT, REFRESH_ENTRY_POINT
    }

    private record Tokens(String access, String refresh) {
    }

    private void start(boolean reuseDetection, boolean tokenExchange) {
        AuthContextProperties properties = new AuthContextProperties();
        properties.getOauth2().setClientSecret("internal-secret");
        properties.getOauth2().setRefreshTokenReuseDetectionEnabled(reuseDetection);
        properties.getOauth2().setTokenExchangeEnabled(tokenExchange);
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.addBeanFactoryPostProcessor(beans -> beans.registerSingleton("authContextProperties", properties));
        context.register(RotatingConfig.class);
        context.refresh();
        mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();

        // Rotation as Contexa registers its client, and access tokens inside the clock skew of Spring's client (60
        // seconds), so that the refresh entry point renews at once and does not give a good token back.
        RegisteredClientRepository clients = context.getBean(RegisteredClientRepository.class);
        clients.save(RegisteredClient.from(clients.findByClientId("default-client"))
                .tokenSettings(TokenSettings.builder().reuseRefreshTokens(false)
                        .accessTokenTimeToLive(Duration.ofSeconds(50)).build())
                .build());
    }

    @AfterEach
    void close() {
        if (context != null) {
            context.close();
        }
    }

    @ParameterizedTest(name = "renewed at {0}, reused at {1}, token exchange {2}")
    @CsvSource({
            "TOKEN_ENDPOINT, TOKEN_ENDPOINT, false",
            "TOKEN_ENDPOINT, TOKEN_ENDPOINT, true",
            "REFRESH_ENTRY_POINT, REFRESH_ENTRY_POINT, false",
            "REFRESH_ENTRY_POINT, REFRESH_ENTRY_POINT, true",
            "TOKEN_ENDPOINT, REFRESH_ENTRY_POINT, false",
            "REFRESH_ENTRY_POINT, TOKEN_ENDPOINT, false"
    })
    @DisplayName("A rotated refresh token that comes back is refused and ends the tokens issued since")
    void aRotatedTokenThatComesBackEndsTheTokensIssuedSince(Door renewedAt, Door reusedAt, boolean tokenExchange)
            throws Exception {
        start(true, tokenExchange);
        Tokens first = signIn();
        Tokens second = tokensOf(renew(renewedAt, first.refresh()));
        assertThat(second.refresh()).isNotEqualTo(first.refresh());
        assertThat(callApi(second.access())).isEqualTo(200);

        assertRefused(reusedAt, renew(reusedAt, first.refresh()));

        assertThat(callApi(second.access())).isEqualTo(401);
        assertRefused(renewedAt, renew(renewedAt, second.refresh()));
    }

    @ParameterizedTest
    @EnumSource(Door.class)
    @DisplayName("With the detection off the old token is refused and the tokens issued since go on")
    void withTheDetectionOffTheTokensIssuedSinceGoOn(Door door) throws Exception {
        start(false, false);
        Tokens first = signIn();
        Tokens second = tokensOf(renew(door, first.refresh()));

        assertRefused(door, renew(door, first.refresh()));

        assertThat(callApi(second.access())).isEqualTo(200);
        tokensOf(renew(door, second.refresh()));
    }

    @ParameterizedTest
    @EnumSource(Door.class)
    @DisplayName("A refresh token that was never issued is refused and ends nobody's tokens")
    void aTokenNeverIssuedEndsNothing(Door door) throws Exception {
        start(true, false);
        Tokens held = tokensOf(renew(door, signIn().refresh()));

        assertRefused(door, renew(door, "never-issued"));

        assertThat(callApi(held.access())).isEqualTo(200);
        tokensOf(renew(door, held.refresh()));
    }

    @Test
    @DisplayName("The reuse ends the sign-in it came from and no other sign-in of the person")
    void anotherSignInOfThePersonGoesOn() throws Exception {
        start(true, false);
        Tokens elsewhere = signIn();
        Tokens first = signIn();
        tokensOf(renew(Door.REFRESH_ENTRY_POINT, first.refresh()));

        assertRefused(Door.REFRESH_ENTRY_POINT, renew(Door.REFRESH_ENTRY_POINT, first.refresh()));

        assertThat(callApi(elsewhere.access())).isEqualTo(200);
        tokensOf(renew(Door.REFRESH_ENTRY_POINT, elsewhere.refresh()));
    }

    private Tokens signIn() throws Exception {
        return tokensOf(mvc.perform(post("/oauth2/token")
                        .header("Authorization", basic())
                        .requestAttr(OAuth2TokenRequestWrapper.INTERNAL_REQUEST_ATTRIBUTE, true)
                        .param("grant_type", AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER.getValue())
                        .param("username", "alice"))
                .andReturn());
    }

    private MvcResult renew(Door door, String refreshToken) throws Exception {
        if (door == Door.TOKEN_ENDPOINT) {
            return mvc.perform(post("/oauth2/token")
                            .header("Authorization", basic())
                            .param("grant_type", "refresh_token")
                            .param("refresh_token", refreshToken))
                    .andReturn();
        }
        return mvc.perform(post("/api/refresh")
                        .header("X-Requested-With", "XMLHttpRequest")
                        .header("X-Refresh-Token", refreshToken))
                .andReturn();
    }

    private void assertRefused(Door door, MvcResult result) throws Exception {
        String answer = result.getResponse().getContentAsString();
        assertThat(result.getResponse().getStatus()).as(answer).isEqualTo(door == Door.TOKEN_ENDPOINT ? 400 : 401);
        assertThat(answer).contains(door == Door.TOKEN_ENDPOINT ? "invalid_grant" : "INVALID_REFRESH_TOKEN");
    }

    private Tokens tokensOf(MvcResult result) throws Exception {
        String answer = result.getResponse().getContentAsString();
        assertThat(result.getResponse().getStatus()).as(answer).isEqualTo(200);
        JsonNode body = json.readTree(answer);
        return body.has("access_token")
                ? new Tokens(body.get("access_token").asText(), body.get("refresh_token").asText())
                : new Tokens(body.get("accessToken").asText(), body.get("refreshToken").asText());
    }

    private int callApi(String accessToken) throws Exception {
        return mvc.perform(get("/api/orders").header("Authorization", "Bearer " + accessToken))
                .andReturn().getResponse().getStatus();
    }

    private static String basic() {
        return "Basic " + Base64.getEncoder().encodeToString("default-client:internal-secret".getBytes());
    }

    @Configuration
    @Import(TokenRightsChainIntegrationTest.RefreshConfig.class)
    static class RotatingConfig {

        /** Contexa's store, which remembers rotated tokens, over Spring's in-memory one. */
        @Bean(name = OAuth2StateAdapter.CONTEXA_AUTHORIZATION_SERVICE)
        OAuth2AuthorizationService authorizationService(AuthContextProperties properties) {
            return new DeviceAwareOAuth2AuthorizationService(new InMemoryOAuth2AuthorizationService(),
                    mock(JdbcTemplate.class), properties);
        }
    }
}
