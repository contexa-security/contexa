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
package io.contexa.contexacore.autonomous.utils;

import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The session identifier the engine gives a request. A token (OAuth2) request is identified by the login its token
 * carries (claim sid), with or without an HTTP session; a request whose identity names its sign-in (the session key of
 * an application without sessions) by that sign-in; any other request by its HTTP session. No request attribute of the
 * client names the session (the synthetic session attribute of the verification probes is gone).
 */
class RequestIdentityTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("A token request is identified by the login its token carries")
    void aTokenRequestIsIdentifiedByTheLoginItsTokenCarries() {
        SecurityContextHolder.getContext().setAuthentication(token("login-1"));

        assertThat(RequestIdentity.sessionId(new MockHttpServletRequest())).isEqualTo("login-1");
    }

    @Test
    @DisplayName("A token request holding an HTTP session is still identified by its login")
    void aTokenRequestHoldingAnHttpSessionIsStillIdentifiedByItsLogin() {
        SecurityContextHolder.getContext().setAuthentication(token("login-2"));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.getSession(true);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo("login-2");
    }

    @Test
    @DisplayName("A session request is identified by its HTTP session")
    void aSessionRequestIsIdentifiedByItsHttpSession() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of()));
        MockHttpServletRequest request = new MockHttpServletRequest();
        String sessionId = request.getSession(true).getId();

        assertThat(RequestIdentity.sessionId(request)).isEqualTo(sessionId);
    }

    @Test
    @DisplayName("A token without a login identifier has no session without an HTTP session")
    void aTokenWithoutALoginIdentifierHasNoSessionWithoutAnHttpSession() {
        SecurityContextHolder.getContext().setAuthentication(token(null));

        assertThat(RequestIdentity.sessionId(new MockHttpServletRequest())).isNull();
    }

    private static JwtAuthenticationToken token(String sid) {
        Instant now = Instant.now();
        Jwt.Builder jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("alice")
                .issuedAt(now).expiresAt(now.plusSeconds(300));
        if (sid != null) {
            jwt.claim("sid", sid);
        }
        return new JwtAuthenticationToken(jwt.build(), List.of());
    }

    @Test
    @DisplayName("An agents exchanged token has the agents session not the persons login")
    void anAgentsExchangedTokenHasTheAgentsSessionNotThePersonsLogin() {
        // The token carries the person's login (sid) and the agent as the actor.
        Instant now = Instant.now();
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("alice").claim("sid", "login-1")
                .claim("act", Map.of("sub", "agent-x")).issuedAt(now).expiresAt(now.plusSeconds(300)).build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, List.of()));

        String agentSession = RequestIdentity.sessionId(new MockHttpServletRequest());

        assertThat(agentSession).startsWith("agent:sid:").isNotEqualTo("login-1");
    }

    @Test
    @DisplayName("A clients own token is identified by its token within the client")
    void aClientsOwnTokenIsIdentifiedByItsTokenWithinTheClient() {
        Instant now = Instant.now();
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("report-client")
                .claim("client_id", "report-client").claim("jti", "token-1")
                .issuedAt(now).expiresAt(now.plusSeconds(300)).build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt, List.of()));

        assertThat(RequestIdentity.sessionId(new MockHttpServletRequest())).startsWith("client:jti:");
    }

    @Test
    @DisplayName("the session key a resolved identity names comes before the servlet session")
    void theSignInTheIdentityNamesComesBeforeTheServletSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.getSession(true);
        identify(request, ContexaIdentity.Source.RESOLVER, "login-seq-7", null);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo("login-seq-7");
    }

    @Test
    @DisplayName("the token's sid comes before the session key the identity names")
    void theTokensLoginComesBeforeTheIdentitysSessionKey() {
        JwtAuthenticationToken token = token("login-1");
        SecurityContextHolder.getContext().setAuthentication(token);
        MockHttpServletRequest request = new MockHttpServletRequest();
        identify(request, ContexaIdentity.Source.SPRING_SECURITY, "other-key", token);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo("login-1");
    }

    @Test
    @DisplayName("a request whose identity names no session key uses the servlet session")
    void anIdentityWithoutASessionKeyKeepsTheServletSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        String sessionId = request.getSession(true).getId();
        identify(request, ContexaIdentity.Source.RESOLVER, null, null);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo(sessionId);
    }

    @Test
    @DisplayName("the session key of an identity resolved for another authentication is not the current one's session")
    void theSessionKeyOfAnotherAuthenticationsIdentityIsNotUsed() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("admin", null, List.of()));
        MockHttpServletRequest request = new MockHttpServletRequest();
        String sessionId = request.getSession(true).getId();
        identify(request, ContexaIdentity.Source.RESOLVER, "legacy-login-7", null);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo(sessionId);
    }

    @Test
    @DisplayName("the session key of a user the application named beside its technical account is the request's session")
    void theSessionKeyOfAUserNamedBesideATechnicalAccountIsUsed() {
        Authentication technical = UsernamePasswordAuthenticationToken.authenticated("erp-service", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(technical);
        MockHttpServletRequest request = new MockHttpServletRequest();
        String sessionId = request.getSession(true).getId();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.namedForContexa(
                ContexaSubject.of("kim01", "kim01@corp.example").sessionKey("legacy-login-7").build(),
                ContexaIdentity.Source.RESOLVER, Set.of(), technical));

        assertThat(RequestIdentity.sessionId(request)).isEqualTo("legacy-login-7");

        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("admin", null, List.of()));
        assertThat(RequestIdentity.sessionId(request)).as("somebody else signed in meanwhile").isEqualTo(sessionId);

        SecurityContextHolder.clearContext();
        assertThat(RequestIdentity.sessionId(request)).as("the technical account is gone").isEqualTo("legacy-login-7");
    }

    @Test
    @DisplayName("an anonymous request without a Spring sign-in uses the session key of the identity the application named")
    void anAnonymousRequestUsesTheSessionKeyTheApplicationNamed() {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
        MockHttpServletRequest request = new MockHttpServletRequest();
        identify(request, ContexaIdentity.Source.REQUEST_ATTRIBUTE, "login-seq-8", null);

        assertThat(RequestIdentity.sessionId(request)).isEqualTo("login-seq-8");
    }

    private static void identify(MockHttpServletRequest request, ContexaIdentity.Source source, String sessionKey,
                                 Authentication readFrom) {
        ContexaSubject subject = ContexaSubject.of("kim01", "kim01@corp.example").sessionKey(sessionKey).build();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY,
                ContexaIdentity.resolved(subject, source, Set.of(), readFrom));
    }
}
