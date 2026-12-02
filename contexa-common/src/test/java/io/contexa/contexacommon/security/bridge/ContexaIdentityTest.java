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
package io.contexa.contexacommon.security.bridge;

import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The user Contexa decides a request for. The application's signed-in user
 * comes first; without one, the user the bridge resolved for Contexa alone; never the application's security context
 * written by Contexa.
 */
@DisplayName("The identity Contexa decides for")
class ContexaIdentityTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("When the application has a signed-in user, that user is decided for")
    void theApplicationsUserComesFirst() {
        Authentication application = UsernamePasswordAuthenticationToken.authenticated("alice", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.getContext().setAuthentication(application);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.IDENTITY, signedIn("bob"));

        assertThat(ContexaIdentity.of(request)).isSameAs(application);
    }

    @Test
    @DisplayName("When the application's user is anonymous, the identity the bridge resolved for Contexa alone is decided for")
    void theBridgedUserStandsInForAnAnonymousRequest() {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
        Authentication bridged = signedIn("bob");
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.IDENTITY, bridged);

        assertThat(ContexaIdentity.of(request)).isSameAs(bridged);
        assertThat(SecurityContextHolder.getContext().getAuthentication())
                .as("the application's security context is not changed")
                .isInstanceOf(AnonymousAuthenticationToken.class);
    }

    @Test
    @DisplayName("Without a resolved identity, the application's security context is returned as it is")
    void withoutAnyUserTheContextIsGivenBackAsItIs() {
        AnonymousAuthenticationToken anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));
        SecurityContextHolder.getContext().setAuthentication(anonymous);

        assertThat(ContexaIdentity.of(new MockHttpServletRequest())).isSameAs(anonymous);
        assertThat(ContexaIdentity.of(null)).isSameAs(anonymous);
        SecurityContextHolder.clearContext();
        assertThat(ContexaIdentity.of(new MockHttpServletRequest())).isNull();
    }

    @Test
    @DisplayName("The subject id follows one rule: the authentication's name (getName), normalised")
    void theSubjectIdIsTheNameOfTheAuthentication() {
        assertThat(ContexaIdentity.subjectId(signedIn(" alice "))).isEqualTo("alice");
        assertThat(ContexaIdentity.subjectId(signedIn(" "))).isNull();
        assertThat(ContexaIdentity.subjectId(null)).isNull();
    }

    @Test
    @DisplayName("The user id of a request is the identity Contexa resolved first (the user a mapper or resolver named)")
    void theUserIdOfARequestIsTheResolvedIdentitys() {
        SecurityContextHolder.getContext().setAuthentication(signedIn("alice"));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.resolved(
                ContexaSubject.of("E1001", "e1001@corp.example").sessionKey("login-9").build(),
                ContexaIdentity.Source.SPRING_SECURITY, List.of(), null));

        assertThat(ContexaIdentity.userId(request)).isEqualTo("E1001");
        assertThat(ContexaIdentity.sessionKey(request)).isEqualTo("login-9");
    }

    @Test
    @DisplayName("Without a resolved identity, or when it did not resolve, the subject id of the request's authentication is used")
    void withoutAResolvedIdentityTheAuthenticationNamesTheUser() {
        SecurityContextHolder.getContext().setAuthentication(signedIn("alice"));
        MockHttpServletRequest unseen = new MockHttpServletRequest();
        MockHttpServletRequest unresolved = new MockHttpServletRequest();
        unresolved.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.absent());

        assertThat(ContexaIdentity.userId(unseen)).isEqualTo("alice");
        assertThat(ContexaIdentity.userId(unresolved)).isEqualTo("alice");
        assertThat(ContexaIdentity.sessionKey(unresolved)).isNull();
        assertThat(ContexaIdentity.userId(null)).isEqualTo("alice");
    }

    @Test
    @DisplayName("When deciding for a handed-over principal, the resolved identity still comes first; without it the authentication's principal and the container user's canonical name are used, and an anonymous user is no user")
    void theUserIdWithAPrincipalStandingIn() {
        MockHttpServletRequest resolved = new MockHttpServletRequest();
        resolved.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.resolved(
                ContexaSubject.of("E1001", "e1001@corp.example").build(), ContexaIdentity.Source.RESOLVER, List.of(), null));
        MockHttpServletRequest unseen = new MockHttpServletRequest();
        AnonymousAuthenticationToken anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

        assertThat(ContexaIdentity.userId(resolved, signedIn("alice"))).isEqualTo("E1001");
        assertThat(ContexaIdentity.userId(unseen, signedIn(" alice "))).isEqualTo("alice");
        assertThat(ContexaIdentity.userId(unseen, () -> " container-kim ")).isEqualTo("container-kim");
        assertThat(ContexaIdentity.userId(unseen, anonymous)).isNull();
        assertThat(ContexaIdentity.userId(unseen, null)).isNull();
    }

    private static Authentication signedIn(String name) {
        TestingAuthenticationToken authentication = new TestingAuthenticationToken(name, null, "ROLE_USER");
        authentication.setAuthenticated(true);
        return authentication;
    }
}
