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
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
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
    @DisplayName("A user the application signed in is the one decided for")
    void theApplicationsUserComesFirst() {
        Authentication application = UsernamePasswordAuthenticationToken.authenticated("alice", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.getContext().setAuthentication(application);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.IDENTITY, signedIn("bob"));

        assertThat(ContexaIdentity.of(request)).isSameAs(application);
    }

    @Test
    @DisplayName("For an anonymous application user the identity the bridge resolved for Contexa alone is decided for")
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
    @DisplayName("Without a resolved identity the application's security context is given back as it is")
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
    @DisplayName("The subject ID follows one rule: the authentication's name (getName), trimmed")
    void theSubjectIdIsTheNameOfTheAuthentication() {
        assertThat(ContexaIdentity.subjectId(signedIn(" alice "))).isEqualTo("alice");
        assertThat(ContexaIdentity.subjectId(signedIn(" "))).isNull();
        assertThat(ContexaIdentity.subjectId(null)).isNull();
    }

    @Test
    @DisplayName("The user ID of a request is the identity Contexa resolved first (the user a mapper or resolver named)")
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
    @DisplayName("Without a resolved identity, or with one that did not hold, the subject ID of the request's authentication is used")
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
    @DisplayName("For the user the application's mapper failed on the name Spring Security holds does not stand in; another user's does")
    void theNameDoesNotStandInForTheUserTheMapperFailedOn() {
        Authentication kim = signedIn("E-1001");
        SecurityContextHolder.getContext().setAuthentication(kim);
        ContexaIdentity unknown = ContexaIdentity.unknownToTheMapper(List.of(SubjectProblem.MAPPER_FAILED), kim);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, unknown);

        assertThat(unknown.isResolved()).isFalse();
        assertThat(unknown.getOutcome()).isEqualTo(ContexaIdentity.Outcome.FAILED);
        assertThat(ContexaIdentity.userId(request)).isNull();
        assertThat(ContexaIdentity.userId(request, kim)).isNull();
        assertThat(ContexaIdentity.userId(request, signedIn(" E-1001 "))).as("the same sign-in, read again").isNull();
        assertThat(ContexaIdentity.userId(request, signedIn("lee02"))).as("another user").isEqualTo("lee02");
        assertThat(ContexaIdentity.subjectId(kim)).as("what Spring Security says is not changed").isEqualTo("E-1001");

        ContexaIdentity before = ContexaIdentity.bindWithoutRequest(unknown);
        try {
            assertThat(ContexaIdentity.userId(null, kim)).as("a thread without a request").isNull();
        } finally {
            ContexaIdentity.bindWithoutRequest(before);
        }
    }

    @Test
    @DisplayName("A name longer than a user id may be names nobody, and is never cut: another user may have the cut name")
    void aNameLongerThanAUserIdNamesNobody() {
        String longest = "k".repeat(ContexaSubject.MAX_TEXT_LENGTH);
        MockHttpServletRequest request = new MockHttpServletRequest();

        assertThat(ContexaIdentity.subjectId(signedIn(" " + longest + " "))).isEqualTo(longest);
        assertThat(ContexaIdentity.subjectId(signedIn(longest + "k"))).isNull();
        assertThat(ContexaIdentity.userId(request, signedIn(longest + "k"))).isNull();
        assertThat(ContexaIdentity.userId(request, () -> longest)).as("the container's user").isEqualTo(longest);
        assertThat(ContexaIdentity.userId(request, () -> longest + "k")).isNull();
    }

    @Test
    @DisplayName("With a principal handed over the resolved identity still comes first; without one the standard name of the authentication's subject or the container user is used, and an anonymous one is no user")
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

    @Test
    @DisplayName("Without a request the user said for this thread answers for the authentication it was read from, and for no other")
    void theUserSaidForAThreadWithoutARequest() {
        Authentication given = signedIn("E-1001");
        ContexaIdentity mapped = ContexaIdentity.mapped(ContexaSubject.of("kim01", "kim01@corp.example").build(), List.of(), given);

        ContexaIdentity before = ContexaIdentity.bindWithoutRequest(mapped);
        try {
            assertThat(before).as("nothing was said before").isNull();
            assertThat(ContexaIdentity.userId(null, given)).isEqualTo("kim01");
            assertThat(ContexaIdentity.userId(null, signedIn("batch"))).as("another authentication").isEqualTo("batch");
            assertThat(ContexaIdentity.userId(new MockHttpServletRequest(), given)).as("a request has its own").isEqualTo("E-1001");
            assertThat(ContexaIdentity.bindWithoutRequest(null)).as("a call within the call").isSameAs(mapped);
            assertThat(ContexaIdentity.userId(null, given)).isEqualTo("E-1001");
        } finally {
            ContexaIdentity.bindWithoutRequest(before);
        }
        assertThat(ContexaIdentity.userId(null, given)).as("after the call").isEqualTo("E-1001");
    }

    private static Authentication signedIn(String name) {
        TestingAuthenticationToken authentication = new TestingAuthenticationToken(name, null, "ROLE_USER");
        authentication.setAuthenticated(true);
        return authentication;
    }
}
