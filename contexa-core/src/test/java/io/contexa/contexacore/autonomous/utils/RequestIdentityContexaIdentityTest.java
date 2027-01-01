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
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The user of a request, as the engine's events record it, is the one
 * Contexa decides for: the application's signed-in user, else the user the bridge resolved for Contexa alone.
 */
@DisplayName("The user of a request is the identity Contexa decides for")
class RequestIdentityContexaIdentityTest {

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Without a Spring authentication the identity the bridge resolved is the user of the request")
    void theBridgedUserIsTheUserOfTheRequest() {
        TestingAuthenticationToken bridged = new TestingAuthenticationToken("u-100", null, "ROLE_USER");
        bridged.setAuthenticated(true);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.IDENTITY, bridged);

        assertThat(RequestIdentity.userId(request)).isEqualTo("u-100");
    }

    @Test
    @DisplayName("When the application signed a user in, that user is the user of the request")
    void theApplicationsUserComesFirst() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of()));
        TestingAuthenticationToken bridged = new TestingAuthenticationToken("u-100", null, "ROLE_USER");
        bridged.setAuthenticated(true);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.IDENTITY, bridged);

        assertThat(RequestIdentity.userId(request)).isEqualTo("alice");
    }

    @Test
    @DisplayName("When the identity the bridge resolved holds, its user ID is the user of the request (the ID the application's mapper chose)")
    void theResolvedIdentitysUserIsTheUserOfTheRequest() {
        Authentication alice = UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(alice);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.resolved(
                ContexaSubject.of("emp-7", "emp7@corp.example").build(), ContexaIdentity.Source.SPRING_SECURITY,
                Set.of(), alice));

        assertThat(RequestIdentity.userId(request)).isEqualTo("emp-7");
    }

    @Test
    @DisplayName("An identity that does not hold does not hide the user the application signed in")
    void anUnresolvedIdentityLeavesTheApplicationsUser() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of()));
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, ContexaIdentity.unresolved(
                ContexaIdentity.Outcome.FAILED, Set.of(SubjectProblem.RESOLVER_FAILED)));

        assertThat(RequestIdentity.userId(request)).isEqualTo("alice");
    }

    @Test
    @DisplayName("A user the application's mapper failed on is not taken for the one of the name Spring Security holds")
    void aUserTheMapperFailedOnIsNobodyKnown() {
        Authentication alice = UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of());
        SecurityContextHolder.getContext().setAuthentication(alice);
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY,
                ContexaIdentity.unknownToTheMapper(Set.of(SubjectProblem.MAPPER_FAILED), alice));

        assertThat(RequestIdentity.userId(request)).isNull();
    }

    @Test
    @DisplayName("An application's own principal object gives no user of the request, as its fields are not guessed")
    void anApplicationsOwnPrincipalNamesNoUser() {
        SecurityContextHolder.getContext().setAuthentication(
                UsernamePasswordAuthenticationToken.authenticated(new LegacyLoginUser("kim01"), null, List.of()));

        assertThat(RequestIdentity.userId(new MockHttpServletRequest())).isNull();
    }

    @Test
    @DisplayName("An anonymous visitor is not the user of the request")
    void anAnonymousVisitorIsNoUserOfTheRequest() {
        SecurityContextHolder.getContext().setAuthentication(new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));

        assertThat(RequestIdentity.userId(new MockHttpServletRequest())).isNull();
    }

    /** A legacy application's own login object, of none of the kinds Spring Security names a user by. */
    private static final class LegacyLoginUser {

        private final String empNo;

        private LegacyLoginUser(String empNo) {
            this.empNo = empNo;
        }

        String getEmpNo() {
            return empNo;
        }
    }
}
