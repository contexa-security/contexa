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
package io.contexa.contexacommon.bridge;

import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The subject of an authentication is its name as Spring Security gives it, for the kinds Spring Security names a
 * user by. An application's own principal object is not read field by field (nothing is guessed from its fields any
 * more); it names no subject, and the application maps it with a {@code ContexaSubjectMapper}.
 */
@DisplayName("The subject ID of an authentication is the name of a Spring standard kind, and an application's own object is not guessed at")
class ContexaIdentitySubjectTest {

    /** An application's object put in an authentication as its principal, with no name of Spring Security's kinds. */
    static final class LoginUser {
        private final String userId;

        LoginUser(String userId) {
            this.userId = userId;
        }

        public String getUserId() {
            return userId;
        }
    }

    private static UsernamePasswordAuthenticationToken signedIn(Object principal) {
        return new UsernamePasswordAuthenticationToken(principal, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    @Test
    @DisplayName("An application's own principal object has no subject since its fields are not read (a mapper names it)")
    void aPlainObjectPrincipalNamesNoSubject() {
        assertThat(ContexaIdentity.subjectId(signedIn(new LoginUser("E1001")))).isNull();
    }

    @Test
    @DisplayName("A Map principal has no subject either since its keys are not read")
    void aMapPrincipalNamesNoSubject() {
        assertThat(ContexaIdentity.subjectId(signedIn(Map.of("userId", "kim", "deptCd", "D01")))).isNull();
    }

    @Test
    @DisplayName("A UserDetails or text principal keeps Spring's name")
    void aUserDetailsOrATextPrincipalKeepsSpringsName() {
        User details = new User("alice", "x", AuthorityUtils.createAuthorityList("ROLE_USER"));

        assertThat(ContexaIdentity.subjectId(signedIn(details))).isEqualTo("alice");
        assertThat(ContexaIdentity.subjectId(signedIn("  bob  "))).isEqualTo("bob");
    }
}
