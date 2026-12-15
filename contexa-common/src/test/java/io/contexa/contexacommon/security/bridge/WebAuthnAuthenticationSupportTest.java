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

import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class WebAuthnAuthenticationSupportTest {

    private static PublicKeyCredentialUserEntity userEntity() {
        return ImmutablePublicKeyCredentialUserEntity.builder()
                .id(new Bytes("manager-id".getBytes(StandardCharsets.UTF_8)))
                .name("manager")
                .displayName("Manager User")
                .build();
    }

    @Test
    @DisplayName("WebAuthnAuthentication resolves as a standard Spring Security subject without UNSUPPORTED_PRINCIPAL")
    void resolvesWebAuthnAuthenticationWithoutUnsupportedPrincipal() {
        WebAuthnAuthentication auth = new WebAuthnAuthentication(
                userEntity(), AuthorityUtils.createAuthorityList("ROLE_USER"));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), auth);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.SPRING_SECURITY);
        assertThat(identity.getUserId()).isEqualTo("manager");
        assertThat(identity.getSubject().getDisplayName()).isEqualTo("Manager User");
        assertThat(identity.getProblems()).doesNotContain(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }

    @Test
    @DisplayName("ContexaAccountAuthentication treats WebAuthnAuthentication as a Contexa account only when Contexa accounts sign in")
    void treatsWebAuthnAsContexaAccountOnlyWhenContexaOwned() {
        WebAuthnAuthentication auth = new WebAuthnAuthentication(
                userEntity(), AuthorityUtils.createAuthorityList("ROLE_USER"));
        BridgeProperties fullProps = new BridgeProperties();
        fullProps.setOwnership(SecurityOwnershipMode.CONTEXA_OWNED);

        assertThat(ContexaAccountAuthentication.accountName(auth, fullProps, () -> true)).isEqualTo("manager");
        assertThat(ContexaAccountAuthentication.accountName(auth, fullProps, () -> false)).isNull();
    }

    @Test
    @DisplayName("PublicKeyCredentialUserEntity inside a generic token yields its entity name as subjectId")
    void wrappedPublicKeyCredentialUserEntityYieldsEntityName() {
        Authentication wrapped = UsernamePasswordAuthenticationToken.authenticated(
                userEntity(), null, AuthorityUtils.createAuthorityList("ROLE_USER"));

        assertThat(ContexaIdentity.subjectId(wrapped)).isEqualTo("manager");
        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), wrapped);
        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getUserId()).isEqualTo("manager");
        assertThat(identity.getProblems()).doesNotContain(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }
}
