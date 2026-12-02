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
package io.contexa.contexacommon.security.bridge.identity;

import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserEmailProvider;
import io.contexa.contexacommon.security.context.OfficialContextField;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** The one function that makes the identity of a request, as the legacy integration standard defines it. */
@DisplayName("Legacy integration standard: resolving the identity of a request")
class IdentityResolutionTest {

    private static final ContexaSubject KIM = ContexaSubject.of("kim01", "kim01@corp.example").build();

    @Test
    @DisplayName("Branch N: the user the resolver names becomes the identity of the request")
    void theResolversUserIsTheIdentity() {
        IdentityResolution resolution = resolution(request -> Optional.of(KIM), null, null);

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getProblems()).isEmpty();
    }

    @Test
    @DisplayName("Branch N: the user a legacy filter put into a request attribute becomes the identity")
    void theRequestAttributesUserIsTheIdentity() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, KIM);

        ContexaIdentity identity = IdentityResolution.standard().resolve(request, null);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.REQUEST_ATTRIBUTE);
        assertThat(identity.getUserId()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("When nobody names a user there is no identity and no problem is reported")
    void nobodyNamedIsAbsent() {
        ContexaIdentity identity = resolution(request -> Optional.empty(), null, null)
                .resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(identity.getProblems()).isEmpty();
    }

    @Test
    @DisplayName("A resolver exception is caught and reported as FAILED, and the next source is used if there is one")
    void aFailingResolverIsCaught() {
        IdentityResolution resolution = resolution(request -> {
            throw new IllegalStateException("legacy session store is down");
        }, null, null);
        MockHttpServletRequest nothingElse = new MockHttpServletRequest();
        MockHttpServletRequest withAttribute = new MockHttpServletRequest();
        withAttribute.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, KIM);

        ContexaIdentity failed = resolution.resolve(nothingElse, null);
        ContexaIdentity fallback = resolution.resolve(withAttribute, null);

        assertThat(failed.getOutcome()).isEqualTo(ContexaIdentity.Outcome.FAILED);
        assertThat(failed.getProblems()).containsExactly(SubjectProblem.RESOLVER_FAILED);
        assertThat(fallback.getSource()).isEqualTo(ContexaIdentity.Source.REQUEST_ATTRIBUTE);
        assertThat(fallback.getProblems()).containsExactly(SubjectProblem.RESOLVER_FAILED);
        assertThat(resolution.diagnostics().snapshot().problems().get(SubjectProblem.RESOLVER_FAILED)).isEqualTo(2L);
    }

    @Test
    @DisplayName("When the resolver returns a user that breaks the ID rules, no identity is made and INVALID is reported")
    void aResolverUserBreakingTheRuleIsInvalid() {
        ContexaIdentity identity = resolution(request -> Optional.of(ContexaSubject.of(" ", "x@corp.example").build()),
                null, null).resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getSubject()).isNull();
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.USER_ID_BLANK);
    }

    @Test
    @DisplayName("A user without an email still forms an identity and the missing email is flagged")
    void aUserWithoutMailIsResolvedWithTheMailMissing() {
        ContexaIdentity identity = resolution(request -> Optional.of(ContexaSubject.of("kim01", null).build()), null, null)
                .resolve(new MockHttpServletRequest(), null);

        assertThat(identity.isResolved()).isTrue();
        assertThat(identity.isEmailMissing()).isTrue();
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.EMAIL_MISSING);
    }

    @Test
    @DisplayName("The request view given to a resolver does not create a session")
    void theResolverCreatesNoSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        IdentityResolution resolution = resolution(view -> view.sessionAttribute("loginVO")
                .map(found -> KIM), null, null);

        ContexaIdentity identity = resolution.resolve(request, null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(request.getSession(false)).isNull();
    }

    @Test
    @DisplayName("A resolver can read session attributes, headers and the container user")
    void theResolverReadsTheSignInState() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.getSession(true).setAttribute("loginVO", "kim01");
        request.addHeader("X-Login-Seq", "seq-7");
        request.setRemoteUser("container-kim");
        IdentityResolution resolution = resolution(view -> view.sessionAttribute("loginVO", String.class)
                .map(id -> ContexaSubject.of(id, id + "@corp.example")
                        .sessionKey(view.header("X-Login-Seq").orElse(null))
                        .displayName(view.remoteUser().orElse(null))
                        .build()), null, null);

        ContexaIdentity identity = resolution.resolve(request, null);

        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSubject().getSessionKey()).isEqualTo("seq-7");
        assertThat(identity.getSubject().getDisplayName()).isEqualTo("container-kim");
    }

    @Test
    @DisplayName("The resolver is not called on an excluded path")
    void theResolverIsNotCalledOnExcludedPaths() {
        AtomicInteger calls = new AtomicInteger();
        BridgeProperties properties = new BridgeProperties();
        properties.getResolver().setExcludePaths(List.of("/static/**"));
        IdentityResolution resolution = new IdentityResolution(IdentityResolution.Settings.of(properties), request -> {
            calls.incrementAndGet();
            return Optional.of(KIM);
        }, null, null, IdentityResolution.Accounts.NONE, new IdentityDiagnostics());
        MockHttpServletRequest asset = new MockHttpServletRequest("GET", "/static/app.css");
        asset.setServletPath("/static/app.css");
        MockHttpServletRequest page = new MockHttpServletRequest("GET", "/orders");
        page.setServletPath("/orders");

        assertThat(resolution.resolve(asset, null).getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(resolution.resolve(page, null).getUserId()).isEqualTo("kim01");
        assertThat(calls).hasValue(1);
    }

    @Test
    @DisplayName("A resolver slower than the threshold is reported, but its result is still used")
    void aSlowResolverIsReported() {
        BridgeProperties properties = new BridgeProperties();
        properties.getResolver().setSlowThreshold(Duration.ZERO);
        IdentityResolution resolution = new IdentityResolution(IdentityResolution.Settings.of(properties), request -> {
            long until = System.nanoTime() + 2_000_000L;
            while (System.nanoTime() < until) {
                Thread.onSpinWait();
            }
            return Optional.of(KIM);
        }, null, null, IdentityResolution.Accounts.NONE, new IdentityDiagnostics());

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.RESOLVER_SLOW);
    }

    @Test
    @DisplayName("When two sources name different users, the earlier one in order is used and the conflict is reported")
    void twoSourcesNamingTwoUsersAreReported() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("lee02", "lee02@corp.example").build());

        ContexaIdentity identity = resolution(view -> Optional.of(KIM), null, null).resolve(request, null);

        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.SOURCES_DISAGREE);
    }

    @Test
    @DisplayName("A request attribute that holds something other than a ContexaSubject is not read and is reported")
    void somethingElseUnderTheAttributeIsNotRead() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, "kim01");

        ContexaIdentity identity = IdentityResolution.standard().resolve(request, null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.NOT_A_SUBJECT);
    }

    @Test
    @DisplayName("Branch S: the ID of a form-login user is getName() and the email is read from the email provider")
    void aFormLoginUsersMailComesFromTheProvider() {
        Authentication form = UsernamePasswordAuthenticationToken.authenticated(
                User.withUsername("kim01").password("x").authorities("ROLE_USER").build(), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        BridgeUserEmailProvider provider = userId -> userId + "@corp.example";

        ContexaIdentity identity = resolution(null, null, provider).resolve(new MockHttpServletRequest(), form);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.SPRING_SECURITY);
        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSubject().getEmail()).isEqualTo("kim01@corp.example");
        assertThat(identity.getSubject().getAuthorities()).containsExactly("ROLE_USER");
        assertThat(identity.getAuthentication()).isSameAs(form);
    }

    @Test
    @DisplayName("Branch S: when the email provider fails the email is left missing and the identity is kept")
    void aFailingProviderLeavesTheMailMissing() {
        Authentication form = UsernamePasswordAuthenticationToken.authenticated("kim01", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        BridgeUserEmailProvider provider = userId -> {
            throw new IllegalStateException("directory down");
        };

        ContexaIdentity identity = resolution(null, null, provider).resolve(new MockHttpServletRequest(), form);

        assertThat(identity.isResolved()).isTrue();
        assertThat(identity.isEmailMissing()).isTrue();
        assertThat(identity.getProblems()).containsExactlyInAnyOrder(SubjectProblem.EMAIL_PROVIDER_FAILED,
                SubjectProblem.EMAIL_MISSING);
    }

    @Test
    @DisplayName("Branch S: the email, sid, amr, auth_time and acr claims of a JWT are read as the standards define")
    void aJwtUsersStandardClaimsAreRead() {
        Instant signedInAt = Instant.parse("2026-11-26T01:00:00Z");
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256")
                .subject("kim01")
                .claim("email", "kim01@corp.example")
                .claim("sid", "login-42")
                .claim("amr", List.of("pwd", "otp"))
                .claim("auth_time", signedInAt.getEpochSecond())
                .claim("acr", "AAL2")
                .build();
        JwtAuthenticationToken token = new JwtAuthenticationToken(jwt, AuthorityUtils.createAuthorityList("SCOPE_orders"));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), token);

        ContexaSubject subject = identity.getSubject();
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.SPRING_SECURITY);
        assertThat(subject.getUserId()).isEqualTo("kim01");
        assertThat(subject.getEmail()).isEqualTo("kim01@corp.example");
        assertThat(subject.getSessionKey()).isEqualTo("login-42");
        assertThat(subject.getAuthentication().getMfa()).isTrue();
        assertThat(subject.getAuthentication().getAuthenticatedAt()).isEqualTo(signedInAt);
        assertThat(subject.getAuthentication().getAssurance()).isEqualTo("AAL2");
    }

    @Test
    @DisplayName("Branch S: the email of an OIDC sign-in user is read, but the sid of the ID token is not used as the session key (the servlet session is kept)")
    void anOidcLoginKeepsItsServletSession() {
        OidcIdToken idToken = OidcIdToken.withTokenValue("id-token")
                .subject("kim01")
                .claim("sid", "idp-session-7")
                .claim("email", "kim01@corp.example")
                .issuedAt(Instant.parse("2026-11-26T01:00:00Z"))
                .expiresAt(Instant.parse("2026-11-26T02:00:00Z"))
                .build();
        DefaultOidcUser user = new DefaultOidcUser(AuthorityUtils.createAuthorityList("OIDC_USER"), idToken);
        OAuth2AuthenticationToken login = new OAuth2AuthenticationToken(user, user.getAuthorities(), "corp-idp");

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), login);

        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSubject().getEmail()).isEqualTo("kim01@corp.example");
        assertThat(identity.getSubject().getSessionKey()).isNull();
    }

    @Test
    @DisplayName("Branch S: a ContexaAuthentication the application placed in details is read as the sign-in fact")
    void theSignInFactsTheApplicationStatedAreRead() {
        UsernamePasswordAuthenticationToken form = UsernamePasswordAuthenticationToken.authenticated("kim01", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        form.setDetails(ContexaAuthentication.of("PASSWORD+OTP").mfa(true));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), form);

        assertThat(identity.getSubject().getAuthentication().getMethod()).isEqualTo("PASSWORD+OTP");
        assertThat(identity.getSubject().getAuthentication().getMfa()).isTrue();
    }

    @Test
    @DisplayName("Branch S: only the official context attributes with the prefix are read as the sign-in fact; unprefixed application attributes are not read")
    void onlyTheOfficialContextAttributesAreRead() {
        Authentication form = UsernamePasswordAuthenticationToken.authenticated("kim01", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        MockHttpServletRequest official = new MockHttpServletRequest();
        official.setAttribute(OfficialContextField.AUTHENTICATION_TYPE.canonicalAttributeKey(), "PASSWORD");
        official.setAttribute(OfficialContextField.MFA_VERIFIED.canonicalAttributeKey(), "true");
        MockHttpServletRequest applicationOwn = new MockHttpServletRequest();
        applicationOwn.setAttribute("authenticationType", "PASSWORD");
        applicationOwn.setAttribute("mfaVerified", Boolean.TRUE);

        ContexaAuthentication read = IdentityResolution.standard().resolve(official, form).getSubject().getAuthentication();
        ContexaAuthentication notRead = IdentityResolution.standard().resolve(applicationOwn, form).getSubject()
                .getAuthentication();

        assertThat(read.getMethod()).isEqualTo("PASSWORD");
        assertThat(read.getMfa()).isTrue();
        assertThat(notRead).isNull();
    }

    @Test
    @DisplayName("Branch S: an application-specific principal object is not guessed field by field and is reported INVALID")
    void anApplicationsOwnPrincipalIsNotGuessed() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), own);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }

    @Test
    @DisplayName("Branch S: when a mapper exists, the mapper names the application-specific principal")
    void theMapperNamesAnApplicationsOwnPrincipal() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        ContexaSubjectMapper mapper = authentication -> authentication.getPrincipal() instanceof LegacyUser user
                ? Optional.of(ContexaSubject.of(user.empNo(), user.empNo() + "@corp.example").build())
                : Optional.empty();

        ContexaIdentity identity = resolution(null, mapper, null).resolve(new MockHttpServletRequest(), own);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.SPRING_SECURITY);
        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSubject().getEmail()).isEqualTo("kim01@corp.example");
    }

    @Test
    @DisplayName("Even when branch S is INVALID, the user the resolver names is used (mixed legacy)")
    void aResolverStandsInWhenSpringSecurityCannotName() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));

        ContexaIdentity identity = resolution(view -> Optional.of(KIM), null, null)
                .resolve(new MockHttpServletRequest(), own);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }

    @Test
    @DisplayName("A Contexa account's own name is used with the CONTEXA_ACCOUNT source")
    void oneOfContexasAccountsIsNamedByTheAccount() {
        Authentication admin = UsernamePasswordAuthenticationToken.authenticated("admin", null,
                AuthorityUtils.createAuthorityList("ROLE_ADMIN"));
        IdentityResolution resolution = new IdentityResolution(IdentityResolution.Settings.defaults(), null, null, null,
                authentication -> "admin", new IdentityDiagnostics());

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), admin);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.CONTEXA_ACCOUNT);
        assertThat(identity.getUserId()).isEqualTo("admin");
    }

    @Test
    @DisplayName("The resolver is not called again on a re-resolution (once per request)")
    void theResolverIsCalledOnceARequest() {
        AtomicInteger calls = new AtomicInteger();
        IdentityResolution resolution = resolution(view -> {
            calls.incrementAndGet();
            return Optional.of(KIM);
        }, null, null);
        MockHttpServletRequest request = new MockHttpServletRequest();

        resolution.resolve(request, null);
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("lee02", "lee02@corp.example").build());
        ContexaIdentity late = resolution.resolveAgainWithoutTheResolver(request, null);

        assertThat(calls).hasValue(1);
        assertThat(late.getUserId()).isEqualTo("lee02");
    }

    @Test
    @DisplayName("Branch N: a user named without an email also gets the email the email provider knows (the same rule for both branches)")
    void aResolverUserWithoutMailGetsTheProvidersMail() {
        BridgeUserEmailProvider provider = userId -> userId + "@corp.example";
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("lee02", null).build());

        ContexaIdentity resolved = resolution(view -> Optional.of(ContexaSubject.of("kim01", null).build()), null, provider)
                .resolve(new MockHttpServletRequest(), null);
        ContexaIdentity attributed = resolution(null, null, provider).resolve(request, null);

        assertThat(resolved.getSubject().getEmail()).isEqualTo("kim01@corp.example");
        assertThat(resolved.getProblems()).isEmpty();
        assertThat(attributed.getSubject().getEmail()).isEqualTo("lee02@corp.example");
    }

    @Test
    @DisplayName("When the email source has no provider, no provider is called for a branch N user either")
    void theProviderIsNotAskedWhenTheMailSourcesLeaveItOut() {
        AtomicInteger asked = new AtomicInteger();
        BridgeProperties properties = new BridgeProperties();
        properties.setEmailSources(List.of("claim:email"));
        IdentityResolution resolution = new IdentityResolution(IdentityResolution.Settings.of(properties),
                view -> Optional.of(ContexaSubject.of("kim01", null).build()), null, userId -> {
                    asked.incrementAndGet();
                    return userId + "@corp.example";
                }, IdentityResolution.Accounts.NONE, new IdentityDiagnostics());

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), null);

        assertThat(identity.isEmailMissing()).isTrue();
        assertThat(asked).hasValue(0);
    }

    @Test
    @DisplayName("An unknown source name or an empty source list stops the start-up and reports what to configure")
    void unknownSourcesStopTheStart() {
        BridgeProperties unknown = new BridgeProperties();
        unknown.setIdentitySources(List.of("spring-security", "session"));
        BridgeProperties none = new BridgeProperties();
        none.setIdentitySources(List.of());
        BridgeProperties unknownMail = new BridgeProperties();
        unknownMail.setEmailSources(List.of("ldap"));

        assertThatThrownBy(() -> IdentityResolution.Settings.of(unknown))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("session");
        assertThatThrownBy(() -> IdentityResolution.Settings.of(none))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("names no source");
        assertThatThrownBy(() -> IdentityResolution.Settings.of(unknownMail))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("ldap");
    }

    @Test
    @DisplayName("The default source order is spring-security, resolver, request-attribute")
    void theDefaultOrder() {
        assertThat(IdentityResolution.Settings.defaults().order()).containsExactly(ContexaIdentity.Source.SPRING_SECURITY,
                ContexaIdentity.Source.RESOLVER, ContexaIdentity.Source.REQUEST_ATTRIBUTE);
        assertThat(IdentityResolution.Settings.defaults().emailSources()).containsExactly("claim:email", "provider");
    }

    private static IdentityResolution resolution(ContexaSubjectResolver resolver, ContexaSubjectMapper mapper,
                                                 BridgeUserEmailProvider provider) {
        return new IdentityResolution(IdentityResolution.Settings.defaults(), resolver, mapper, provider,
                IdentityResolution.Accounts.NONE, new IdentityDiagnostics());
    }

    /** An application's own principal object, of none of the kinds Spring Security names a user by. */
    private record LegacyUser(String empNo) {
    }
}
