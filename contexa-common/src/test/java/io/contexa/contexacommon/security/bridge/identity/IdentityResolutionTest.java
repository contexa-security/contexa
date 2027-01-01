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
import io.contexa.contexacommon.security.subject.SubjectKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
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
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/** The one function that makes the identity of a request. */
@DisplayName("Resolution of the identity of a request")
class IdentityResolutionTest {

    private static final ContexaSubject KIM = ContexaSubject.of("kim01", "kim01@corp.example").build();

    @Test
    @DisplayName("Without Spring Security: the user the resolver named is the identity of the request")
    void theResolversUserIsTheIdentity() {
        IdentityResolution resolution = resolution(request -> Optional.of(KIM), null, null);

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getProblems()).isEmpty();
    }

    @Test
    @DisplayName("Without Spring Security: the user a legacy filter put in the request attribute is the identity")
    void theRequestAttributesUserIsTheIdentity() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, KIM);

        ContexaIdentity identity = IdentityResolution.standard().resolve(request, null);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.REQUEST_ATTRIBUTE);
        assertThat(identity.getUserId()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("Where nobody names a user there is no identity and no problem")
    void nobodyNamedIsAbsent() {
        ContexaIdentity identity = resolution(request -> Optional.empty(), null, null)
                .resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(identity.getProblems()).isEmpty();
    }

    @Test
    @DisplayName("An exception of the resolver is caught and reported as FAILED, and the next source is used when there is one")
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
    @DisplayName("A resolver user that breaks the user id rule makes no identity and is reported as INVALID")
    void aResolverUserBreakingTheRuleIsInvalid() {
        ContexaIdentity identity = resolution(request -> Optional.of(ContexaSubject.of(" ", "x@corp.example").build()),
                null, null).resolve(new MockHttpServletRequest(), null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getSubject()).isNull();
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.USER_ID_BLANK);
    }

    @Test
    @DisplayName("A user without an address still makes an identity, with the address marked missing")
    void aUserWithoutMailIsResolvedWithTheMailMissing() {
        ContexaIdentity identity = resolution(request -> Optional.of(ContexaSubject.of("kim01", null).build()), null, null)
                .resolve(new MockHttpServletRequest(), null);

        assertThat(identity.isResolved()).isTrue();
        assertThat(identity.isEmailMissing()).isTrue();
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.EMAIL_MISSING);
    }

    @Test
    @DisplayName("The request view given to the resolver creates no session")
    void theResolverCreatesNoSession() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        IdentityResolution resolution = resolution(view -> view.sessionAttribute("loginVO")
                .map(found -> KIM), null, null);

        ContexaIdentity identity = resolution.resolve(request, null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(request.getSession(false)).isNull();
    }

    @Test
    @DisplayName("The resolver can read session attributes, headers and the container user")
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
    @DisplayName("The resolver is not called on excluded paths")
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
    @DisplayName("A resolver slower than the threshold is reported, and its result is still used")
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
    @DisplayName("Where two sources name different users, the first in order is used and reported")
    void twoSourcesNamingTwoUsersAreReported() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("lee02", "lee02@corp.example").build());

        ContexaIdentity identity = resolution(view -> Optional.of(KIM), null, null).resolve(request, null);

        assertThat(identity.getUserId()).isEqualTo("kim01");
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.SOURCES_DISAGREE);
    }

    @Test
    @DisplayName("A value under the request attribute that is no ContexaSubject is not read and is reported")
    void somethingElseUnderTheAttributeIsNotRead() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, "kim01");

        ContexaIdentity identity = IdentityResolution.standard().resolve(request, null);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.NOT_A_SUBJECT);
    }

    @Test
    @DisplayName("With Spring Security: a form login user's id is getName() and the address is read from the address provider")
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
    @DisplayName("With Spring Security: a failing address provider leaves the address missing and keeps the identity")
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
    @DisplayName("With Spring Security: the email, sid, amr, auth_time and acr claims of a JWT are read as the standards define them")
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
    @DisplayName("With Spring Security: an OAuth2 client_credentials JWT resolves as SERVICE_CLIENT without EMAIL_MISSING")
    void anOAuth2ClientCredentialsJwtResolvesAsServiceClientWithoutEmailMissing() {
        AtomicInteger emailProviderCalls = new AtomicInteger();
        Jwt jwt = Jwt.withTokenValue("client-token").header("alg", "RS256")
                .subject("petclinic-batch-svc")
                .claim("client_id", "petclinic-batch-svc")
                .claim("azp", "petclinic-batch-svc")
                .claim("grant_type", "client_credentials")
                .build();
        JwtAuthenticationToken token = new JwtAuthenticationToken(jwt,
                AuthorityUtils.createAuthorityList("SCOPE_batch.read"));

        IdentityResolution identityResolution = resolution(null, null, userId -> {
            emailProviderCalls.incrementAndGet();
            return userId + "@corp.example";
        });
        ContexaIdentity identity = identityResolution.resolve(new MockHttpServletRequest(), token);

        ContexaSubject subject = identity.getSubject();
        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.SPRING_SECURITY);
        assertThat(subject.getUserId()).isEqualTo("petclinic-batch-svc");
        assertThat(subject.getSubjectKind()).isEqualTo(SubjectKind.SERVICE_CLIENT);
        assertThat(subject.getEmail()).isNull();
        assertThat(identity.getProblems()).isEmpty();
        assertThat(identityResolution.diagnostics().snapshot().problems().get(SubjectProblem.EMAIL_MISSING)).isZero();
        assertThat(emailProviderCalls).hasValue(0);
    }

    @Test
    @DisplayName("With Spring Security: an OIDC login user's address is read, but the ID token's sid is not used as the session key (the servlet session stays)")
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
    @DisplayName("With Spring Security: a ContexaAuthentication the application put in the details is read as the sign-in facts")
    void theSignInFactsTheApplicationStatedAreRead() {
        UsernamePasswordAuthenticationToken form = UsernamePasswordAuthenticationToken.authenticated("kim01", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        form.setDetails(ContexaAuthentication.of("PASSWORD+OTP").mfa(true));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), form);

        assertThat(identity.getSubject().getAuthentication().getMethod()).isEqualTo("PASSWORD+OTP");
        assertThat(identity.getSubject().getAuthentication().getMfa()).isTrue();
    }

    @Test
    @DisplayName("With Spring Security: only the prefixed official context attributes are read as sign-in facts, never the application's unprefixed attributes")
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
    @DisplayName("With Spring Security: an application's own principal object is not guessed from its fields and is reported as INVALID")
    void anApplicationsOwnPrincipalIsNotGuessed() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));

        ContexaIdentity identity = IdentityResolution.standard().resolve(new MockHttpServletRequest(), own);

        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.INVALID);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }

    @Test
    @DisplayName("With Spring Security: with a mapper, the mapper names an application's own principal")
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
    @DisplayName("Even when the Spring Security path is INVALID, a user the resolver names is used (a mixed legacy application)")
    void aResolverStandsInWhenSpringSecurityCannotName() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));

        ContexaIdentity identity = resolution(view -> Optional.of(KIM), null, null)
                .resolve(new MockHttpServletRequest(), own);

        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(identity.getProblems()).containsExactly(SubjectProblem.UNSUPPORTED_PRINCIPAL);
    }

    @Test
    @DisplayName("A user named for Contexa belongs to the authentication Spring Security held meanwhile, and to no later one")
    void aUserNamedForContexaBelongsToTheAuthenticationBesideIt() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        Authentication later = UsernamePasswordAuthenticationToken.authenticated("admin", null, List.of());
        IdentityResolution resolution = resolution(view -> Optional.of(KIM), null, null);
        MockHttpServletRequest request = new MockHttpServletRequest();

        ContexaIdentity beside = resolution.resolve(request, own);
        ContexaIdentity alone = resolution.resolve(request, null);

        assertThat(beside.getAuthentication()).as("nothing of the user is read from it").isNull();
        assertThat(beside.isOf(own)).isTrue();
        assertThat(beside.isOf(later)).isFalse();
        assertThat(beside.isOf(null)).isTrue();
        assertThat(alone.isOf(null)).isTrue();
        assertThat(alone.isOf(own)).isFalse();
        assertThat(resolution.named(KIM, own).isOf(own)).as("ContexaBridge.signedIn").isTrue();
        assertThat(resolution.resolveAtDecision(request, own, alone).isOf(own)).as("resolved again at the decision").isTrue();
    }

    @Test
    @DisplayName("One of Contexa's own accounts is named by the account name with the CONTEXA_ACCOUNT source")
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
    @DisplayName("A second resolution does not call the resolver again (once a request)")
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
    @DisplayName("Without a request the mapper names the user as on a request; where it names nobody or is not there, nobody is named")
    void withoutARequestTheMapperNamesTheUser() {
        Authentication own = UsernamePasswordAuthenticationToken.authenticated(new LegacyUser("kim01"), null, List.of());
        ContexaSubjectMapper mapper = signIn -> Optional.of(KIM);

        ContexaIdentity named = resolution(null, mapper, null).resolveWithoutRequest(own);

        assertThat(named.getUserId()).isEqualTo("kim01");
        assertThat(named.isNamedByMapper()).isTrue();
        assertThat(named.getAuthentication()).isSameAs(own);
        assertThat(resolution(null, mapper, null).resolveWithoutRequest(null)).as("no user").isNull();
        assertThat(resolution(null, signIn -> Optional.empty(), null).resolveWithoutRequest(own)).as("nobody").isNull();
        assertThat(resolution(view -> Optional.of(KIM), null, null).resolveWithoutRequest(own)).as("no mapper").isNull();
        assertThat(new IdentityResolution(IdentityResolution.Settings.defaults(), null, mapper, null,
                signIn -> "admin", new IdentityDiagnostics()).resolveWithoutRequest(own)).as("an account of Contexa").isNull();
    }

    @Test
    @DisplayName("A user put in the request attribute later is the request's where the order asks the attribute before what named the user, or nobody was named")
    void aUserNamedInTheAttributeLaterIsTheRequestsWhereTheOrderAsksItFirst() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        ContexaIdentity technical = ContexaIdentity.resolved(ContexaSubject.of("erp-service", null).build(),
                ContexaIdentity.Source.SPRING_SECURITY, List.of(), null);
        IdentityResolution attributeFirst = ordered("request-attribute", "spring-security", "resolver");
        IdentityResolution springFirst = ordered("spring-security", "resolver", "request-attribute");

        assertThat(attributeFirst.isNamedSince(request, technical)).as("nothing in the attribute").isFalse();
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, KIM);

        assertThat(attributeFirst.isNamedSince(request, technical)).as("the attribute is asked first").isTrue();
        assertThat(springFirst.isNamedSince(request, technical)).as("Spring Security is asked first").isFalse();
        assertThat(springFirst.isNamedSince(request, ContexaIdentity.absent())).as("nobody was named").isTrue();
        assertThat(attributeFirst.isNamedSince(request, ContexaIdentity.resolved(KIM,
                ContexaIdentity.Source.REQUEST_ATTRIBUTE, List.of(), null))).as("the same user").isFalse();
        assertThat(attributeFirst.isNamedSince(request, ContexaIdentity.resolved(ContexaSubject.of("admin", null).build(),
                ContexaIdentity.Source.CONTEXA_ACCOUNT, List.of(), null))).as("an account of Contexa").isFalse();
        assertThat(ordered("spring-security").isNamedSince(request, ContexaIdentity.absent())).as("the attribute is not read")
                .isFalse();
    }

    private static IdentityResolution ordered(String... sources) {
        BridgeProperties properties = new BridgeProperties();
        properties.setIdentitySources(List.of(sources));
        return new IdentityResolution(IdentityResolution.Settings.of(properties), null, null, null,
                IdentityResolution.Accounts.NONE, new IdentityDiagnostics());
    }

    @Test
    @DisplayName("Without Spring Security: a user named without an address gets the address the address provider knows (the same rule with and without Spring Security)")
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
    @DisplayName("Where the address sources leave the provider out, it is not asked for a user named without Spring Security either")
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
    @DisplayName("An unknown source name or an empty source list stops the start and says what to set")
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

    /** The ways the application's beans let Contexa down that the tests above do not have. */
    static Stream<Arguments> beansThatLetContexaDown() {
        ContexaSubjectResolver unlinkedResolver = view -> {
            throw new NoClassDefFoundError("legacy/SessionStore");
        };
        ContexaSubjectMapper failingMapper = user -> {
            throw new IllegalStateException("the directory is down");
        };
        ContexaSubjectMapper unlinkedMapper = user -> {
            throw new NoClassDefFoundError("legacy/Directory");
        };
        BridgeUserEmailProvider unlinkedProvider = user -> {
            throw new NoClassDefFoundError("legacy/Mail");
        };
        return Stream.of(
                arguments("a resolver that returns null", resolution(view -> null, null, null), false,
                        ContexaIdentity.Outcome.ABSENT, List.of()),
                arguments("a resolver whose class is not there", resolution(unlinkedResolver, null, null), false,
                        ContexaIdentity.Outcome.FAILED, List.of(SubjectProblem.RESOLVER_FAILED)),
                arguments("a mapper that returns null", resolution(null, user -> null, userId -> "kim01@corp.example"), true,
                        ContexaIdentity.Outcome.RESOLVED, List.of()),
                arguments("a mapper that fails", resolution(null, failingMapper, null), true,
                        ContexaIdentity.Outcome.FAILED, List.of(SubjectProblem.MAPPER_FAILED)),
                arguments("a mapper whose class is not there", resolution(null, unlinkedMapper, null), true,
                        ContexaIdentity.Outcome.FAILED, List.of(SubjectProblem.MAPPER_FAILED)),
                arguments("a mail address provider that returns null", resolution(null, null, userId -> null), true,
                        ContexaIdentity.Outcome.RESOLVED, List.of(SubjectProblem.EMAIL_MISSING)),
                arguments("a mail address provider whose class is not there", resolution(null, null, unlinkedProvider), true,
                        ContexaIdentity.Outcome.RESOLVED,
                        List.of(SubjectProblem.EMAIL_PROVIDER_FAILED, SubjectProblem.EMAIL_MISSING)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("beansThatLetContexaDown")
    @DisplayName("A bean of the application that lets Contexa down is reported and never fails the request")
    void aBeanThatLetsContexaDownIsReported(String what, IdentityResolution resolution, boolean signedIn,
                                            ContexaIdentity.Outcome outcome, List<SubjectProblem> problems) {
        Authentication form = signedIn ? UsernamePasswordAuthenticationToken.authenticated("kim01", null,
                AuthorityUtils.createAuthorityList("ROLE_USER")) : null;

        ContexaIdentity identity = resolution.resolve(new MockHttpServletRequest(), form);

        assertThat(identity.getOutcome()).isEqualTo(outcome);
        assertThat(identity.getProblems()).containsExactlyInAnyOrderElementsOf(problems);
        assertThat(identity.isUnknownToTheMapper()).isEqualTo(problems.contains(SubjectProblem.MAPPER_FAILED));
    }

    @Test
    @DisplayName("After a failure of the mapper the next source may name the user; without one the user is unknown, on a thread without a request too")
    void aUserTheMapperFailedOnIsUnknownUnlessAnotherSourceNamesIt() {
        Authentication form = UsernamePasswordAuthenticationToken.authenticated("E-1001", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        ContexaSubjectMapper down = user -> {
            throw new IllegalStateException("the directory is down");
        };
        ContexaSubjectResolver knows = view -> Optional.of(ContexaSubject.of("kim01", "kim01@corp.example").build());

        ContexaIdentity named = resolution(knows, down, null).resolve(new MockHttpServletRequest(), form);
        assertThat(named.getUserId()).isEqualTo("kim01");
        assertThat(named.isUnknownToTheMapper()).isFalse();
        assertThat(named.getProblems()).contains(SubjectProblem.MAPPER_FAILED);

        ContexaIdentity onAThread = resolution(knows, down, null).resolveWithoutRequest(form);
        assertThat(onAThread).isNotNull();
        assertThat(onAThread.isUnknownToTheMapper()).isTrue();
        assertThat(onAThread.getProblems()).containsExactly(SubjectProblem.MAPPER_FAILED);
        assertThat(resolution(null, user -> Optional.empty(), null).resolveWithoutRequest(form))
                .as("a mapper that names nobody leaves the name Spring Security gives").isNull();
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
