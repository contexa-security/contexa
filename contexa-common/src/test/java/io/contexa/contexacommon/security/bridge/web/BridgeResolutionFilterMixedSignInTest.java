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
package io.contexa.contexacommon.security.bridge.web;

import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.identity.SubjectStamps;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.TokenDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * An application that signs its users in with Spring Security and names them for Contexa another way: with a
 * {@link ContexaSubjectResolver} or the request attribute. Its Spring Security holds a principal object only the
 * application knows, or a technical account the whole application runs under. The user the application named is the user
 * of the whole request: of the identity, of the sign-in facts, of the copy, and of the decision.
 */
@DisplayName("A Spring Security application that names its users with a resolver or the request attribute")
class BridgeResolutionFilterMixedSignInTest {

    private static final Instant LOGIN_AT = Instant.parse("2027-01-01T00:30:00Z");

    private final Copies copies = new Copies();
    private final AtomicInteger resolverCalls = new AtomicInteger();
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("The user a resolver names under a principal only the application knows has the facts and the copy of that user")
    void theResolversUserUnderAnUnknownPrincipalHasItsFactsAndItsCopy() throws Exception {
        signedIn(new LegacyMember("kim01"));

        filter(resolverOf("kim01"), List.of()).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertTheRequestIsOf("kim01", SubjectStamps.RESOLVER_SOURCE);
        awaitTheCopyOf("kim01");
    }

    @Test
    @DisplayName("The user a resolver names under a principal only the application knows is still the user at the decision")
    void theResolversUserUnderAnUnknownPrincipalStaysAtTheDecision() throws Exception {
        signedIn(new LegacyMember("kim01"));
        BridgeResolutionFilter filter = filter(resolverOf("kim01"), List.of());
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).as("the user the decision is made for").isEqualTo("kim01");
        assertTheRequestIsOf("kim01", SubjectStamps.RESOLVER_SOURCE);
        assertThat(resolverCalls).as("the resolver is called once a request").hasValue(1);
    }

    @Test
    @DisplayName("The user in the request attribute under a principal only the application knows has the facts and the copy of that user")
    void theAttributesUserUnderAnUnknownPrincipalHasItsFactsAndItsCopy() throws Exception {
        signedIn(new LegacyMember("kim01"));
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, subject("kim01"));
        BridgeResolutionFilter filter = filter(null, List.of());

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).as("the user the decision is made for").isEqualTo("kim01");
        assertTheRequestIsOf("kim01", SubjectStamps.REQUEST_ATTRIBUTE_SOURCE);
        awaitTheCopyOf("kim01");
    }

    @Test
    @DisplayName("Resolver first: the facts, the authorities and the copy are the named user's, not the technical account's")
    void withTheResolverFirstNothingOfTheRequestIsTheTechnicalAccounts() throws Exception {
        signedIn(new User("erp-service", "n/a", AuthorityUtils.createAuthorityList("ROLE_SYSTEM")));
        BridgeResolutionFilter filter = filter(resolverOf("kim01"), List.of("resolver", "spring-security"));

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).as("the user the decision is made for").isEqualTo("kim01");
        assertTheRequestIsOf("kim01", SubjectStamps.RESOLVER_SOURCE);
        awaitTheCopyOf("kim01");
    }

    @Test
    @DisplayName("Resolver first: the agent a signed token names is the agent of the request still")
    void withTheResolverFirstTheAgentOfASignedTokenStays() throws Exception {
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256")
                .claims(claims -> claims.putAll(Map.of("sub", "erp-service", "act", Map.of("sub", "AGT-OF-THE-TOKEN"))))
                .issuedAt(LOGIN_AT).expiresAt(LOGIN_AT.plusSeconds(3600)).build();
        SecurityContextHolder.getContext().setAuthentication(
                new JwtAuthenticationToken(jwt, AuthorityUtils.createAuthorityList("SCOPE_reports")));

        filter(resolverOf("kim01"), List.of("resolver", "spring-security"))
                .doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        DelegationStamp delegation = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(delegation).as("the agent of the signed token").isNotNull();
        assertThat(delegation.agentId()).isEqualTo("AGT-OF-THE-TOKEN");
    }

    @Test
    @DisplayName("Resolver first: a request the resolver knows nobody of is the Spring Security user's")
    void withTheResolverFirstAndNobodyNamedTheSpringSecurityUserIsTheUser() throws Exception {
        signedIn(new User("lee02", "n/a", AuthorityUtils.createAuthorityList("ROLE_USER")));
        BridgeResolutionFilter filter = filter(view -> Optional.empty(), List.of("resolver", "spring-security"));

        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).isEqualTo("lee02");
        assertTheRequestIsOf("lee02", SubjectStamps.SECURITY_CONTEXT_SOURCE);
    }

    @Test
    @DisplayName("Resolver first: a user signed in to Spring Security after the filter does not replace the user the resolver named")
    void withTheResolverFirstALaterSpringSecurityUserDoesNotReplaceTheNamedUser() throws Exception {
        BridgeResolutionFilter filter = filter(resolverOf("kim01"), List.of("resolver", "spring-security"));
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        signedIn(new User("erp-service", "n/a", AuthorityUtils.createAuthorityList("ROLE_SYSTEM")));

        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).as("the user the decision is made for").isEqualTo("kim01");
        assertTheRequestIsOf("kim01", SubjectStamps.RESOLVER_SOURCE);
    }

    @Test
    @DisplayName("Request attribute first: a user the application names after the filter, as in an interceptor, replaces the technical account at the decision")
    void withTheAttributeFirstAUserNamedLaterReplacesTheTechnicalAccount() throws Exception {
        signedIn(new User("erp-service", "n/a", AuthorityUtils.createAuthorityList("ROLE_SYSTEM")));
        BridgeResolutionFilter filter = filter(null, List.of("request-attribute", "spring-security"));
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        assertTheRequestHasTheUser("erp-service");
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, subject("kim01"));

        filter.resolveAtDecision(request);

        assertThat(ContexaIdentity.userId(request)).as("the user the decision is made for").isEqualTo("kim01");
        assertTheRequestIsOf("kim01", SubjectStamps.REQUEST_ATTRIBUTE_SOURCE);
    }

    private void assertTheRequestHasTheUser(String userId) {
        assertThat(ContexaIdentity.userId(request)).as("the user before the application named one").isEqualTo(userId);
    }

    @Test
    @DisplayName("Resolver first: a request of the console is its administrator's, not the application user's of the same browser")
    void withTheResolverFirstAConsoleRequestIsTheAdministrators() throws Exception {
        signedIn(new User("admin", "n/a", AuthorityUtils.createAuthorityList("ROLE_ADMIN")));
        ConsoleSession.mark(request);

        filter(resolverOf("kim01"), List.of("resolver", "spring-security"), authentication -> authentication.getName())
                .doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.current(request).getSource()).isEqualTo(ContexaIdentity.Source.CONTEXA_ACCOUNT);
        assertThat(ContexaIdentity.userId(request)).isEqualTo("admin");
    }

    /** The identity, the sign-in facts and the authorities of the request name one user, as its source stated it. */
    private void assertTheRequestIsOf(String userId, String source) {
        ContexaIdentity identity = ContexaIdentity.current(request);
        assertThat(identity.getOutcome()).as("the identity").isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getUserId()).as("the identity").isEqualTo(userId);
        AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
        assertThat(stamp).as("the sign-in facts of the request").isNotNull();
        assertThat(stamp.principalId()).as("the user of the sign-in facts").isEqualTo(userId);
        assertThat(stamp.authenticationSource()).as("who stated the sign-in facts").isEqualTo(source);
        assertThat(request.getAttribute(BridgeRequestAttributes.RESOLUTION_RESULT)).as("the result of the request").isNotNull();
        AuthorizationStamp authorization = (AuthorizationStamp) request.getAttribute(BridgeRequestAttributes.AUTHORIZATION_STAMP);
        assertThat(authorization).as("the authorities of the request").isNotNull();
        assertThat(authorization.subjectId()).as("the user of the authorities").isEqualTo(userId);
        assertThat(authorization.effectiveAuthorities()).as("the authorities of the user").containsExactly("ROLE_USER");
    }

    /** The first request of a user is never held for the copy: it is made away from the request. */
    private void awaitTheCopyOf(String userId) throws InterruptedException {
        AuthenticationStamp copied = copies.made.poll(5, TimeUnit.SECONDS);
        assertThat(copied).as("the copy of the user").isNotNull();
        assertThat(copied.principalId()).as("the user copied").isEqualTo(userId);
        assertThat(copied.attributes()).containsEntry("email", userId + "@corp.example");
        assertThat(copies.made).as("no other copy").isEmpty();
    }

    private ContexaSubjectResolver resolverOf(String userId) {
        return view -> {
            resolverCalls.incrementAndGet();
            return Optional.of(subject(userId));
        };
    }

    private static ContexaSubject subject(String userId) {
        return ContexaSubject.of(userId, userId + "@corp.example")
                .authorities(List.of("ROLE_USER"))
                .authentication(ContexaAuthentication.of("PASSWORD").mfa(false).authenticatedAt(LOGIN_AT))
                .build();
    }

    private static void signedIn(Object principal) {
        Authentication authentication = UsernamePasswordAuthenticationToken.authenticated(principal, null,
                principal instanceof User user ? user.getAuthorities() : AuthorityUtils.createAuthorityList("ROLE_LEGACY"));
        SecurityContextHolder.getContext().setAuthentication(authentication);
    }

    private BridgeResolutionFilter filter(ContexaSubjectResolver resolver, List<String> order) {
        return filter(resolver, order, IdentityResolution.Accounts.NONE);
    }

    /** The filter as the auto-configuration makes it for an application of mode SANDBOX. */
    private BridgeResolutionFilter filter(ContexaSubjectResolver resolver, List<String> order,
                                          IdentityResolution.Accounts accounts) {
        BridgeProperties properties = new BridgeProperties();
        properties.setEnvironment(new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_MODE, "SANDBOX"));
        if (!order.isEmpty()) {
            properties.setIdentitySources(order);
        }
        return new BridgeResolutionFilter(
                properties,
                new RequestContextCollector(),
                List.of(new SecurityContextAuthenticationStampResolver()),
                List.of(new SecurityContextAuthorizationStampResolver()),
                List.of(new TokenDelegationStampResolver()),
                new BridgeCoverageEvaluator(),
                copies,
                new BridgeRuntimeSupport(properties, copies),
                null,
                new IdentityResolution(IdentityResolution.Settings.of(properties), resolver, null, null, accounts,
                        new IdentityDiagnostics()));
    }

    /** An application's own principal object, none of the kinds Spring Security names a user by. */
    record LegacyMember(String empNo) {
    }

    /** What the copy of a user is made from. */
    private static final class Copies implements BridgeUserMirrorSyncService {

        private final BlockingQueue<AuthenticationStamp> made = new LinkedBlockingQueue<>();

        @Override
        public BridgeUserMirrorSyncResult sync(AuthenticationStamp authentication, AuthorizationStamp authorization,
                                               RequestContextSnapshot request) {
            made.add(authentication);
            String subject = authentication.principalId();
            return new BridgeUserMirrorSyncResult(1L, "brg_" + subject, subject, "key-" + subject, true, true, false, false);
        }
    }
}
