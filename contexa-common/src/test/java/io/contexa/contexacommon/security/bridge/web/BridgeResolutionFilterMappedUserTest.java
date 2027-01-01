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

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.BridgeSemanticBoundaryPolicy;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.identity.SubjectStamps;
import io.contexa.contexacommon.security.bridge.resolver.AgentAccountDelegationStampResolver;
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
import io.contexa.contexacommon.security.bridge.subject.ContexaDelegation;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncService;
import io.contexa.contexacommon.security.subject.AgentClientDirectory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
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
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A user the application signs in with Spring Security and names with its {@link ContexaSubjectMapper}. What the
 * application says about that user is what Contexa keeps: the copy of the user is made under the ID the mapper named,
 * with the mail address a verification code goes to, and the sign-in facts of the request are those the mapper stated.
 */
@DisplayName("A Spring Security user the application's mapper names is kept as the mapper names the user")
class BridgeResolutionFilterMappedUserTest {

    private static final Instant LOGIN_AT = Instant.parse("2026-12-01T00:30:00Z");

    private static final AgentClientDirectory REGISTERED_AGENTS =
            (tenantId, clientId) -> "report-bot".equals(clientId) ? Optional.of("report-bot") : Optional.empty();

    private final Copies copies = new Copies();
    private ContexaAuthentication signInFacts = ContexaAuthentication.of("PASSWORD+OTP").mfa(true).authenticatedAt(LOGIN_AT);
    private List<String> mappedAuthorities = List.of();
    private ContexaDelegation delegated;

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("The copy of a user under a principal object of the application's own is made under the mapped ID with the mapped mail address")
    void theCopyOfAUserUnderTheApplicationsOwnPrincipalIsMade() {
        MockHttpServletRequest request = signIn(signedIn(new LegacyMember("kim01")));

        assertThat(ContexaIdentity.current(request).getUserId()).as("the identity of the request").isEqualTo("kim01");
        assertThat(copies.made).as("the copies made at the sign-in").hasSize(1);
        assertThat(copies.made.get(0).principalId()).isEqualTo("kim01");
        assertThat(copies.made.get(0).attributes()).containsEntry("email", "kim01@corp.example");
    }

    @Test
    @DisplayName("The copy of a user under a standard principal gets the mail address the mapper named")
    void theCopyOfAUserUnderAStandardPrincipalGetsTheMappedMailAddress() {
        MockHttpServletRequest request = signIn(signedIn(new User("kim01", "n/a", AuthorityUtils.createAuthorityList("ROLE_USER"))));

        assertThat(ContexaIdentity.current(request).getUserId()).as("the identity of the request").isEqualTo("kim01");
        assertThat(copies.made).as("the copies made at the sign-in").hasSize(1);
        assertThat(copies.made.get(0).principalId()).isEqualTo("kim01");
        assertThat(copies.made.get(0).attributes()).containsEntry("email", "kim01@corp.example");
    }

    @Test
    @DisplayName("The sign-in facts the mapper states are the sign-in facts of the request")
    void theSignInFactsTheMapperStatesAreThoseOfTheRequest() {
        MockHttpServletRequest request = signIn(signedIn(new LegacyMember("kim01")));

        AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
        assertThat(stamp).as("the authentication stamp of the request").isNotNull();
        assertThat(stamp.authenticationType()).isEqualTo("PASSWORD+OTP");
        assertThat(stamp.mfaCompleted()).isTrue();
        assertThat(stamp.authenticationTime()).isEqualTo(LOGIN_AT);
    }

    @Test
    @DisplayName("The agent the mapper states acts for the user is the agent of the request")
    void theDelegationTheMapperStatesIsThatOfTheRequest() {
        delegated = ContexaDelegation.of("AGT-EXPORT-01").build();
        MockHttpServletRequest request = signIn(signedIn(new User("kim01", "n/a", AuthorityUtils.createAuthorityList("ROLE_USER"))));

        DelegationStamp stamp = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(stamp).as("the delegation stamp of the request").isNotNull();
        assertThat(stamp.subjectId()).isEqualTo("kim01");
        assertThat(stamp.agentId()).isEqualTo("AGT-EXPORT-01");
        assertThat(stamp.delegated()).isTrue();
    }

    @Test
    @DisplayName("What the mapper leaves out is what the token says, and what it states comes before the token")
    void whatTheMapperLeavesOutIsWhatTheTokenSays() {
        signInFacts = ContexaAuthentication.of("SSO");
        MockHttpServletRequest request = signIn(token(Map.of(
                "sub", "kim01", "email", "kim01@token.example", "department", "Sales", "acr", "AAL2",
                "amr", List.of("pwd", "otp"), "auth_time", LOGIN_AT.getEpochSecond())));

        AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
        assertThat(stamp.authenticationType()).as("stated by the mapper").isEqualTo("SSO");
        assertThat(stamp.attributes()).as("stated by the mapper").containsEntry("email", "kim01@corp.example");
        assertThat(stamp.authenticationAssurance()).as("left to the token").isEqualTo("AAL2");
        assertThat(stamp.mfaCompleted()).as("left to the token").isTrue();
        assertThat(stamp.authenticationTime()).as("left to the token").isEqualTo(LOGIN_AT);
        assertThat(stamp.attributes()).containsEntry("department", "Sales")
                .containsEntry("authenticationTypeEvidenceState", BridgeSemanticBoundaryPolicy.EXPLICIT_CUSTOMER_SIGNAL)
                .containsEntry("mfaCompletedEvidenceState", BridgeSemanticBoundaryPolicy.DERIVED_FROM_AMR);
    }

    @Test
    @DisplayName("The authorities of the user stay those Spring Security gave, whatever the mapper says")
    void theAuthoritiesStayThoseSpringSecurityGave() {
        mappedAuthorities = List.of("ROLE_OF_THE_MAPPER");

        for (Object principal : List.of(new LegacyMember("kim01"), new User("kim01", "n/a", List.of()))) {
            MockHttpServletRequest request = signIn(signedIn(principal));

            AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
            assertThat(stamp.authorities()).as(principal.toString()).containsExactly("ROLE_USER");
            assertThat(stamp.authenticationSource()).as(principal.toString()).isEqualTo(SubjectStamps.SECURITY_CONTEXT_SOURCE);
        }
    }

    @Test
    @DisplayName("The agent a signed token names comes before the one the mapper states")
    void theAgentASignedTokenNamesComesFirst() {
        delegated = ContexaDelegation.of("AGT-EXPORT-01").build();
        MockHttpServletRequest request = signIn(token(Map.of("sub", "kim01", "act", Map.of("sub", "AGT-OF-THE-TOKEN"))));

        DelegationStamp stamp = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(stamp.agentId()).isEqualTo("AGT-OF-THE-TOKEN");
    }

    @Test
    @DisplayName("The delegation the mapper states comes before the registry's reading of the account as an agent on its own")
    void theDelegationTheMapperStatesComesBeforeTheAccountsOwnAgent() {
        delegated = ContexaDelegation.of("AGT-EXPORT-01").build();
        MockHttpServletRequest request = signIn(signedIn(new User("report-bot", "n/a", List.of())));
        DelegationStamp stated = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(stated.agentId()).isEqualTo("AGT-EXPORT-01");
        assertThat(stated.delegated()).isTrue();

        delegated = null;
        request = signIn(signedIn(new User("report-bot", "n/a", List.of())));
        DelegationStamp ownAccount = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(ownAccount.agentId()).as("nothing stated by the mapper").isEqualTo("report-bot");
        assertThat(ownAccount.delegated()).isFalse();
    }

    @Test
    @DisplayName("An application whose mapper names the user is not told to declare a mapper; one whose principal nobody names is")
    void anApplicationWithAMapperIsNotToldToDeclareOne() {
        Logger logger = (Logger) LoggerFactory.getLogger(ContexaIdentity.class);
        ListAppender<ILoggingEvent> told = new ListAppender<>();
        told.start();
        logger.addAppender(told);
        try {
            MockHttpServletRequest request = signIn(signedIn(new LegacyMember("kim01")));
            assertThat(ContexaIdentity.userId(request)).isEqualTo("kim01");
            assertThat(told.list).as("the user is known").isEmpty();

            assertThat(ContexaIdentity.subjectId(signedIn(new LegacyMember("kim01")))).isNull();
            assertThat(told.list).as("asked of the authentication alone, nobody names the user").singleElement()
                    .extracting(ILoggingEvent::getFormattedMessage).asString()
                    .contains(LegacyMember.class.getName(), "Add a ContexaSubjectMapper bean");
        } finally {
            logger.detachAppender(told);
        }
    }

    private MockHttpServletRequest signIn(Authentication authentication) {
        SecurityContextHolder.getContext().setAuthentication(authentication);
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login");
        filter().resolveSignIn(request, authentication);
        return request;
    }

    /** The filter as the auto-configuration makes it for an application of mode SANDBOX with a mapper. */
    private BridgeResolutionFilter filter() {
        ContexaSubjectMapper mapper = authentication -> Optional.of(
                ContexaSubject.of(empNo(authentication.getPrincipal()), empNo(authentication.getPrincipal()) + "@corp.example")
                        .authentication(signInFacts)
                        .authorities(mappedAuthorities)
                        .delegation(delegated)
                        .build());
        BridgeProperties properties = new BridgeProperties();
        properties.setEnvironment(new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_MODE, "SANDBOX"));
        return new BridgeResolutionFilter(
                properties,
                new RequestContextCollector(),
                List.of(new SecurityContextAuthenticationStampResolver()),
                List.of(new SecurityContextAuthorizationStampResolver()),
                List.of(new TokenDelegationStampResolver(), new AgentAccountDelegationStampResolver(REGISTERED_AGENTS)),
                new BridgeCoverageEvaluator(),
                copies,
                new BridgeRuntimeSupport(properties, copies),
                null,
                new IdentityResolution(IdentityResolution.Settings.of(properties), null, mapper, null,
                        IdentityResolution.Accounts.NONE, new IdentityDiagnostics()));
    }

    private static String empNo(Object principal) {
        if (principal instanceof Jwt jwt) {
            return jwt.getSubject();
        }
        return principal instanceof LegacyMember member ? member.empNo() : ((User) principal).getUsername();
    }

    private static Authentication token(Map<String, Object> claims) {
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").claims(values -> values.putAll(claims))
                .issuedAt(LOGIN_AT).expiresAt(LOGIN_AT.plusSeconds(3600)).build();
        return new JwtAuthenticationToken(jwt, AuthorityUtils.createAuthorityList("SCOPE_reports"));
    }

    private static Authentication signedIn(Object principal) {
        return UsernamePasswordAuthenticationToken.authenticated(principal, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
    }

    /** An application's own principal object, none of the kinds Spring Security names a user by. */
    record LegacyMember(String empNo) {
    }

    /** What the copy of a user is made from. */
    private static final class Copies implements BridgeUserMirrorSyncService {

        private final List<AuthenticationStamp> made = new CopyOnWriteArrayList<>();

        @Override
        public BridgeUserMirrorSyncResult sync(AuthenticationStamp authentication, AuthorizationStamp authorization,
                                               RequestContextSnapshot request) {
            made.add(authentication);
            String subject = authentication.principalId();
            return new BridgeUserMirrorSyncResult(1L, "brg_" + subject, subject, "key-" + subject, true, true, false, false);
        }
    }
}
