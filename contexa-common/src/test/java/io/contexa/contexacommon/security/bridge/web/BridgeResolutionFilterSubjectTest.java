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
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.identity.SubjectStamps;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.authentication.BridgeAuthenticationDetails;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.bridge.subject.ContexaDelegation;
import io.contexa.contexacommon.security.bridge.authentication.BridgeAuthenticationDetails;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacommon.security.subject.SubjectKind;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A request the application's Spring Security signed nobody in to is resolved for the user the
 * application named for Contexa alone (its resolver or the request attribute) and for nothing else; the application's
 * security context and session stay as the application left them.
 */
@DisplayName("An identity named without Spring Security reaches the bridge output")
class BridgeResolutionFilterSubjectTest {

    private static final Instant LOGIN_AT = Instant.parse("2026-11-26T01:00:00Z");

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("SANDBOX: the user the resolver named becomes Contexa's identity, stamp and authorization facts, and the application's security context stays empty")
    void theResolversUserBecomesContexasIdentity() throws Exception {
        ContexaSubjectResolver resolver = view -> view.sessionAttribute("loginVO", String.class)
                .map(id -> ContexaSubject.of(id, id + "@corp.example")
                        .authorities(List.of("ROLE_USER", "MENU_ORDERS"))
                        .authentication(ContexaAuthentication.of("PASSWORD").mfa(false).authenticatedAt(LOGIN_AT))
                        .build());
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/legacy/orders");
        request.getSession(true).setAttribute("loginVO", "kim01");
        MockFilterChain chain = new MockFilterChain();

        filter(properties("SANDBOX"), resolver).doFilter(request, new MockHttpServletResponse(), chain);

        ContexaIdentity identity = ContexaIdentity.current(request);
        assertThat(identity.getOutcome()).isEqualTo(ContexaIdentity.Outcome.RESOLVED);
        assertThat(identity.getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        Authentication bridged = (Authentication) request.getAttribute(BridgeRequestAttributes.IDENTITY);
        assertThat(bridged.getName()).isEqualTo("kim01");
        assertThat(ContexaIdentity.of(request)).isSameAs(bridged);
        AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
        assertThat(stamp.principalId()).isEqualTo("kim01");
        assertThat(stamp.authenticationSource()).isEqualTo(SubjectStamps.RESOLVER_SOURCE);
        assertThat(stamp.attributes()).containsEntry("email", "kim01@corp.example");
        assertThat(stamp.authenticationType()).isEqualTo("PASSWORD");
        assertThat(stamp.mfaCompleted()).isFalse();
        assertThat(stamp.authenticationTime()).isEqualTo(LOGIN_AT);
        AuthorizationStamp authorization = (AuthorizationStamp) request.getAttribute(BridgeRequestAttributes.AUTHORIZATION_STAMP);
        assertThat(authorization.effectiveRoles()).containsExactly("ROLE_USER");
        assertThat(authorization.effectiveAuthorities()).containsExactly("ROLE_USER", "MENU_ORDERS");
        assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
        assertThat(chain.getRequest()).isSameAs(request);
    }

    @Test
    @DisplayName("SANDBOX: session and request attributes the legacy application did not name are not read (common user session names and Spring internal attributes included)")
    void nothingTheApplicationDidNotNameIsRead() throws Exception {
        BridgeProperties properties = properties("SANDBOX");
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/legacy/orders");
        request.getSession(true).setAttribute("loginUser", new LegacyUser("kim01"));
        request.setAttribute("org.springframework.web.servlet.DispatcherServlet.CONTEXT", new LegacyUser("context"));

        filter(properties, null).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.current(request).getOutcome()).isEqualTo(ContexaIdentity.Outcome.ABSENT);
        assertThat(request.getAttribute(BridgeRequestAttributes.IDENTITY)).isNull();
        assertThat(request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP)).isNull();
    }

    @Test
    @DisplayName("SANDBOX: the user and delegation a legacy filter put in the request attribute become the identity and the delegation stamp")
    void theRequestAttributesUserAndDelegation() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/legacy/reports");
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("kim01", "kim01@corp.example")
                .delegation(ContexaDelegation.of("report-agent").objective("monthly report")
                        .allowedOperations(List.of("READ")).approvalRequired(true).build())
                .build());

        filter(properties("SANDBOX"), null).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.current(request).getSource()).isEqualTo(ContexaIdentity.Source.REQUEST_ATTRIBUTE);
        assertThat(((Authentication) request.getAttribute(BridgeRequestAttributes.IDENTITY)).getName()).isEqualTo("kim01");
        DelegationStamp delegation = (DelegationStamp) request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(delegation.agentId()).isEqualTo("report-agent");
        assertThat(delegation.delegated()).isTrue();
        assertThat(delegation.objectiveSummary()).isEqualTo("monthly report");
        assertThat(delegation.allowedOperations()).containsExactly("READ");
        assertThat(delegation.approvalRequired()).isTrue();
    }

    @Test
    @DisplayName("A failing resolver never stops the application's request; only Contexa's identity is missing")
    void aFailingResolverNeverStopsTheRequest() throws Exception {
        ContexaSubjectResolver failing = view -> {
            throw new IllegalStateException("legacy session store is down");
        };
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/legacy/orders");
        MockFilterChain chain = new MockFilterChain();

        filter(properties("SANDBOX"), failing).doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isSameAs(request);
        assertThat(ContexaIdentity.current(request).getOutcome()).isEqualTo(ContexaIdentity.Outcome.FAILED);
        assertThat(request.getAttribute(BridgeRequestAttributes.IDENTITY)).isNull();
    }

    @Test
    @DisplayName("FULL: Contexa's chain signs users in, so the resolver's user is not made the identity of the request")
    void underFullTheResolverGivesNoRequestIdentity() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");

        filter(properties("FULL"), view -> Optional.of(ContexaSubject.of("kim01", "kim01@corp.example").build()))
                .doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

        assertThat(ContexaIdentity.current(request).getSource()).isEqualTo(ContexaIdentity.Source.RESOLVER);
        assertThat(request.getAttribute(BridgeRequestAttributes.IDENTITY)).isNull();
    }

    @Test
    @DisplayName("At the decision: a user an interceptor put in the request attribute later is read without calling the resolver again")
    void aUserNamedAfterTheFilterIsReadAtTheDecision() throws Exception {
        int[] calls = {0};
        ContexaSubjectResolver nobodyYet = view -> {
            calls[0]++;
            return Optional.empty();
        };
        BridgeResolutionFilter filter = filter(properties("SANDBOX"), nobodyYet);
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/legacy/orders");
        filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of("kim01", "kim01@corp.example").build());

        filter.resolveAtDecision(request);

        assertThat(calls[0]).isEqualTo(1);
        assertThat(ContexaIdentity.current(request).getUserId()).isEqualTo("kim01");
        assertThat(((Authentication) request.getAttribute(BridgeRequestAttributes.IDENTITY)).getName()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("A resolver can declare a service client or an autonomous agent without Spring Security")
    void resolverCanDeclareServiceClientAndAutonomousAgent() throws Exception {
        BridgeResolutionFilter serviceFilter = filter(properties("SANDBOX"),
                view -> Optional.of(ContexaSubject.serviceClient("SVC_ERP_SYNC")
                        .authentication(ContexaAuthentication.of("CLIENT_SECRET").mfa(false))
                        .build()));
        MockHttpServletRequest serviceReq = new MockHttpServletRequest("GET", "/plm/bom/view");
        serviceFilter.doFilter(serviceReq, new MockHttpServletResponse(), new MockFilterChain());

        Authentication serviceAuth = (Authentication) serviceReq.getAttribute(BridgeRequestAttributes.IDENTITY);
        BridgeAuthenticationDetails serviceDetails = (BridgeAuthenticationDetails) serviceAuth.getDetails();
        assertThat(serviceDetails.canonicalSubjectType()).isEqualTo(SubjectKind.SERVICE_CLIENT.subjectType());
        assertThat(serviceDetails.canonicalExecutionMode()).isEqualTo(SubjectKind.SERVICE_CLIENT.executionMode());
        assertThat(serviceReq.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).isNull();

        BridgeResolutionFilter agentFilter = filter(properties("SANDBOX"),
                view -> Optional.of(ContexaSubject.autonomousAgent("SVC_AGT_TRP03").build()));
        MockHttpServletRequest agentReq = new MockHttpServletRequest("GET", "/gw/approval-doc/view");
        agentFilter.doFilter(agentReq, new MockHttpServletResponse(), new MockFilterChain());

        Authentication agentAuth = (Authentication) agentReq.getAttribute(BridgeRequestAttributes.IDENTITY);
        BridgeAuthenticationDetails agentDetails = (BridgeAuthenticationDetails) agentAuth.getDetails();
        DelegationStamp agentStamp = (DelegationStamp) agentReq.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP);
        assertThat(agentDetails.canonicalSubjectType()).isEqualTo(SubjectKind.AUTONOMOUS_AGENT.subjectType());
        assertThat(agentDetails.canonicalExecutionMode()).isEqualTo(SubjectKind.AUTONOMOUS_AGENT.executionMode());
        assertThat(agentStamp).isNotNull();
        assertThat(agentStamp.delegated()).isFalse();
        assertThat(agentStamp.agentId()).isEqualTo("SVC_AGT_TRP03");
    }

    private static BridgeProperties properties(String mode) {
        BridgeProperties properties = new BridgeProperties();
        properties.setEnvironment(new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_MODE, mode));
        return properties;
    }

    private static BridgeResolutionFilter filter(BridgeProperties properties, ContexaSubjectResolver resolver) {
        return new BridgeResolutionFilter(
                properties,
                new RequestContextCollector(),
                List.of(new SecurityContextAuthenticationStampResolver()),
                List.of(new SecurityContextAuthorizationStampResolver()),
                List.of(),
                new BridgeCoverageEvaluator(),
                null,
                new BridgeRuntimeSupport(properties, null),
                null,
                new IdentityResolution(IdentityResolution.Settings.of(properties), resolver, null, null,
                        IdentityResolution.Accounts.NONE, new IdentityDiagnostics()));
    }

    /** A legacy application's user object in its session, which the application did not hand to Contexa. */
    public static final class LegacyUser {
        private final String userId;

        LegacyUser(String userId) {
            this.userId = userId;
        }

        public String getUserId() {
            return userId;
        }
    }
}
