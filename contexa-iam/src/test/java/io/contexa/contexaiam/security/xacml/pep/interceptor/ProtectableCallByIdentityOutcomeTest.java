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
package io.contexa.contexaiam.security.xacml.pep.interceptor;

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.identity.IdentityResolution;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService.AsyncProtectableGate;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService.SyncDecisionResult;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.contexaiam.security.xacml.pep.AuthorizationManagerMethodInterceptor;
import io.contexa.contexaiam.security.xacml.pep.ProtectableLlmSuppressionWriter;
import io.contexa.contexaiam.security.xacml.pep.ProtectableMethodAuthorizationManager;
import io.contexa.contexaiam.security.xacml.pep.ProtectableRapidReentryGuard;
import io.contexa.contexaiam.security.xacml.pep.ProtectableRefusalFilter;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.aop.Pointcut;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.params.provider.Arguments.arguments;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * What a {@code @Protectable} call comes to, by what Contexa knows of the user of its request. A call never runs without a
 * decision under ENFORCE: it is decided for a user Contexa can name, and refused otherwise. SHADOW stops no signed-in user;
 * a call it lets run without a decision is logged, recorded and counted for the console. DISABLED leaves the call alone.
 */
@DisplayName("A @Protectable call by what Contexa knows of its user, by mode, for asynchronous and synchronous methods")
class ProtectableCallByIdentityOutcomeTest {

    private final ProtectableMethodAuthorizationManager policies = mock(ProtectableMethodAuthorizationManager.class);
    private final ProtectableRapidReentryGuard reentryGuard = mock(ProtectableRapidReentryGuard.class);
    private final ZeroTrustEventPublisher events = mock(ZeroTrustEventPublisher.class);
    private final SynchronousProtectableDecisionService decisions = mock(SynchronousProtectableDecisionService.class);
    private final ProtectableLlmSuppressionWriter records = mock(ProtectableLlmSuppressionWriter.class);
    private final ZeroTrustCoverageCounter counts = new ZeroTrustCoverageCounter(() -> null, "node", Clock.systemUTC());
    private final MethodInvocation call = mock(MethodInvocation.class);
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");

    /** What Contexa knows of the user of the request. */
    enum Known {
        /** Spring Security's own user. */
        NAMED(true),
        /** Nobody signed in. */
        NOBODY(false),
        /** Signed in with a principal object only the application knows. */
        UNKNOWN_PRINCIPAL(false),
        /** The application's mapper failed for a user Spring Security can name: the mapper may give that user another id. */
        MAPPER_FAILED_WITH_A_NAME(false),
        /** The application's mapper failed for a principal object only the application knows. */
        MAPPER_FAILED_WITHOUT_A_NAME(false);

        private final boolean aUser;

        Known(boolean aUser) {
            this.aUser = aUser;
        }
    }

    @BeforeEach
    void setUp() throws Throwable {
        when(call.proceed()).thenReturn("done");
        when(reentryGuard.tryAcquire(any(), any(), anyString())).thenReturn(true);
        when(decisions.asyncGate(any(), any())).thenReturn(AsyncProtectableGate.PROCEED);
        when(decisions.analyze(any(), any(), anyBoolean())).thenReturn(
                new SyncDecisionResult(null, null, ZeroTrustAction.ALLOW, null, null));
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
        RequestContextHolder.resetRequestAttributes();
    }

    static Stream<Arguments> calls() {
        List<Arguments> calls = new ArrayList<>();
        for (Known known : Known.values()) {
            for (boolean sync : new boolean[] {false, true}) {
                for (EnforcementMode mode : List.of(EnforcementMode.SHADOW, EnforcementMode.ENFORCE, EnforcementMode.DISABLED)) {
                    calls.add(arguments(known, sync ? "synchronous" : "asynchronous", mode));
                }
            }
        }
        return calls.stream();
    }

    @ParameterizedTest(name = "{0}, {1}, {2}")
    @MethodSource("calls")
    @DisplayName("The call is decided, refused or run, and never run in silence without a decision")
    void theCall(Known known, String kind, EnforcementMode mode) throws Throwable {
        boolean sync = "synchronous".equals(kind);
        method(sync ? "waited" : "decided");
        requestOf(known);

        Throwable refused = catchThrowable(() -> interceptor(mode).invoke(call));

        boolean signedIn = known != Known.NOBODY;
        boolean decided = known.aUser && mode != EnforcementMode.DISABLED;
        boolean unidentified = signedIn && !known.aUser && mode != EnforcementMode.DISABLED;
        boolean runs = mode == EnforcementMode.DISABLED || decided || (unidentified && mode == EnforcementMode.SHADOW);
        if (runs) {
            assertThat(refused).isNull();
            verify(call).proceed();
        } else {
            assertThat(refused).isInstanceOf(AccessDeniedException.class);
            verify(call, never()).proceed();
            assertThat(request.getAttribute(ProtectableRefusalFilter.REFUSAL)).as("marked for a path no chain covers").isSameAs(refused);
            if (signedIn) {
                assertThat(refused.getCause()).as("a signed-in user is not sent to sign in again").isNull();
            } else {
                assertThat(refused).hasCauseInstanceOf(AuthenticationCredentialsNotFoundException.class);
            }
        }
        if (decided && sync) {
            verify(decisions).analyze(eq(call), any(), eq(true));
        } else if (decided) {
            verify(events).publishMethodAuthorization(eq(call), any(), eq(true), any(), any(), any());
        } else {
            verifyNoInteractions(decisions, events);
        }
        if (unidentified) {
            verify(records).recordUnidentifiedUser(call, mode.name());
            assertThat(counts.pendingSkipped(ZeroTrustCoverageCounter.UNIDENTIFIED_USER)).isOne();
            assertThat(counts.pending(ZeroTrustCoverageCounter.Kind.PROTECTED_CALL)).isOne();
        } else {
            verifyNoInteractions(records);
            assertThat(counts.pendingSkipped(ZeroTrustCoverageCounter.UNIDENTIFIED_USER)).isZero();
        }
    }

    @Test
    @DisplayName("SHADOW: the method policies still decide the call of a user Contexa cannot name")
    void theMethodPoliciesStillDecideUnderShadow() throws Throwable {
        method("decided");
        requestOf(Known.UNKNOWN_PRINCIPAL);
        AuthorizationDeniedException denied = new AuthorizationDeniedException("Access is denied by method policies");
        doThrow(denied).when(policies).protectable(any(), eq(call));

        assertThatThrownBy(() -> interceptor(EnforcementMode.SHADOW).invoke(call)).isSameAs(denied);

        verify(call, never()).proceed();
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("The log names the principal's type and the bean to declare, once a minute, and nothing the principal holds")
    void theLogSaysWhatToDeclare(CapturedOutput output) throws Throwable {
        method("decided");
        requestOf(Known.UNKNOWN_PRINCIPAL);
        AuthorizationManagerMethodInterceptor interceptor = interceptor(EnforcementMode.SHADOW);

        interceptor.invoke(call);
        interceptor.invoke(call);

        String said = "Contexa cannot tell who the signed-in user is";
        assertThat(output.toString().split(said, -1)).as("said once").hasSize(2);
        assertThat(output).contains("ERROR").contains(LegacyMember.class.getName()).contains("UNSUPPORTED_PRINCIPAL")
                .contains("ContexaSubjectMapper").contains("ContexaSubjectResolver").contains("ctxa.subject")
                .doesNotContain("kim01");
    }

    /**
     * A thread of the application's own, given its user's security context and no request, is decided for the user of the
     * requests: the one the mapper names. What the mapper named is forgotten when the call is over.
     */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"a principal only the application knows", "a user Spring Security names otherwise"})
    @DisplayName("A call on a thread given the user and no request is decided for the user the mapper names")
    void aThreadGivenTheUserIsDecidedForTheMappedUser(String what) throws Throwable {
        method("decided");
        RequestContextHolder.resetRequestAttributes();
        Authentication given = UsernamePasswordAuthenticationToken.authenticated(
                what.startsWith("a principal") ? new LegacyMember("kim01") : "E-1001", null,
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.setContext(new SecurityContextImpl(given));
        List<String> decidedFor = new ArrayList<>();
        when(call.proceed()).thenAnswer(ran -> {
            Authentication another = UsernamePasswordAuthenticationToken.authenticated("batch", null, List.of());
            decidedFor.add("another user the method acts for: " + ContexaIdentity.userId(null, another));
            return "done";
        });
        doAnswer(published -> decidedFor.add(ContexaIdentity.userId(null, published.getArgument(1))))
                .when(events).publishMethodAuthorization(any(), any(), anyBoolean(), any(), any(), any());
        AuthorizationManagerMethodInterceptor interceptor = interceptor(EnforcementMode.ENFORCE);
        IdentityResolution resolution = new IdentityResolution(IdentityResolution.Settings.defaults(), null,
                signIn -> Optional.of(ContexaSubject.of("kim01", "kim01@corp.example").build()), null,
                IdentityResolution.Accounts.NONE, new IdentityDiagnostics());
        interceptor.setIdentityWithoutRequest(resolution::resolveWithoutRequest);

        assertThat(interceptor.invoke(call)).isEqualTo("done");

        assertThat(decidedFor).containsExactly("another user the method acts for: batch", "kim01");
        assertThat(ContexaIdentity.userId(null, given)).as("after the call").isNotEqualTo("kim01");
        verifyNoInteractions(records);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("ENFORCE: a thread given a user nobody names is refused, and told that only a mapper can name it there")
    void aThreadGivenAUserNobodyNamesIsRefused(CapturedOutput output) throws Throwable {
        method("decided");
        RequestContextHolder.resetRequestAttributes();
        SecurityContextHolder.setContext(new SecurityContextImpl(UsernamePasswordAuthenticationToken.authenticated(
                new LegacyMember("kim01"), null, List.of())));

        assertThatThrownBy(() -> interceptor(EnforcementMode.ENFORCE).invoke(call)).isInstanceOf(AccessDeniedException.class);

        verify(call, never()).proceed();
        assertThat(output).contains("no request").contains("ContexaSubjectMapper").contains("need a request");
    }

    /** The request as the bridge's filter leaves it. */
    private void requestOf(Known known) {
        Object principal = switch (known) {
            case NOBODY -> null;
            case NAMED, MAPPER_FAILED_WITH_A_NAME -> "kim01";
            case UNKNOWN_PRINCIPAL, MAPPER_FAILED_WITHOUT_A_NAME -> new LegacyMember("kim01");
        };
        Authentication authentication = principal == null ? null : UsernamePasswordAuthenticationToken.authenticated(
                principal, null, AuthorityUtils.createAuthorityList("ROLE_USER"));
        SecurityContextHolder.setContext(new SecurityContextImpl(authentication));
        ContexaSubjectMapper mapper = known == Known.MAPPER_FAILED_WITH_A_NAME || known == Known.MAPPER_FAILED_WITHOUT_A_NAME
                ? signIn -> {
                    throw new IllegalStateException("the application's mapper failed");
                }
                : null;
        ContexaIdentity identity = new IdentityResolution(IdentityResolution.Settings.defaults(), null, mapper, null,
                IdentityResolution.Accounts.NONE, new IdentityDiagnostics()).resolve(request, authentication);
        request.setAttribute(BridgeRequestAttributes.SUBJECT_IDENTITY, identity);
    }

    private void method(String name) throws NoSuchMethodException {
        when(call.getMethod()).thenReturn(Orders.class.getMethod(name));
        when(call.getThis()).thenReturn(new Orders());
    }

    private AuthorizationManagerMethodInterceptor interceptor(EnforcementMode mode) {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.setMode(mode);
        AuthorizationManagerMethodInterceptor created =
                new AuthorizationManagerMethodInterceptor(mock(Pointcut.class), policies, reentryGuard);
        created.setZeroTrustEventPublisher(events);
        created.setSynchronousProtectableDecisionService(decisions);
        created.setProtectableLlmSuppressionWriter(records);
        created.setCoverageCounter(counts);
        created.setSecurityZeroTrustProperties(properties);
        return created;
    }

    /** An application's own principal object, none of the kinds Spring Security names a user by. */
    static final class LegacyMember {

        private final String empNo;

        LegacyMember(String empNo) {
            this.empNo = empNo;
        }

        @Override
        public String toString() {
            return "LegacyMember of " + empNo;
        }
    }

    public static class Orders {

        @Protectable(verificationRequired = false)
        public String decided() {
            return "done";
        }

        @Protectable(sync = true, verificationRequired = false)
        public String waited() {
            return "done";
        }
    }
}
