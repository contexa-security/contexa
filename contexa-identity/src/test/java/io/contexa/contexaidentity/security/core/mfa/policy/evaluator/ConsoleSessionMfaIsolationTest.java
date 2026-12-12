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
package io.contexa.contexaidentity.security.core.mfa.policy.evaluator;

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository.ZeroTrustAnalysisData;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContextAttributes;
import io.contexa.contexaidentity.security.core.mfa.model.MfaDecision;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Verifies that a BLOCK on a host application user named {@code admin} never locks out the
 * Contexa console administrator of the same name ({@code console::admin}), while still blocking
 * the host user's own sign-in and honoring a BLOCK on {@code console::admin} itself.
 */
@DisplayName("Console administrator MFA policy evaluation stays isolated under console::<user>")
class ConsoleSessionMfaIsolationTest {

    @AfterEach
    void clearRequestContext() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    @DisplayName("A BLOCK on host user 'admin' does not block console administrator 'admin' from signing in")
    void hostUserBlockDoesNotLockOutConsoleAdmin() {
        UserRepository users = userRepositoryWith("admin");
        ZeroTrustActionRepository actions = mock(ZeroTrustActionRepository.class);
        when(actions.getAnalysisData("admin")).thenReturn(analysis(ZeroTrustAction.BLOCK));
        when(actions.getAnalysisData(ZeroTrustSubject.CONSOLE_KEY + "admin")).thenReturn(analysis(null));

        MockHttpServletRequest consoleRequest = new MockHttpServletRequest("POST", "/contexa/admin/mfa/login");
        ConsoleSession.mark(consoleRequest);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(consoleRequest));

        ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(
                users, null, actions, new SecurityZeroTrustProperties());
        FactorContext context = factorContext("admin", ContexaSignInRealm.adminFlowTypeName());

        MfaDecision decision = evaluator.doEvaluatePolicy(context);

        assertThat(decision.isBlocked()).isFalse();
        assertThat(decision.isChallenged()).isTrue();
        verify(actions).getAnalysisData(ZeroTrustSubject.CONSOLE_KEY + "admin");
    }

    @Test
    @DisplayName("A BLOCK on console::admin itself still blocks the console administrator sign-in")
    void consoleAdminOwnBlockStillBlocksConsoleLogin() {
        UserRepository users = userRepositoryWith("admin");
        ZeroTrustActionRepository actions = mock(ZeroTrustActionRepository.class);
        when(actions.getAnalysisData(ZeroTrustSubject.CONSOLE_KEY + "admin")).thenReturn(analysis(ZeroTrustAction.BLOCK));

        MockHttpServletRequest consoleRequest = new MockHttpServletRequest("POST", "/contexa/admin/mfa/login");
        ConsoleSession.mark(consoleRequest);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(consoleRequest));

        ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(
                users, null, actions, new SecurityZeroTrustProperties());
        FactorContext context = factorContext("admin", ContexaSignInRealm.adminFlowTypeName());

        MfaDecision decision = evaluator.doEvaluatePolicy(context);

        assertThat(decision.isBlocked()).isTrue();
        verify(actions).getAnalysisData(ZeroTrustSubject.CONSOLE_KEY + "admin");
    }

    @Test
    @DisplayName("Outside the console realm, a BLOCK on host user 'admin' still blocks host sign-in")
    void hostUserBlockStillBlocksNonConsoleSignIn() {
        UserRepository users = userRepositoryWith("admin");
        ZeroTrustActionRepository actions = mock(ZeroTrustActionRepository.class);
        when(actions.getAnalysisData("admin")).thenReturn(analysis(ZeroTrustAction.BLOCK));

        RequestContextHolder.setRequestAttributes(
                new ServletRequestAttributes(new MockHttpServletRequest("POST", "/api/auth/login")));

        ZeroTrustPolicyEvaluator evaluator = new ZeroTrustPolicyEvaluator(
                users, null, actions, new SecurityZeroTrustProperties());
        FactorContext context = factorContext("admin", "mfa_app");

        MfaDecision decision = evaluator.doEvaluatePolicy(context);

        assertThat(decision.isBlocked()).isTrue();
        verify(actions).getAnalysisData("admin");
    }

    @Test
    @DisplayName("DefaultMfaPolicyEvaluator also reads console::admin on a console session instead of host 'admin'")
    void defaultMfaPolicyEvaluatorUsesConsoleKeyOnConsoleSession() {
        UserRepository users = userRepositoryWith("admin");
        ZeroTrustActionRepository actions = mock(ZeroTrustActionRepository.class);
        when(actions.getActionFromHash("admin")).thenReturn(ZeroTrustAction.BLOCK);
        when(actions.getActionFromHash(ZeroTrustSubject.CONSOLE_KEY + "admin")).thenReturn(null);

        MockHttpServletRequest consoleRequest = new MockHttpServletRequest("POST", "/contexa/admin/mfa/login");
        ConsoleSession.mark(consoleRequest);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(consoleRequest));

        DefaultMfaPolicyEvaluator evaluator = new DefaultMfaPolicyEvaluator(users, null, actions);
        FactorContext context = factorContext("admin", ContexaSignInRealm.adminFlowTypeName());

        MfaDecision decision = evaluator.doEvaluatePolicy(context);

        assertThat(decision.isBlocked()).isFalse();
        assertThat(decision.isChallenged()).isTrue();
        verify(actions).getActionFromHash(ZeroTrustSubject.CONSOLE_KEY + "admin");
    }

    private static UserRepository userRepositoryWith(String username) {
        UserRepository repo = mock(UserRepository.class);
        Users user = mock(Users.class);
        when(user.getUsername()).thenReturn(username);
        when(user.isMfaEnabled()).thenReturn(true);
        when(user.getRoleNames()).thenReturn(List.of("ROLE_ADMIN"));
        when(repo.findByUsernameWithGroupsRolesAndPermissions(username)).thenReturn(Optional.of(user));
        return repo;
    }

    private static FactorContext factorContext(String username, String flowTypeName) {
        FactorContext context = new FactorContext(
                "mfa-session-1",
                UsernamePasswordAuthenticationToken.authenticated(
                        username, null, List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))),
                MfaState.NONE,
                flowTypeName);
        context.setAttribute(FactorContextAttributes.Policy.AVAILABLE_FACTORS,
                new LinkedHashSet<>(List.of(AuthType.MFA_OTT)));
        return context;
    }

    private static ZeroTrustAnalysisData analysis(ZeroTrustAction action) {
        return new ZeroTrustAnalysisData(
                action != null ? action.name() : null,
                null,
                null,
                null,
                null,
                Instant.now().toString(),
                null,
                null,
                null,
                null,
                null);
    }
}
