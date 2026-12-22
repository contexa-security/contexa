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
package io.contexa.contexaidentity.security.core.bootstrap.customizer;

import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class PasskeyStepUserSessionStrategyTest {

    private final MfaStateMachineIntegrator flows = mock(MfaStateMachineIntegrator.class);
    private final SessionAuthenticationStrategy delegate = mock(SessionAuthenticationStrategy.class);
    private final PasskeyStepUserSessionStrategy strategy = new PasskeyStepUserSessionStrategy(flows, delegate);
    private final MockHttpServletRequest request = new MockHttpServletRequest("POST", "/login/mfa-webauthn");
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    private static Authentication passkeyOf(String name) {
        return UsernamePasswordAuthenticationToken.authenticated(name, null, List.of());
    }

    private void stepOf(String username) {
        FactorContext step = mock(FactorContext.class);
        when(step.getUsername()).thenReturn(username);
        when(flows.loadFactorContextFromRequest(request)).thenReturn(step);
    }

    @Test
    @DisplayName("The passkey of the person of the MFA step goes on to the strategy of the chain")
    void thePasskeyOfTheStepsUserPasses() {
        stepOf("alice");
        Authentication authentication = passkeyOf("alice");

        strategy.onAuthentication(authentication, request, response);

        verify(delegate).onAuthentication(authentication, request, response);
    }

    @Test
    @DisplayName("A passkey of another account is refused before anything keeps the sign-in")
    void thePasskeyOfAnotherAccountIsRefused() {
        stepOf("alice");

        assertThatThrownBy(() -> strategy.onAuthentication(passkeyOf("bob"), request, response))
                .isInstanceOf(BadCredentialsException.class);
        verifyNoInteractions(delegate);
    }

    @Test
    @DisplayName("A passkey without an MFA step is refused: an MFA flow takes no passkey alone")
    void aPasskeyWithoutAStepIsRefused() {
        assertThatThrownBy(() -> strategy.onAuthentication(passkeyOf("alice"), request, response))
                .isInstanceOf(BadCredentialsException.class);
        verifyNoInteractions(delegate);
    }
}
