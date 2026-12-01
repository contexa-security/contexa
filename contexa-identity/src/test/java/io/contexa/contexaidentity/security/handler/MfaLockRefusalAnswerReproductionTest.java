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
package io.contexa.contexaidentity.security.handler;

import io.contexa.contexacommon.properties.MfaSettings;
import io.contexa.contexacommon.security.LocalCredentialsVerifier;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.statemachine.core.service.AbstractMfaStateMachineService;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.redisson.command.NoSyncedSlavesException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.AuthenticationException;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * D-36 reproduction of the answer, without any harness: the password step succeeded, and the MFA flow could not start
 * because the lock of the flow was refused (here Redisson's replica check, as the rehearsal's server log showed). The
 * exception is built as MfaStateMachineServiceImpl, AbstractMfaStateMachineService.initializeStateMachine,
 * MfaStateMachineIntegrator.initializeStateMachine and MfaFormAuthenticationFilter.successfulAuthentication build it, and
 * it reaches the failure handler Contexa registers by default (IdentitySignInConfiguration).
 * <p>
 * MfaFailureMessageTest says what a failure of the MFA flow tells the person: a general sentence about MFA. A person whose
 * password was right must not be told that the user name or the password was wrong.
 */
class MfaLockRefusalAnswerReproductionTest {

    private static final String REDISSON_REFUSAL = "None of slaves were synced. Try to increase slavesSyncTimeout setting "
            + "or set checkLockSyncedSlaves = false.";

    private final AuthResponseWriter responseWriter = mock(AuthResponseWriter.class);
    private final MfaStateMachineIntegrator stateMachineIntegrator = mock(MfaStateMachineIntegrator.class);
    private final UnifiedAuthenticationFailureHandler handler = new UnifiedAuthenticationFailureHandler(responseWriter,
            stateMachineIntegrator, mock(MfaSessionRepository.class), mock(ZeroTrustActionRepository.class),
            mock(MfaSettings.class), mock(IBlockedUserRecorder.class), mock(CentralAuditFacade.class), null);

    @Test
    @DisplayName("a refused lock after a correct password is not answered as a wrong user name or password")
    void aRefusedLockAfterACorrectPasswordIsNotAnsweredAsAWrongPassword() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mfa/login");
        request.addHeader("Accept", "application/json");
        request.setParameter("username", "admin");
        when(stateMachineIntegrator.loadFactorContextFromRequest(request)).thenReturn(null);

        handler.onAuthenticationFailure(request, new MockHttpServletResponse(), refusedLockAfterTheRightPassword());

        ArgumentCaptor<String> code = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<String> message = ArgumentCaptor.forClass(String.class);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> details = ArgumentCaptor.forClass(Map.class);
        verify(responseWriter).writeErrorResponse(any(), eq(HttpServletResponse.SC_UNAUTHORIZED), code.capture(),
                message.capture(), anyString(), details.capture());
        assertThat(code.getValue()).as("the code of the answer").isNotEqualTo("PRIMARY_AUTH_FAILED");
        assertThat(message.getValue()).as("the sentence the person reads")
                .isNotEqualTo(LocalCredentialsVerifier.SIGN_IN_REFUSED);
    }

    private static AuthenticationException refusedLockAfterTheRightPassword() {
        RuntimeException refusal = new NoSyncedSlavesException(REDISSON_REFUSAL);
        RuntimeException service = new AbstractMfaStateMachineService.MfaStateMachineException(
                "Error during State Machine initialization for mfa-session: " + refusal.getMessage(), refusal);
        RuntimeException integration = new MfaStateMachineIntegrator.StateMachineIntegrationException(
                "State Machine initialization failed", service);
        return new AuthenticationException("State Machine initialization failed", integration) {
        };
    }
}
