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
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;
import org.springframework.security.web.authentication.session.SessionAuthenticationStrategy;
import org.springframework.util.Assert;

import java.util.Objects;

/**
 * Keeps the passkey step of an MFA flow to the person of that flow, as a mail code is kept to the user it was made for. A
 * passkey names its own account, and Spring Security's passkey filter saves that sign-in before the success handler of the
 * step runs: a passkey of another account refused only there would already have replaced the sign-in of the session. The
 * filter asks its session strategy ahead of the save, so the refusal stands here and counts as a failed factor.
 */
@Slf4j
final class PasskeyStepUserSessionStrategy implements SessionAuthenticationStrategy {

    private final MfaStateMachineIntegrator flows;
    private final SessionAuthenticationStrategy delegate;

    PasskeyStepUserSessionStrategy(MfaStateMachineIntegrator flows, SessionAuthenticationStrategy delegate) {
        Assert.notNull(flows, "flows cannot be null");
        Assert.notNull(delegate, "delegate cannot be null");
        this.flows = flows;
        this.delegate = delegate;
    }

    @Override
    public void onAuthentication(Authentication authentication, HttpServletRequest request,
                                 HttpServletResponse response) throws SessionAuthenticationException {
        FactorContext step = flows.loadFactorContextFromRequest(request);
        if (step == null || !Objects.equals(step.getUsername(), authentication.getName())) {
            log.warn("Passkey of '{}' refused: the MFA step is {}", authentication.getName(),
                    step == null ? "absent" : "of '" + step.getUsername() + "'");
            throw new BadCredentialsException("The passkey does not belong to the user of this sign-in");
        }
        delegate.onAuthentication(authentication, request, response);
    }
}
