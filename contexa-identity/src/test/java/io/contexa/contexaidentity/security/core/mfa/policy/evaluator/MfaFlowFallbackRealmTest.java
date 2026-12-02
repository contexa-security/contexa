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

import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.model.MfaDecision;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The flow a policy reads when the context names no flow of the configuration
 * is the first MFA flow, and the flow of Contexa's administrators, which joins an application's own flows, is that first
 * one for the console's requests only.
 */
@DisplayName("The MFA policy's fallback to the first MFA flow never picks the administrators' flow outside a console request")
class MfaFlowFallbackRealmTest {

    private final AuthenticationFlowConfig form = flow("form_flow");
    private final AuthenticationFlowConfig admin = flow(ContexaSignInRealm.adminFlowTypeName());
    private final Probe probe = new Probe(PlatformConfig.builder().addFlow(form).addFlow(admin).build());

    @AfterEach
    void clear() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    @DisplayName("Outside a console request the fallback for an unnamed flow is not the administrators' flow")
    void outsideTheConsoleTheFallbackIsNotTheAdministratorsFlow() {
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(new MockHttpServletRequest("GET", "/h/reports")));

        assertThat(probe.flowOf("mfa")).isNull();
    }

    @Test
    @DisplayName("On a console request the fallback is the administrators' flow, as before")
    void onTheConsoleTheFallbackIsTheAdministratorsFlow() {
        MockHttpServletRequest console = new MockHttpServletRequest("GET", "/contexa/admin/users");
        ConsoleSession.mark(console);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(console));

        assertThat(probe.flowOf("mfa")).isSameAs(admin);
    }

    @Test
    @DisplayName("A flow named as the administrators' flow is that flow, not a fallback")
    void aFlowNamedIsThatFlow() {
        assertThat(probe.flowOf(ContexaSignInRealm.adminFlowTypeName())).isSameAs(admin);
    }

    private static AuthenticationFlowConfig flow(String typeName) {
        AuthenticationFlowConfig flow = mock(AuthenticationFlowConfig.class);
        when(flow.getTypeName()).thenReturn(typeName);
        return flow;
    }

    /** The lookup every policy evaluator shares, over one configuration of flows. */
    static final class Probe extends AbstractMfaPolicyEvaluator {

        Probe(PlatformConfig config) {
            super(null, context(config));
        }

        private static ApplicationContext context(PlatformConfig config) {
            ApplicationContext context = mock(ApplicationContext.class);
            when(context.getBean(PlatformConfig.class)).thenReturn(config);
            return context;
        }

        AuthenticationFlowConfig flowOf(String flowTypeName) {
            return findMfaFlowConfigFromContext(flowTypeName);
        }

        @Override
        protected MfaDecision doEvaluatePolicy(FactorContext context) {
            return MfaDecision.builder().required(true).build();
        }

        @Override
        public String getName() {
            return "probe";
        }

        @Override
        public int getPriority() {
            return 0;
        }
    }
}
