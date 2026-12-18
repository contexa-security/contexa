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
package io.contexa.contexaiam.agent.web;

import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentConfirmationStore;
import io.contexa.contexacore.autonomous.agent.SignedAgentConfirmationAuthorizer;

import org.junit.jupiter.api.Test;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;

import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AgentRedteamV5ConfirmationRegressionTest {

    private final InMemoryAgentConfirmationStore store = new InMemoryAgentConfirmationStore();
    private final AgentConfirmationService service = new AgentConfirmationService(store,
            new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(Map.of("k1", Base64.getEncoder()
                    .encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1")),
            null, null, null, Duration.ofMinutes(15), null);

    @Test
    void crossTenantSameNamedPersonCannotViewApproveRejectOrReportConfirmation() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        AgentConfirmationController pages = new AgentConfirmationController(service, messages);

        ZeroTrustSubject tenantAAgent = new ZeroTrustSubject("tenant-a", "alice",
                SubjectKind.DELEGATED_AGENT, "report-agent", "dlg-a");
        AgentConfirmation created = service.request(new AgentConfirmationService.ConfirmationRequest(
                tenantAAgent, "hash-a", "POST", "/api/exports", AgentConfirmation.DECISION_CHALLENGE,
                "reason", "req-a", null)).orElseThrow();

        MockHttpServletRequest tenantBReq = personReq("alice", "tenant-b");
        TestingAuthenticationToken auth = new TestingAuthenticationToken("alice", "n/a",
                AuthorityUtils.createAuthorityList("ROLE_USER"));

        assertThatThrownBy(() -> pages.confirmation(created.confirmationId(), auth, tenantBReq, new ExtendedModelMap()))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> pages.approve(created.confirmationId(), "ok", auth, tenantBReq, new RedirectAttributesModelMap()))
                .isInstanceOf(ResponseStatusException.class);
        assertThatThrownBy(() -> pages.report(created.confirmationId(), "bad", auth, tenantBReq, new RedirectAttributesModelMap()))
                .isInstanceOf(ResponseStatusException.class);

        // API status lookup must also reject cross-tenant same-named agent
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        MockHttpServletRequest tenantBAgentReq = personReq("alice", "tenant-b");
        tenantBAgentReq.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp(
                "alice", "report-agent", true, null, null, null, List.of(), List.of(), null, null, null, null, Map.of()));
        ResponseEntity<?> apiStatus = api.status(created.confirmationId(), auth, tenantBAgentReq);
        assertThat(apiStatus.getStatusCode().value()).isEqualTo(404);
    }

    @Test
    void apiAskReturns429BusyInsteadOf500WhenCallGuardStoreThrows() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        AgentCallGuard broken = mock(AgentCallGuard.class);
        when(broken.admit(any(), any())).thenThrow(new RuntimeException("redis down"));
        api.setCallGuard(broken);

        MockHttpServletRequest req = personReq("alice", "tenant-a");
        req.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp(
                "alice", "report-agent", true, null, null, null, List.of(), List.of(), null, null, null, null, Map.of()));
        TestingAuthenticationToken auth = new TestingAuthenticationToken("alice", "n/a",
                AuthorityUtils.createAuthorityList("ROLE_USER"));
        ResponseEntity<?> resp = api.ask(new ConfirmationAsk("POST", "/api/exports", null, "why"), auth, req);
        assertThat(resp.getStatusCode().value()).isEqualTo(429);
    }

    private static MockHttpServletRequest personReq(String user, String tenantId) {
        MockHttpServletRequest req = new MockHttpServletRequest();
        req.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, new AuthenticationStamp(
                user, null, null, true, null, null, null, null, null, null, List.of(),
                Map.of("tenantId", tenantId)));
        return req;
    }
}
