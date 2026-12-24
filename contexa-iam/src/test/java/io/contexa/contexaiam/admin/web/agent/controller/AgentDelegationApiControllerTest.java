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
package io.contexa.contexaiam.admin.web.agent.controller;

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.resolver.TokenDelegationStampResolver;
import io.contexa.contexacore.autonomous.agent.AgentDelegation;
import io.contexa.contexacore.autonomous.agent.AgentDelegationRequest;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationRequest;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.agent.InMemoryDelegationRegistry;
import io.contexa.contexacore.autonomous.agent.RegistryAgentClientDirectory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.agent.controller.AgentDelegationViews.DelegationBody;
import io.contexa.contexaiam.admin.web.agent.controller.AgentDelegationViews.DelegationView;
import io.contexa.contexaiam.admin.web.agent.controller.AgentDelegationViews.RevokeBody;
import io.contexa.contexaiam.admin.web.agent.service.AgentDelegationService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * A person records, lists and revokes their own delegations; an administrator or an integration
 * records them for people as their records state them; an agent never records one; every change is audited.
 */
class AgentDelegationApiControllerTest {

    private static final Instant NOW = Instant.parse("2026-10-23T05:00:00Z");

    private final InMemoryDelegationRegistry registry = new InMemoryDelegationRegistry(Duration.ofDays(30),
            Clock.fixed(NOW, ZoneOffset.UTC));
    private final CentralAuditFacade audit = mock(CentralAuditFacade.class);
    private final AgentDelegationService service = new AgentDelegationService(registry,
            (tenantId, client) -> "agent-self".equals(client) ? Optional.of("agent-self") : Optional.empty(), audit);
    private final AgentDelegationApiController api = new AgentDelegationApiController(service,
            Clock.fixed(NOW, ZoneOffset.UTC));
    private final AgentDelegationAdminApiController admin = new AgentDelegationAdminApiController(service,
            Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    @DisplayName("An agent signed in with its own account is an agent in a tenant's request too")
    void anAgentSignedInWithItsOwnAccountIsAnAgentInATenantsRequestToo() {
        InMemoryAgentRegistry agents = new InMemoryAgentRegistry();
        agents.register(new AgentRegistrationRequest(null, "solo-bot", null, null, "solo-client", "carol", true));
        AgentDelegationService tenantAware = new AgentDelegationService(registry,
                new RegistryAgentClientDirectory(agents), audit);

        assertThat(tenantAware.agentCaller(person("solo-bot"), "tenant-a")).isTrue();
        assertThat(tenantAware.agentCaller(person("alice"), "tenant-a")).isFalse();
    }

    @Test
    @DisplayName("A person records, lists and revokes their own delegation")
    void aPersonRecordsListsAndRevokesTheirOwnDelegation() {
        Authentication alice = person("alice");

        ResponseEntity<?> recorded = api.record(body("someone-else", "agent-7"), alice, new MockHttpServletRequest());

        assertThat(recorded.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        DelegationView view = (DelegationView) recorded.getBody();
        // The delegator and the writer are the signed-in person, whatever the body says.
        assertThat(view.delegatorId()).isEqualTo("alice");
        assertThat(view.recordedBy()).isEqualTo("alice");
        assertThat(view.state()).isEqualTo("VALID");
        assertThat(view.allowedOperations()).containsExactly("READ");
        assertThat((List<?>) api.own(alice, new MockHttpServletRequest()).getBody()).hasSize(1);
        assertThat(api.revoke(view.delegationId(), new RevokeBody("done"), person("bob"),
                new MockHttpServletRequest()).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);

        ResponseEntity<?> revoked = api.revoke(view.delegationId(), new RevokeBody("done"), alice,
                new MockHttpServletRequest());

        assertThat(((DelegationView) revoked.getBody()).state()).isEqualTo("REVOKED");
        ArgumentCaptor<AuditRecord> records = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit, times(2)).recordAsync(records.capture());
        assertThat(records.getAllValues()).extracting(AuditRecord::getEventCategory).containsExactly(
                AuditEventCategory.AGENT_DELEGATION_RECORDED, AuditEventCategory.AGENT_DELEGATION_REVOKED);
        assertThat(records.getAllValues().get(0).getPrincipalName()).isEqualTo("alice");
        assertThat(records.getAllValues().get(0).getResourceIdentifier()).isEqualTo("agent-7");
    }

    @Test
    @DisplayName("An agent cannot record or revoke a delegation")
    void anAgentCannotRecordOrRevokeADelegation() {
        Authentication actingForAPerson = jwt("alice", Map.of("act", Map.of("sub", "agent-client"),
                "client_id", "agent-client"));
        Authentication ownToken = jwt("agent-client", Map.of("client_id", "agent-client"));
        Authentication ownAccount = person("agent-self");

        for (Authentication agent : List.of(actingForAPerson, ownToken, ownAccount)) {
            assertThat(api.record(body(null, "agent-7"), agent, new MockHttpServletRequest()).getStatusCode())
                    .isEqualTo(HttpStatus.FORBIDDEN);
        }
        assertThat(registry.list(null, null, null, 10)).isEmpty();
        verify(audit, never()).recordAsync(any());
        // A person's token issued to an ordinary client may record.
        assertThat(api.record(body(null, "agent-7"), jwt("alice", Map.of("client_id", "portal")),
                new MockHttpServletRequest()).getStatusCode()).isEqualTo(HttpStatus.CREATED);
    }

    /**
     * A token in the person's name that an agent holds, read as the bridge reads it: an exchange without an actor token
     * leaves only the client it was issued to, another authorization server may name the agent in a claim of its own.
     * The agent writes, reads and revokes nothing in the person's name, as the confirmation pages refuse it.
     */
    @Test
    @DisplayName("An agent holding a token in the person's name touches no delegation of the person")
    void anAgentHoldingATokenInThePersonsNameTouchesNoDelegationOfThePerson() {
        AgentDelegation alices = registry.record(new AgentDelegationRequest(null, "alice", "agent-7", null, "REPORTING",
                "Weekly HX-310 report", List.of("READ"), List.of("HX-310"), false, null, null, NOW.minusSeconds(60),
                NOW.plusSeconds(3600), "alice", null));
        List<Authentication> tokens = List.of(
                jwt("alice", Map.of("client_id", "report-bot-client")),
                jwt("alice", Map.of("azp", "report-bot-client")),
                jwt("alice", Map.of("agent_id", "report-bot")),
                jwt("alice", Map.of("execution_mode", "DELEGATED_AGENT", "client_id", "report-bot-client")));

        for (Authentication agent : tokens) {
            MockHttpServletRequest fromAgent = stamped(agent);
            assertThat(fromAgent.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).as("the bridge reads an agent")
                    .isNotNull();

            assertThat(api.record(body(null, "report-bot"), agent, fromAgent).getStatusCode())
                    .isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(api.own(agent, fromAgent).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(api.revoke(alices.delegationId(), new RevokeBody("taken back"), agent, fromAgent)
                    .getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        }

        assertThat(registry.list(null, "alice", null, 10)).extracting(AgentDelegation::agentId)
                .containsExactly("agent-7");
        assertThat(registry.find(alices.delegationId()).orElseThrow().revokedAt()).isNull();
        verify(audit, never()).recordAsync(any());
        // The person's token through an ordinary client names no agent, and records as before.
        Authentication portal = jwt("alice", Map.of("client_id", "portal"));
        assertThat(api.record(body(null, "report-bot"), portal, stamped(portal)).getStatusCode())
                .isEqualTo(HttpStatus.CREATED);
    }

    @Test
    @DisplayName("An incomplete delegation is refused")
    void anIncompleteDelegationIsRefused() {
        DelegationBody noEnd = new DelegationBody(null, null, "agent-7", null, null, null, null, null, null, null,
                null, null, null, null, null);

        assertThat(api.record(noEnd, person("alice"), new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(api.record(null, person("alice"), new MockHttpServletRequest()).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    @Test
    @DisplayName("An administrator records for a person as the records state it and revokes with a reason")
    @SuppressWarnings("unchecked")
    void anAdministratorRecordsForAPersonAsTheRecordsStateItAndRevokesWithAReason() {
        DelegationBody imported = new DelegationBody("t-1", "alice", "agent-7", "OBJ-1", "REPORTING",
                "Weekly report", List.of("READ"), List.of("HX-310"), false, null, null, NOW.minusSeconds(3600),
                NOW.plusSeconds(3600), "hr-system", NOW.minusSeconds(7200));

        DelegationView view = (DelegationView) admin.record(imported, person("admin-1"),
                new MockHttpServletRequest()).getBody();

        assertThat(view.delegatorId()).isEqualTo("alice");
        assertThat(view.recordedBy()).isEqualTo("hr-system");
        assertThat(view.recordedAt()).isEqualTo(NOW.minusSeconds(7200));
        assertThat((List<DelegationView>) admin.list("t-1", null, "agent-7", 50, new MockHttpServletRequest())
                .getBody()).extracting(DelegationView::delegationId).containsExactly(view.delegationId());
        assertThat(admin.revoke(view.delegationId(), new RevokeBody(" "), person("admin-1"),
                new MockHttpServletRequest()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(((DelegationView) admin.revoke(view.delegationId(), new RevokeBody("hijacked"),
                person("admin-1"), new MockHttpServletRequest()).getBody()).revokedBy()).isEqualTo("admin-1");
    }

    /** A delegation states its quantity limits in the body, and the view returns them. */
    @Test
    @DisplayName("A delegation body may state quantity limits and the view returns them")
    void aDelegationBodyMayStateQuantityLimitsAndTheViewReturnsThem() {
        DelegationBody limited = new DelegationBody("t-1", "alice", "agent-7", "OBJ-1", "REPORTING", "Weekly report",
                List.of("READ", "EXPORT"), List.of("HX-310"), false, null, null, NOW.minusSeconds(3600),
                NOW.plusSeconds(3600), "hr-system", NOW.minusSeconds(7200), 40, 1200);

        DelegationView view = (DelegationView) admin.record(limited, person("admin-1"),
                new MockHttpServletRequest()).getBody();

        assertThat(view.maxItemsPerRequest()).isEqualTo(40);
        assertThat(view.maxItemsTotal()).isEqualTo(1200);
        // A limit below one is refused like any other incomplete delegation.
        assertThat(admin.record(new DelegationBody("t-1", "alice", "agent-8", null, "REPORTING", null, List.of("READ"),
                List.of("HX-310"), false, null, null, NOW.minusSeconds(60), NOW.plusSeconds(3600), null, null, 0, null),
                person("admin-1"), new MockHttpServletRequest()).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
    }

    /**
     * An agent holding an administrator's token in the administrator's name, read as the bridge reads it. A delegation
     * is a person's word, so the admin API writes and takes back none for it, as the person's API refuses it.
     */
    @Test
    @DisplayName("An agent holding an administrator's token records and revokes no delegation")
    void anAgentHoldingAnAdministratorsTokenRecordsAndRevokesNoDelegation() {
        AgentDelegation alices = alicesDelegation();

        for (Authentication agent : adminTokensAnAgentHolds()) {
            MockHttpServletRequest fromAgent = stamped(agent);
            assertThat(fromAgent.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP)).as("the bridge reads an agent")
                    .isNotNull();

            assertThat(admin.record(body("alice", "report-bot"), agent, fromAgent).getStatusCode())
                    .isEqualTo(HttpStatus.FORBIDDEN);
            assertThat(admin.revoke(alices.delegationId(), new RevokeBody("taken back"), agent, fromAgent)
                    .getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);
        }

        assertThat(registry.list(null, "alice", null, 10)).extracting(AgentDelegation::agentId)
                .containsExactly("agent-7");
        assertThat(registry.find(alices.delegationId()).orElseThrow().revokedAt()).isNull();
        verify(audit, never()).recordAsync(any());
        // The administrator's token through an ordinary client names no agent, and works as before.
        Authentication portal = jwt("admin-1", Map.of("client_id", "portal"));
        assertThat(admin.record(body("alice", "report-bot"), portal, stamped(portal)).getStatusCode())
                .isEqualTo(HttpStatus.CREATED);
        assertThat(admin.revoke(alices.delegationId(), new RevokeBody("taken back"), portal, stamped(portal))
                .getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    /** What the person's API keeps from an agent, one person's delegations, the admin API keeps too, everyone's. */
    @Test
    @DisplayName("An agent holding an administrator's token reads no delegation")
    void anAgentHoldingAnAdministratorsTokenReadsNoDelegation() {
        alicesDelegation();

        for (Authentication agent : adminTokensAnAgentHolds()) {
            assertThat(admin.list(null, null, null, 50, stamped(agent)).getStatusCode())
                    .isEqualTo(HttpStatus.FORBIDDEN);
        }

        Authentication portal = jwt("admin-1", Map.of("client_id", "portal"));
        assertThat(admin.list(null, null, null, 50, stamped(portal)).getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    @DisplayName("The person's API needs a sign-in and the admin API an administrator")
    void thePersonsApiNeedsASignInAndTheAdminApiAnAdministrator() {
        assertThat(AgentDelegationApiController.class.getAnnotation(PreAuthorize.class).value())
                .isEqualTo("isAuthenticated()");
        assertThat(AgentDelegationAdminApiController.class.getAnnotation(PreAuthorize.class).value())
                .isEqualTo("hasAuthority('ROLE_ADMIN')");
    }

    private AgentDelegation alicesDelegation() {
        return registry.record(new AgentDelegationRequest(null, "alice", "agent-7", null, "REPORTING",
                "Weekly HX-310 report", List.of("READ"), List.of("HX-310"), false, null, null, NOW.minusSeconds(60),
                NOW.plusSeconds(3600), "alice", null));
    }

    private static List<Authentication> adminTokensAnAgentHolds() {
        return List.of(
                jwt("admin-1", Map.of("client_id", "report-bot-client")),
                jwt("admin-1", Map.of("azp", "report-bot-client")),
                jwt("admin-1", Map.of("agent_id", "report-bot")),
                jwt("admin-1", Map.of("execution_mode", "DELEGATED_AGENT", "client_id", "report-bot-client")),
                jwt("admin-1", Map.of("act", Map.of("sub", "report-bot-client"), "client_id", "report-bot-client")));
    }

    private static DelegationBody body(String delegator, String agent) {
        return new DelegationBody("ignored-tenant", delegator, agent, null, "REPORTING", "Weekly HX-310 report",
                List.of("read"), List.of("HX-310"), false, null, null, NOW.minusSeconds(60), NOW.plusSeconds(3600),
                "forged-writer", NOW.minus(Duration.ofDays(400)));
    }

    /** The request as the bridge leaves it, with the delegation stamp the token's claims give. */
    private static MockHttpServletRequest stamped(Authentication token) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        SecurityContextHolder.getContext().setAuthentication(token);
        try {
            new TokenDelegationStampResolver((tenantId, client) -> "report-bot-client".equals(client)
                    ? Optional.of("report-bot") : Optional.empty())
                    .resolve(request, null, new BridgeProperties())
                    .ifPresent(stamp -> request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, stamp));
        } finally {
            SecurityContextHolder.clearContext();
        }
        return request;
    }

    private static Authentication person(String name) {
        return new UsernamePasswordAuthenticationToken(name, null, List.of());
    }

    private static Authentication jwt(String subject, Map<String, Object> claims) {
        Jwt.Builder builder = Jwt.withTokenValue("token").header("alg", "none").subject(subject)
                .issuedAt(NOW.minusSeconds(60)).expiresAt(NOW.plusSeconds(600));
        claims.forEach(builder::claim);
        return new JwtAuthenticationToken(builder.build(), List.of(), subject);
    }
}
