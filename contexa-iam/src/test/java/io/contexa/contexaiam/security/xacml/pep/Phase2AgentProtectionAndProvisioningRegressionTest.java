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
package io.contexa.contexaiam.security.xacml.pep;

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacore.autonomous.agent.AgentScopeRestriction;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentScopeStore;
import io.contexa.contexacore.autonomous.agent.ReadOnlyAgentScopeNarrower;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.execution.ZeroTrustAccessDeniedException;
import io.contexa.contexacore.autonomous.execution.ZeroTrustExceptionHandler;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.agent.service.AgentProvisioning;
import io.contexa.contexaiam.admin.web.agent.service.OAuth2AgentProvisioning;
import io.contexa.contexaiam.admin.web.auth.service.UserManagementService;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.aop.Pointcut;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.lang.reflect.Method;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Phase 2 regression suite for contexa-iam covering B-01 (@Service EXPORT SCOPE_NARROWED),
 * B-08 (irreversible high-risk async->sync promotion without affecting READ), B-09 (human account protection
 * in OAuth2AgentProvisioning), and B-12 (preparedEvent single-build reuse).
 */
class Phase2AgentProtectionAndProvisioningRegressionTest {

    @AfterEach
    void cleanupContexts() {
        RequestContextHolder.resetRequestAttributes();
        SecurityContextHolder.clearContext();
    }

    static class SampleExportService {
        @Protectable(category = "PLM_DRAWING", actions = "EXPORT", sensitivity = "RESTRICTED", exportSensitive = true)
        public String exportDrawing() {
            return "62.9MB-BINARY";
        }

        @Protectable(category = "PLM_DRAWING", actions = "READ", sensitivity = "RESTRICTED")
        public String viewDrawing() {
            return "METADATA-VIEW";
        }

        @Protectable(category = "ADMIN_OP", privileged = true, sensitivity = "CRITICAL")
        public String privilegedConfigChange() {
            return "PRIVILEGED-OK";
        }
    }

    @Test
    @DisplayName("B-01: @Service @Protectable(actions=EXPORT) is blocked with 403 AGENT_SCOPE_NARROWED under READ narrowing")
    void b01ServiceExportBlockedUnderReadOnlyNarrowing() throws Throwable {
        InMemoryAgentScopeStore scopeStore = new InMemoryAgentScopeStore();
        AgentScopeService scopeService = new AgentScopeService(scopeStore,
                new ReadOnlyAgentScopeNarrower(Duration.ofHours(1), 0.7), null, Clock.systemUTC());
        DelegationStamp delegation = new DelegationStamp("S2020010", "SVC_AGT_EXP01", true,
                "obj-1", "OBJ_READ", "Read drawings", List.of("READ"), List.of("/plm/**"),
                false, false, false, Instant.now().plusSeconds(3600), Map.of("delegationId", "del-1"));
        ZeroTrustSubject subject = ZeroTrustSubject.of("S2020010", delegation, null, null);
        scopeStore.merge(subject.storageKey(), Instant.now(), ignored -> new AgentScopeRestriction(
                subject.storageKey(), null, "S2020010", "SVC_AGT_EXP01",
                Set.of(ActionFamily.READ), "Narrowed after challenge", "corr-1",
                Instant.now().minusSeconds(5), Instant.now().plusSeconds(3600)));

        ProtectableMethodAuthorizationManager authzManager = mock(ProtectableMethodAuthorizationManager.class);
        ProtectableRapidReentryGuard reentryGuard = mock(ProtectableRapidReentryGuard.class);
        when(reentryGuard.tryAcquire(any(), any(), anyString())).thenReturn(true);

        AuthorizationManagerMethodInterceptor interceptor = new AuthorizationManagerMethodInterceptor(
                Pointcut.TRUE, authzManager, reentryGuard);
        SecurityZeroTrustProperties props = new SecurityZeroTrustProperties();
        props.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        interceptor.setSecurityZeroTrustProperties(props);
        interceptor.setAgentScopeService(scopeService);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/plm/drawing/service-download");
        request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, delegation);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        Authentication auth = new UsernamePasswordAuthenticationToken("S2020010", "N/A");
        SecurityContextHolder.getContext().setAuthentication(auth);

        SampleExportService target = new SampleExportService();
        Method exportMethod = SampleExportService.class.getMethod("exportDrawing");
        AtomicBoolean methodExecuted = new AtomicBoolean(false);
        MethodInvocation exportInvocation = mockInvocation(target, exportMethod, () -> {
            methodExecuted.set(true);
            return target.exportDrawing();
        });

        ZeroTrustAccessDeniedException caught = null;
        try {
            interceptor.invoke(exportInvocation);
        } catch (ZeroTrustAccessDeniedException ex) {
            caught = ex;
        }
        assertThat(caught).isNotNull();
        assertThat(methodExecuted.get()).isFalse();
        assertThat(caught.isScopeNarrowed()).isTrue();
        assertThat(caught.getHttpStatus()).isEqualTo(403);
        assertThat(caught.getErrorCode()).isEqualTo("AGENT_SCOPE_NARROWED");
        assertThat(caught.getDeniedOperation()).isEqualTo("EXPORT");
        assertThat(caught.getAllowedOperations()).containsExactly("READ");

        // Exception handler formats identical JSON response as AgentConfirmationGate
        ZeroTrustExceptionHandler handler = new ZeroTrustExceptionHandler();
        ResponseEntity<ZeroTrustExceptionHandler.ZeroTrustErrorResponse> resp = handler.handleZeroTrustDenied(
                caught, request, new MockHttpServletResponse());
        assertThat(resp.getStatusCode().value()).isEqualTo(403);
        assertThat(resp.getBody()).isNotNull();
        assertThat(resp.getBody().getError()).isEqualTo("AGENT_SCOPE_NARROWED");
        assertThat(resp.getBody().getOperation()).isEqualTo("EXPORT");
        assertThat(resp.getBody().getAllowed()).containsExactly("READ");

        // Routine READ method under the same narrowed scope proceeds
        Method viewMethod = SampleExportService.class.getMethod("viewDrawing");
        MethodInvocation viewInvocation = mockInvocation(target, viewMethod, target::viewDrawing);
        assertThat(interceptor.invoke(viewInvocation)).isEqualTo("METADATA-VIEW");

        // Privileged method without explicit actions is also blocked under READ-only narrowing
        Method privilegedMethod = SampleExportService.class.getMethod("privilegedConfigChange");
        AtomicBoolean privilegedRan = new AtomicBoolean(false);
        MethodInvocation privilegedInvocation = mockInvocation(target, privilegedMethod, () -> {
            privilegedRan.set(true);
            return target.privilegedConfigChange();
        });
        assertThatThrownBy(() -> interceptor.invoke(privilegedInvocation))
                .isInstanceOf(ZeroTrustAccessDeniedException.class)
                .satisfies(ex -> {
                    ZeroTrustAccessDeniedException denied = (ZeroTrustAccessDeniedException) ex;
                    assertThat(denied.isScopeNarrowed()).isTrue();
                    assertThat(denied.getDeniedOperation()).isEqualTo("ADMIN");
                });
        assertThat(privilegedRan.get()).isFalse();
    }

    @Test
    @DisplayName("B-08 & B-12: EXPORT/exportSensitive promotes to sync pre-execution block while READ stays async and reuses preparedEvent")
    void b08ExportPromotesToSyncAndB12ReusesPreparedEventOnRead() throws Throwable {
        ProtectableMethodAuthorizationManager authzManager = mock(ProtectableMethodAuthorizationManager.class);
        ProtectableRapidReentryGuard reentryGuard = mock(ProtectableRapidReentryGuard.class);
        SynchronousProtectableDecisionService syncService = mock(SynchronousProtectableDecisionService.class);
        ZeroTrustEventPublisher publisher = mock(ZeroTrustEventPublisher.class);
        when(reentryGuard.tryAcquire(any(), any(), anyString())).thenReturn(true);

        AuthorizationManagerMethodInterceptor interceptor = new AuthorizationManagerMethodInterceptor(
                Pointcut.TRUE, authzManager, reentryGuard);
        SecurityZeroTrustProperties props = new SecurityZeroTrustProperties();
        props.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        assertThat(props.getProtectable().isEscalateHighRiskAsyncToSync()).isTrue();
        interceptor.setSecurityZeroTrustProperties(props);
        interceptor.setSynchronousProtectableDecisionService(syncService);
        interceptor.setZeroTrustEventPublisher(publisher);

        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/plm/drawing/download");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        Authentication auth = new UsernamePasswordAuthenticationToken("S2008005", "N/A");
        SecurityContextHolder.getContext().setAuthentication(auth);

        SampleExportService target = new SampleExportService();
        Method exportMethod = SampleExportService.class.getMethod("exportDrawing");
        AtomicBoolean exportRan = new AtomicBoolean(false);
        MethodInvocation exportInvocation = mockInvocation(target, exportMethod, () -> {
            exportRan.set(true);
            return target.exportDrawing();
        });
        when(syncService.analyze(exportInvocation, auth, true)).thenReturn(
                new SynchronousProtectableDecisionService.SyncDecisionResult(
                        null, "ctx", ZeroTrustAction.CHALLENGE, null, null));

        assertThatThrownBy(() -> interceptor.invoke(exportInvocation))
                .isInstanceOf(ZeroTrustAccessDeniedException.class)
                .satisfies(ex -> assertThat(((ZeroTrustAccessDeniedException) ex).getAction()).isEqualTo("CHALLENGE"));
        assertThat(exportRan.get()).isFalse();
        verify(syncService).analyze(exportInvocation, auth, true);

        // Rapid re-entry on promoted high-risk sync=false method MUST block instead of bypassing analysis
        when(reentryGuard.tryAcquire(any(), eq(exportInvocation), anyString())).thenReturn(false);
        assertThatThrownBy(() -> interceptor.invoke(exportInvocation))
                .isInstanceOf(ZeroTrustAccessDeniedException.class);
        assertThat(exportRan.get()).isFalse();
        when(reentryGuard.tryAcquire(any(), any(), anyString())).thenReturn(true);

        // Routine RESTRICTED READ stays async and reuses preparedEvent (single build, no duplicate build)
        Method viewMethod = SampleExportService.class.getMethod("viewDrawing");
        MethodInvocation viewInvocation = mockInvocation(target, viewMethod, target::viewDrawing);
        ZeroTrustSpringEvent prepared = ZeroTrustSpringEvent.builder()
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType(ZeroTrustSpringEvent.TYPE_AUTHORIZATION_METHOD)
                .userId("S2008005")
                .resource("/plm/drawing/view")
                .build();
        when(syncService.asyncGateWithEvent(viewInvocation, auth)).thenReturn(
                new SynchronousProtectableDecisionService.AsyncGateResult(
                        SynchronousProtectableDecisionService.AsyncProtectableGate.PROCEED, prepared));

        assertThat(interceptor.invoke(viewInvocation)).isEqualTo("METADATA-VIEW");
        verify(syncService, never()).analyze(viewInvocation, auth);
        verify(publisher).publishPreparedMethodAuthorization(
                eq(prepared), eq(true), isNull(), eq(ZeroTrustEventPublisher.METHOD_COMPLETED), isNull());
        verify(publisher, never()).publishMethodAuthorization(any(), any(), anyBoolean(), any(), any(), any());
    }

    @Test
    @DisplayName("B-09: OAuth2AgentProvisioning refuses agentId colliding with human user and never disables/deletes human accounts")
    void b09ProvisioningProtectsHumanAccountsWithSameUsername() {
        InMemoryAgentRegistry registry = new InMemoryAgentRegistry();
        InMemoryRegisteredClientRepository clients = new InMemoryRegisteredClientRepository(
                RegisteredClient.withId("portal").clientId("portal")
                        .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS).build());
        JdbcOperations jdbc = mock(JdbcOperations.class);
        UserManagementService users = mock(UserManagementService.class);
        UserRepository userRepository = mock(UserRepository.class);
        GroupRepository groups = mock(GroupRepository.class);
        CentralAuditFacade audit = mock(CentralAuditFacade.class);

        Users sponsor = Users.builder().id(1L).username("carol").email("carol@company.com").enabled(true).build();
        Users humanAlice = Users.builder().id(99L).username("alice").email("alice@company.com").enabled(true).build();
        when(userRepository.findByUsername("carol")).thenReturn(Optional.of(sponsor));
        when(userRepository.findByUsername("alice")).thenReturn(Optional.of(humanAlice));

        OAuth2AgentProvisioning provisioning = new OAuth2AgentProvisioning(
                registry, clients, new BCryptPasswordEncoder(4), jdbc, users, userRepository, groups, audit,
                Duration.ofMinutes(30));

        // Even with account=false, registering an agentId matching an existing human account is refused
        assertThatThrownBy(() -> provisioning.register(new AgentProvisioning.Registration(
                null, "alice", "Alice Agent", null, "carol", "alice-agent-client", List.of("sc.engineer"),
                true, true, Duration.ofMinutes(15), false, List.of()), "admin"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("account named alice");

        // Even if a pre-existing legacy registration somehow shares a human username, deregister/remove must not touch human account
        when(userRepository.findByUsername("bob-shared")).thenReturn(Optional.empty());
        provisioning.register(new AgentProvisioning.Registration(
                null, "bob-shared", "Bob Agent", null, "carol", "bob-shared-client", List.of("sc.engineer"),
                true, true, Duration.ofMinutes(15), false, List.of()), "admin");

        Users humanBob = Users.builder().id(100L).username("bob-shared").email("bob@company.com").enabled(true).build();
        when(userRepository.findByUsername("bob-shared")).thenReturn(Optional.of(humanBob));

        provisioning.deregister(null, "bob-shared", "decommission", "admin");
        assertThat(humanBob.isEnabled()).isTrue();
        verify(userRepository, never()).save(humanBob);

        when(jdbc.update(eq("delete from ctxa_oauth2_registered_client where client_id = ?"), anyString())).thenReturn(1);
        provisioning.remove(null, "bob-shared", "admin");
        verify(users, never()).deleteUser(100L);
    }

    private static MethodInvocation mockInvocation(Object target, Method method, InvocationBody body) throws Throwable {
        MethodInvocation invocation = mock(MethodInvocation.class);
        when(invocation.getThis()).thenReturn(target);
        when(invocation.getMethod()).thenReturn(method);
        when(invocation.getArguments()).thenReturn(new Object[0]);
        when(invocation.proceed()).thenAnswer(inv -> body.run());
        return invocation;
    }

    @FunctionalInterface
    private interface InvocationBody {
        Object run() throws Throwable;
    }
}
