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
package io.contexa.contexaiam.security.xacml.pap.service;

import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictException;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.analysis.UnprotectedTargetFinder;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.TransactionManager;
import org.springframework.transaction.annotation.AnnotationTransactionAttributeSource;
import org.springframework.transaction.event.TransactionalEventListenerFactory;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.AbstractPlatformTransactionManager;
import org.springframework.transaction.support.DefaultTransactionStatus;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PolicySynchronizationServiceTest {

    private final PolicyRepository policyRepository = mock(PolicyRepository.class);
    private final RoleRepository roleRepository = mock(RoleRepository.class);
    private final PolicyService policyService = mock(PolicyService.class);

    @Test
    @DisplayName("the policy of a role is made after the role's transaction commits, from what it committed")
    void thePolicyIsMadeAfterTheRolesTransactionCommits() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));

        try (AnnotationConfigApplicationContext context = context()) {
            new TransactionTemplate(new InMemoryTransactions()).executeWithoutResult(status -> {
                context.publishEvent(new RolePermissionsChangedEvent(7L));
                verify(roleRepository, never()).findByIdWithPermissionsAndResources(anyLong());
            });

            verify(roleRepository).findByIdWithPermissionsAndResources(7L);
            verify(policyService).createPolicy(any(PolicyDto.class));
        }
    }

    @Test
    @DisplayName("a role whose transaction rolls back makes no policy")
    void aRoleWhoseTransactionRollsBackMakesNoPolicy() {
        try (AnnotationConfigApplicationContext context = context()) {
            new TransactionTemplate(new InMemoryTransactions()).executeWithoutResult(status -> {
                context.publishEvent(new RolePermissionsChangedEvent(7L));
                status.setRollbackOnly();
            });

            verify(roleRepository, never()).findByIdWithPermissionsAndResources(anyLong());
            verify(policyService, never()).createPolicy(any(PolicyDto.class));
        }
    }

    @Test
    @DisplayName("a role and a permission named to end their literal are each asked for as one name, by the authority they give")
    void namesThatWouldEndTheirLiteralAreAskedForAsTheyAre() {
        String name = AuthorityProbe.ALWAYS_TRUE_NAME;
        String given = RoleAuthority.authorityOf(name);
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role(name, name, true)));

        new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        ArgumentCaptor<PolicyDto> captor = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policyService).createPolicy(captor.capture());
        String expression = captor.getValue().getRules().get(0).getConditions().get(0).getExpression();

        AuthorityProbe.Outcome nobody = AuthorityProbe.evaluate(expression, "R&D", "Ops");
        assertThat(nobody.granted()).isFalse();
        assertThat(nobody.asked()).containsExactly(given);
        String permission = PermissionAuthority.authorityOf(name);
        AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, given, permission);
        assertThat(holder.granted()).isTrue();
        assertThat(holder.asked()).containsExactly(given, permission);
    }

    @Test
    @DisplayName("a role that does not start with ROLE_ is asked for as the authority it gives its users")
    void aRoleWithoutThePrefixIsAskedForAsTheAuthorityItGives() {
        for (String roleName : List.of("O'Neil", "sales", "R&D")) {
            clearInvocations(policyService);
            when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
            Role role = role(roleName, "READ", true);
            when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role));
            String given = new RoleAuthority(role).getAuthority();

            new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                    .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

            ArgumentCaptor<PolicyDto> captor = ArgumentCaptor.forClass(PolicyDto.class);
            verify(policyService).createPolicy(captor.capture());
            String expression = captor.getValue().getRules().get(0).getConditions().get(0).getExpression();
            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, given, "READ");
            assertThat(holder.granted()).as("a user who holds " + given).isTrue();
            assertThat(holder.asked()).containsExactly(given, "READ");
            assertThat(AuthorityProbe.evaluate(expression, "ROLE_OTHER", "READ").granted()).isFalse();
        }
    }

    @Test
    @DisplayName("The automatic policy names the role, not its description in another language")
    void theDescriptionNamesTheRoleNotItsDescription() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        Role role = role("ROLE_USER", "READ", true);
        role.setRoleDesc("일반 사용자 역할");
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role));

        new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        ArgumentCaptor<PolicyDto> captor = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policyService).createPolicy(captor.capture());
        assertThat(captor.getValue().getName()).isEqualTo("AUTO_POLICY_FOR_ROLE_USER");
        assertThat(captor.getValue().getDescription()).isEqualTo("Auto-synchronized policy for role 'ROLE_USER'");
        assertThat(captor.getValue().getRules().get(0).getDescription()).isEqualTo("Auto-sync rule for ROLE_USER");
    }

    @Test
    @DisplayName("a role that starts with ROLE_ is asked for by its name, as before")
    void aRoleWithThePrefixIsAskedForByItsName() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));

        new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        ArgumentCaptor<PolicyDto> captor = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policyService).createPolicy(captor.capture());
        assertThat(captor.getValue().getRules().get(0).getConditions().get(0).getExpression())
                .isEqualTo("hasAuthority('ROLE_SALES') and (hasAuthority('READ'))");
    }

    @Test
    @DisplayName("a permission is asked for by the authority it gives its holders, not by a name in lower case")
    void aPermissionIsAskedForByTheAuthorityItGives() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        Role role = role("ROLE_SALES", "read_orders", true);
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role));
        String given = new PermissionAuthority(role.getRolePermissions().iterator().next().getPermission()).getAuthority();

        service().handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        ArgumentCaptor<PolicyDto> captor = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policyService).createPolicy(captor.capture());
        String expression = captor.getValue().getRules().get(0).getConditions().get(0).getExpression();
        assertThat(AuthorityProbe.evaluate(expression, "ROLE_SALES", given).granted()).as(expression).isTrue();
        assertThat(AuthorityProbe.evaluate(expression, "ROLE_SALES").granted()).isFalse();
    }

    @Test
    @DisplayName("a role whose permissions guard no resource has no policy to make, and that is not an error")
    void aRoleWithoutAResourceMakesNoPolicyAndRaisesNothing() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", false)));
        // a policy needs a target: the policy service refuses to make one without it
        doThrow(new IllegalArgumentException("a policy needs at least one target"))
                .when(policyService).createPolicy(any(PolicyDto.class));

        assertThatCode(() -> new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L))).doesNotThrowAnyException();

        verify(policyService, never()).createPolicy(any(PolicyDto.class));
        verify(policyService, never()).updatePolicy(any(PolicyDto.class));
    }

    @Test
    @DisplayName("A role that loses the last permission guarding a resource has its automatic policy deleted")
    void aRoleThatLosesItsLastResourceHasItsPolicyDeleted() {
        Policy existing = Policy.builder().id(41L).name("AUTO_POLICY_FOR_ROLE_SALES").build();
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_SALES")).thenReturn(Optional.of(existing));
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", false)));

        new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        verify(policyService).deleteAutomaticPolicy(eq(41L), anyString());
        verify(policyService, never()).deletePolicy(any(), any());
        verify(policyService, never()).updatePolicy(any(PolicyDto.class));
        verify(policyService, never()).createPolicy(any(PolicyDto.class));
    }

    @Test
    @DisplayName("The resources the automatic policy targets are connected to a policy, as the policy center does")
    void theTargetedResourcesAreConnectedToAPolicy() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        Role role = role("ROLE_SALES", "READ", true);
        ManagedResource resource = role.getRolePermissions().iterator().next().getPermission().getManagedResource();
        resource.setStatus(ManagedResource.Status.PERMISSION_CREATED);
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role));
        ManagedResourceRepository resources = mock(ManagedResourceRepository.class);
        PolicySynchronizationService service = new PolicySynchronizationService(policyRepository, roleRepository,
                policyService);
        service.setManagedResourceRepository(resources);

        service.handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.POLICY_CONNECTED);
        verify(resources).save(resource);

        // once connected, the next synchronization leaves it as it is
        clearInvocations(resources);
        service.handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));
        verify(resources, never()).save(any(ManagedResource.class));
    }

    @Test
    @DisplayName("An automatic policy left with no target is deleted at the start; others stay")
    void anAutomaticPolicyWithoutATargetIsDeletedAtTheStart() {
        Policy empty = Policy.builder().id(41L).name("AUTO_POLICY_FOR_ROLE_EMPTY").build();
        Policy targeted = Policy.builder().id(42L).name("AUTO_POLICY_FOR_ROLE_SALES").build();
        targeted.addTarget(PolicyTarget.builder().targetType("URL").targetIdentifier("/rc/one/1").httpMethod("GET")
                .build());
        Policy ownWithoutTarget = Policy.builder().id(43L).name("A policy of an administrator").build();
        when(policyRepository.findAllWithDetails()).thenReturn(List.of(empty, targeted, ownWithoutTarget));

        new PolicySynchronizationService(policyRepository, roleRepository, policyService)
                .removeAutomaticPoliciesWithoutTargets();

        verify(policyService).deleteAutomaticPolicy(eq(41L), anyString());
        verify(policyService, never()).deleteAutomaticPolicy(eq(42L), anyString());
        verify(policyService, never()).deleteAutomaticPolicy(eq(43L), anyString());
        verify(policyService, never()).deletePolicy(any(), any());
    }

    private AnnotationConfigApplicationContext context() {
        AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();
        context.registerBean(TransactionalEventListenerFactory.class);
        context.registerBean(PolicySynchronizationService.class,
                () -> new PolicySynchronizationService(policyRepository, roleRepository, policyService));
        context.refresh();
        return context;
    }

    private static Role role(String roleName, String permissionName, boolean guardsAResource) {
        ManagedResource resource = guardsAResource ? ManagedResource.builder()
                .resourceIdentifier("/rc/one/1").resourceType(ManagedResource.ResourceType.URL)
                .httpMethod(ManagedResource.HttpMethod.GET).friendlyName("one").build() : null;
        Permission permission = Permission.builder().id(3L).name(permissionName).managedResource(resource).build();
        Role role = Role.builder().id(7L).roleName(roleName).roleDesc("desc").build();
        role.setRolePermissions(Set.of(RolePermission.builder().role(role).permission(permission).build()));
        return role;
    }

    /** A transaction manager that keeps nothing: what matters here is when its transactions commit or roll back. */
    private static class InMemoryTransactions extends AbstractPlatformTransactionManager {

        @Override
        protected Object doGetTransaction() {
            return new Object();
        }

        @Override
        protected void doBegin(Object transaction, TransactionDefinition definition) {
        }

        @Override
        protected void doCommit(DefaultTransactionStatus status) {
        }

        @Override
        protected void doRollback(DefaultTransactionStatus status) {
        }
    }

    private PolicySynchronizationService service() {
        return new PolicySynchronizationService(policyRepository, roleRepository, policyService);
    }

    @Test
    @DisplayName("a renamed role takes its automatic policy along instead of leaving it and making another")
    void aRenamedRoleTakesItsPolicyAlong() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_OLD"))
                .thenReturn(Optional.of(Policy.builder().id(41L).name("AUTO_POLICY_FOR_ROLE_OLD").build()));
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_NEW", "READ", true)));

        service().handleRolePermissionsChange(new RolePermissionsChangedEvent(7L, "ROLE_OLD"));

        ArgumentCaptor<PolicyDto> updated = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policyService).updatePolicy(updated.capture());
        assertThat(updated.getValue().getId()).isEqualTo(41L);
        assertThat(updated.getValue().getName()).isEqualTo("AUTO_POLICY_FOR_ROLE_NEW");
        assertThat(updated.getValue().getRules().get(0).getConditions().get(0).getExpression()).contains("ROLE_NEW");
        verify(policyService, never()).createPolicy(any());
    }

    @Test
    @DisplayName("with a policy under both names the one of the former name goes")
    void onlyOnePolicyIsLeft() {
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_OLD"))
                .thenReturn(Optional.of(Policy.builder().id(41L).name("AUTO_POLICY_FOR_ROLE_OLD").build()));
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_NEW"))
                .thenReturn(Optional.of(Policy.builder().id(42L).name("AUTO_POLICY_FOR_ROLE_NEW").build()));
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_NEW", "READ", true)));

        service().handleRolePermissionsChange(new RolePermissionsChangedEvent(7L, "ROLE_OLD"));

        verify(policyService).deleteAutomaticPolicy(eq(41L), anyString());
        verify(policyService).updatePolicy(any());
    }

    @Test
    @DisplayName("the policy of a role that has taken the former name since is left alone")
    void theFormerNameTakenByAnotherRole() {
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_NEW")).thenReturn(Optional.empty());
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_OLD"))
                .thenReturn(Optional.of(Policy.builder().id(41L).name("AUTO_POLICY_FOR_ROLE_OLD").build()));
        when(roleRepository.findByRoleName("ROLE_OLD"))
                .thenReturn(Optional.of(Role.builder().id(8L).roleName("ROLE_OLD").build()));
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_NEW", "READ", true)));

        service().handleRolePermissionsChange(new RolePermissionsChangedEvent(7L, "ROLE_OLD"));

        verify(policyService).createPolicy(any());
        verify(policyService, never()).deleteAutomaticPolicy(any(), anyString());
    }

    @Test
    @DisplayName("an automatic policy a conflict keeps from being written is recorded, and the names of the policies in its way are told")
    void aBlockedAutomaticPolicyIsRecorded() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));
        doThrow(new PolicyConflictException("in the way", List.of())).when(policyService).createPolicy(any());
        CentralAuditFacade audit = mock(CentralAuditFacade.class);
        PolicySynchronizationService service = service();
        service.setCentralAuditFacade(audit);

        assertThatCode(() -> service.handleRolePermissionsChange(new RolePermissionsChangedEvent(7L)))
                .doesNotThrowAnyException();

        ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit).recordAsync(recorded.capture());
        assertThat(recorded.getValue().getAction()).isEqualTo("AUTO_POLICY_SYNC_BLOCKED");
        assertThat(recorded.getValue().getResourceIdentifier()).isEqualTo("AUTO_POLICY_FOR_ROLE_SALES");

        when(policyService.detectConflicts(any())).thenReturn(List.of(
                new PolicyConflictDto(null, "a", 1L, "deny-one", "d", PolicyConflictDto.Severity.HIGH),
                new PolicyConflictDto(null, "a", 2L, "minor", "d", PolicyConflictDto.Severity.LOW)));
        assertThat(service.policiesConflictingWith(7L)).containsExactly("deny-one");
    }

    @Test
    @DisplayName("why an automatic policy cannot be written is asked of the policies that would save it")
    void whyAnAutomaticPolicyCannotBeWritten() {
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));
        when(roleRepository.findByIdWithPermissionsAndResources(8L)).thenReturn(Optional.of(role("ROLE_PLAIN", "READ", false)));
        when(policyService.refusalOf(any())).thenReturn(Optional.of("The condition is too long."));

        assertThat(service().refusalOf(7L)).contains("The condition is too long.");
        assertThat(service().refusalOf(8L)).as("no automatic policy to write").isEmpty();
        assertThat(service().refusalOf(9L)).as("no such role").isEmpty();
    }

    @Test
    @DisplayName("what a smaller automatic policy leaves open is asked with the targets it keeps, of its own policy alone")
    void whatASmallerAutomaticPolicyLeavesOpen() {
        PolicyTarget orders = PolicyTarget.builder().targetType("URL").targetIdentifier("/orders").httpMethod("GET").build();
        Policy automatic = Policy.builder().id(70L).name("AUTO_POLICY_FOR_ROLE_SALES").targets(Set.of(orders)).build();
        when(policyRepository.findByName("AUTO_POLICY_FOR_ROLE_SALES")).thenReturn(Optional.of(automatic));
        Permission kept = role("ROLE_SALES", "READ", true).getRolePermissions().iterator().next().getPermission();
        Permission free = Permission.builder().id(9L).name("WRITE").build();
        UnprotectedTargetFinder finder = mock(UnprotectedTargetFinder.class);
        when(finder.leftWithoutPolicy(any(), any(), any())).thenReturn(List.of("GET /orders"));
        PolicySynchronizationService service = service();
        assertThat(service.targetsLeftOpen("ROLE_SALES", List.of(kept))).as("nothing to ask").isEmpty();
        service.setUnprotectedTargetFinder(finder);

        assertThat(service.targetsLeftOpen("ROLE_SALES", List.of(kept, free))).containsExactly("GET /orders");
        assertThat(service.targetsLeftOpen("ROLE_NONE", List.of())).as("no automatic policy").isEmpty();

        ArgumentCaptor<Collection<PolicyTarget>> targetsKept = ArgumentCaptor.captor();
        verify(finder).leftWithoutPolicy(eq(automatic.getTargets()), eq(Set.of(70L)), targetsKept.capture());
        assertThat(targetsKept.getValue()).singleElement().satisfies(target -> {
            assertThat(target.getTargetType()).isEqualTo(kept.getManagedResource().getResourceType().name());
            assertThat(target.getTargetIdentifier()).isEqualTo(kept.getManagedResource().getResourceIdentifier());
        });
    }

    @Test
    @DisplayName("whatever keeps an automatic policy from being written is recorded with its reason, not only a conflict")
    void everyFailureIsRecorded() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));
        CentralAuditFacade audit = mock(CentralAuditFacade.class);
        PolicySynchronizationService service = service();
        service.setCentralAuditFacade(audit);

        doThrow(new IllegalArgumentException("the condition is too long")).when(policyService).createPolicy(any());
        assertThatCode(() -> service.handleRolePermissionsChange(new RolePermissionsChangedEvent(7L)))
                .doesNotThrowAnyException();
        // the database refuses what was written
        doReturn(null).when(policyService).createPolicy(any());
        doThrow(new DataIntegrityViolationException("duplicate key")).when(policyRepository).flush();
        assertThatCode(() -> service.handleRolePermissionsChange(new RolePermissionsChangedEvent(7L)))
                .doesNotThrowAnyException();
        // the role is not there any more
        assertThatCode(() -> service.handleRolePermissionsChange(new RolePermissionsChangedEvent(8L)))
                .doesNotThrowAnyException();

        ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
        verify(audit, times(3)).recordAsync(recorded.capture());
        assertThat(recorded.getAllValues()).allSatisfy(record -> {
            assertThat(record.getAction()).isEqualTo("AUTO_POLICY_SYNC_BLOCKED");
            assertThat(record.getDecision()).isEqualTo("BLOCKED");
            assertThat(record.getOutcome()).isEqualTo("FAILED");
        });
        assertThat(recorded.getAllValues()).extracting(AuditRecord::getReason).satisfiesExactly(
                reason -> assertThat(reason).contains("the condition is too long"),
                reason -> assertThat(reason).contains("duplicate key"),
                reason -> assertThat(reason).contains("8"));
        assertThat(recorded.getAllValues().get(0).getResourceIdentifier()).isEqualTo("AUTO_POLICY_FOR_ROLE_SALES");
    }

    @Test
    @DisplayName("a synchronisation that failed is rolled back, and the thread that ran it is not told of an exception")
    void aFailedSynchronisationIsRolledBack() {
        when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
        when(roleRepository.findByIdWithPermissionsAndResources(7L)).thenReturn(Optional.of(role("ROLE_SALES", "READ", true)));
        doThrow(new IllegalArgumentException("the condition is too long")).when(policyService).createPolicy(any());
        AtomicInteger committed = new AtomicInteger();
        AtomicInteger rolledBack = new AtomicInteger();
        InMemoryTransactions transactions = new InMemoryTransactions() {
            @Override
            protected void doCommit(DefaultTransactionStatus status) {
                committed.incrementAndGet();
            }

            @Override
            protected void doRollback(DefaultTransactionStatus status) {
                rolledBack.incrementAndGet();
            }
        };
        ProxyFactory proxied = new ProxyFactory(service());
        proxied.setProxyTargetClass(true);
        proxied.addAdvice(new TransactionInterceptor((TransactionManager) transactions,
                new AnnotationTransactionAttributeSource()));

        ((PolicySynchronizationService) proxied.getProxy())
                .handleRolePermissionsChange(new RolePermissionsChangedEvent(7L));

        assertThat(rolledBack.get()).isEqualTo(1);
        assertThat(committed.get()).isZero();
    }
}
