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
package io.contexa.contexaiam.admin.web.auth.service.impl;

import org.mockito.ArgumentCaptor;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.common.event.service.IntegrationEventBus;
import io.contexa.contexaiam.domain.entity.RoleHierarchyEntity;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import io.contexa.contexaiam.security.xacml.pap.service.PolicySynchronizationService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.mockito.Spy;
import org.springframework.context.MessageSource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;

import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith({MockitoExtension.class, I18nTestSupport.EnglishLocale.class})
@MockitoSettings(strictness = Strictness.LENIENT)
class RoleServiceImplTest {

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private PermissionRepository permissionRepository;

    @Mock
    private IntegrationEventBus eventBus;

    @Mock
    private CentralAuditFacade centralAuditFacade;

    @Mock
    private RoleHierarchyRepository roleHierarchyRepository;

    @Mock
    private PolicySynchronizationService policySynchronizationService;

    @Mock
    private PolicyRepository policyRepository;

    @Test
    @DisplayName("the policies of a role without the ROLE_ prefix are looked for by the authority it gives and by its own name")
    void thePoliciesOfARoleAreLookedForByItsAuthorityAndItsName() {
        when(roleRepository.findById(1L)).thenReturn(Optional.of(buildRole(1L, "O'Neil")));
        when(policyRepository.findActivePoliciesReferencing(any())).thenReturn(List.of());

        service.getAffectedPolicies(1L);

        verify(policyRepository).findActivePoliciesReferencing(Set.of("ROLE_O'NEIL", "O'Neil"));
    }

    @Test
    @DisplayName("the policies of a role that starts with ROLE_ are looked for by its name")
    void thePoliciesOfARoleWithThePrefixAreLookedForByItsName() {
        when(roleRepository.findById(1L)).thenReturn(Optional.of(buildRole(1L, "ROLE_SALES")));
        when(policyRepository.findActivePoliciesReferencing(any())).thenReturn(List.of());

        service.getAffectedPolicies(1L);

        verify(policyRepository).findActivePoliciesReferencing(Set.of("ROLE_SALES"));
    }

    // Real (spy-wrapped) ResourceBundleMessageSource so msg() returns the
    // production English text. EnglishLocale extension pins LocaleContextHolder
    // to Locale.ENGLISH on hosts whose default locale is ko_KR.
    @Spy
    private MessageSource messageSource = I18nTestSupport.englishMessageSource();

    @Mock
    private LastAdministratorGuard lastAdministratorGuard;

    @InjectMocks
    private RoleServiceImpl service;

    // ===== Helper methods =====

    private Role buildRole(Long id, String roleName) {
        return Role.builder()
                .id(id)
                .roleName(roleName)
                .roleDesc("Test role")
                .expression(false)
                .enabled(true)
                .rolePermissions(new HashSet<>())
                .build();
    }

    private Permission buildPermission(Long id, String name) {
        return Permission.builder()
                .id(id)
                .name(name)
                .build();
    }

    private RoleHierarchyEntity buildHierarchy(Long id, String hierarchyString, boolean active) {
        return RoleHierarchyEntity.builder()
                .id(id)
                .hierarchyString(hierarchyString)
                .description("Test hierarchy")
                .isActive(active)
                .build();
    }

    // =========================================================================
    // getRoles
    // =========================================================================

    @Nested
    @DisplayName("getRoles")
    class GetRoles {

        @Test
        @DisplayName("should return all roles with permissions")
        void shouldReturnAll() {
            Role r1 = buildRole(1L, "ROLE_ADMIN");
            Role r2 = buildRole(2L, "ROLE_USER");
            when(roleRepository.findAllWithPermissions()).thenReturn(List.of(r1, r2));

            List<Role> result = service.getRoles();

            assertThat(result).hasSize(2);
            verify(roleRepository).findAllWithPermissions();
        }

        @Test
        @DisplayName("should return empty list when no roles")
        void shouldReturnEmpty() {
            when(roleRepository.findAllWithPermissions()).thenReturn(Collections.emptyList());

            List<Role> result = service.getRoles();

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // getRolesWithoutExpression
    // =========================================================================

    @Nested
    @DisplayName("getRolesWithoutExpression")
    class GetRolesWithoutExpression {

        @Test
        @DisplayName("should return only non-expression roles")
        void shouldReturnNonExpression() {
            Role r1 = buildRole(1L, "ROLE_ADMIN");
            when(roleRepository.findAllRolesWithoutExpression()).thenReturn(List.of(r1));

            List<Role> result = service.getRolesWithoutExpression();

            assertThat(result).hasSize(1);
            assertThat(result.get(0).getRoleName()).isEqualTo("ROLE_ADMIN");
        }
    }

    // =========================================================================
    // getRole
    // =========================================================================

    @Nested
    @DisplayName("getRole")
    class GetRole {

        @Test
        @DisplayName("should return role with permissions when found")
        void shouldReturnRole() {
            Role role = buildRole(1L, "ROLE_ADMIN");
            when(roleRepository.findByIdWithPermissions(1L)).thenReturn(Optional.of(role));

            Role result = service.getRole(1L);

            assertThat(result).isNotNull();
            assertThat(result.getRoleName()).isEqualTo("ROLE_ADMIN");
        }

        @Test
        @DisplayName("should throw when role not found")
        void shouldThrowWhenNotFound() {
            when(roleRepository.findByIdWithPermissions(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.getRole(999L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Role not found");
        }
    }

    // =========================================================================
    // searchRoles
    // =========================================================================

    @Nested
    @DisplayName("searchRoles")
    class SearchRoles {

        @Test
        @DisplayName("should return paged results")
        void shouldReturnPagedResults() {
            Role role = buildRole(1L, "ROLE_ADMIN");
            Pageable pageable = PageRequest.of(0, 10);
            Page<Role> page = new PageImpl<>(List.of(role), pageable, 1);
            when(roleRepository.searchByKeyword("admin", pageable)).thenReturn(page);

            Page<Role> result = service.searchRoles("admin", pageable);

            assertThat(result.getTotalElements()).isEqualTo(1);
            assertThat(result.getContent().get(0).getRoleName()).isEqualTo("ROLE_ADMIN");
        }
    }

    // =========================================================================
    // createRole
    // =========================================================================

    @Nested
    @DisplayName("createRole")
    class CreateRole {

        @Test
        @DisplayName("should create role with permissions")
        void shouldCreateWithPermissions() {
            Role role = buildRole(null, "ROLE_NEW");
            Permission perm = buildPermission(1L, "READ");
            when(permissionRepository.findAllById(List.of(1L))).thenReturn(List.of(perm));
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> {
                Role r = inv.getArgument(0);
                r.setId(1L);
                return r;
            });

            Role result = service.createRole(role, List.of(1L));

            assertThat(result.getRolePermissions()).hasSize(1);
            verify(roleRepository).save(role);
        }

        @Test
        @DisplayName("should create role without permissions")
        void shouldCreateWithoutPermissions() {
            Role role = buildRole(null, "ROLE_NEW");
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> {
                Role r = inv.getArgument(0);
                r.setId(1L);
                return r;
            });

            Role result = service.createRole(role, null);

            assertThat(result).isNotNull();
            verify(roleRepository).save(role);
        }

        @Test
        @DisplayName("should throw when duplicate role name")
        void shouldThrowOnDuplicateName() {
            Role role = buildRole(null, "ROLE_EXISTING");
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_EXISTING")));

            assertThatThrownBy(() -> service.createRole(role, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("already exists");
        }

        @Test
        @DisplayName("should throw when permission not found")
        void shouldThrowWhenPermNotFound() {
            Role role = buildRole(null, "ROLE_NEW");
            when(permissionRepository.findAllById(List.of(999L))).thenReturn(Collections.emptyList());

            assertThatThrownBy(() -> service.createRole(role, List.of(999L)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("permissions not found");
        }
    }

    @Nested
    @DisplayName("the name of a role")
    class RoleNames {

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"admin", "Admin", "ADMIN", "ROLE_admin"})
        @DisplayName("a name that gives ROLE_ADMIN without being it is refused, whatever its case or prefix")
        void aNameThatGivesTheAdministratorAuthority(String name) {
            assertThatThrownBy(() -> service.createRole(buildRole(null, name), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("ROLE_ADMIN");
            verify(roleRepository, never()).save(any());
        }

        @Test
        @DisplayName("a name that differs from another role only in case or prefix is the same role")
        void aNameOfTheSameAuthority() {
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(2L, "ROLE_USER")));

            assertThatThrownBy(() -> service.createRole(buildRole(null, "user"), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("ROLE_USER");
            verify(roleRepository, never()).save(any());
        }

        @ParameterizedTest(name = "[{0}]")
        @ValueSource(strings = {"", "   "})
        @DisplayName("a blank name is refused")
        void aBlankName(String name) {
            assertThatThrownBy(() -> service.createRole(buildRole(null, name), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Role name is required");
        }

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"ROLE A", "ROLE_A>ROLE_B", "ROLE_A'", "ROLE_(A)", "ROLE_A,B"})
        @DisplayName("a name with a blank, > or a character that breaks a condition is refused")
        void aNameThatBreaksAHierarchyOrACondition(String name) {
            assertThatThrownBy(() -> service.createRole(buildRole(null, name), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("cannot contain");
        }

        @Test
        @DisplayName("a name or a description longer than its column is refused before the database")
        void aValueLongerThanItsColumn() {
            assertThatThrownBy(() -> service.createRole(buildRole(null, "R".repeat(101)), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("at most 100 characters (101 entered)");
            Role described = buildRole(null, "ROLE_NEW");
            described.setRoleDesc("d".repeat(501));
            assertThatThrownBy(() -> service.createRole(described, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("at most 500 characters");
            verify(roleRepository, never()).save(any());
        }

        @Test
        @DisplayName("the name is kept without the blanks around it")
        void theNameIsTrimmed() {
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));

            Role result = service.createRole(buildRole(null, "  ROLE_NEW  "), null);

            assertThat(result.getRoleName()).isEqualTo("ROLE_NEW");
        }

        @Test
        @DisplayName("a role saved by another administrator a moment before is refused by its name, not by the constraint")
        void aRoleSavedAMomentBefore() {
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
            doThrow(new DataIntegrityViolationException("ctxa_role_role_name_key")).when(roleRepository).flush();

            assertThatThrownBy(() -> service.createRole(buildRole(null, "ROLE_NEW"), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("already exists");
        }

        @Test
        @DisplayName("renaming a role to the name of another is refused; keeping its own name is not")
        void renaming() {
            Role existing = buildRole(1L, "ROLE_OLD");
            when(roleRepository.findByIdWithPermissions(1L)).thenReturn(Optional.of(existing));
            when(roleRepository.findAll()).thenReturn(List.of(existing, buildRole(2L, "ROLE_USER")));

            assertThatThrownBy(() -> service.updateRole(buildRole(1L, "User"), null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("ROLE_USER");

            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
            assertThat(service.updateRole(buildRole(1L, "ROLE_OLD"), null).getRoleName()).isEqualTo("ROLE_OLD");
        }
    }

    @Nested
    @DisplayName("switching a role off")
    class SwitchingOff {

        @Test
        @DisplayName("the edit of a role keeps whether it is enabled, and the last administrator is checked after it")
        void theEnabledFlagIsKept() {
            Role existing = buildRole(1L, "ROLE_STAFF");
            when(roleRepository.findByIdWithPermissions(1L)).thenReturn(Optional.of(existing));
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));
            Role edit = buildRole(1L, "ROLE_STAFF");
            edit.setEnabled(false);

            Role result = service.updateRole(edit, null);

            assertThat(result.isEnabled()).isFalse();
            InOrder order = inOrder(roleRepository, lastAdministratorGuard);
            order.verify(roleRepository).save(existing);
            order.verify(lastAdministratorGuard).refuseLosingEveryAdministrator(any());
        }
    }

    // =========================================================================
    // updateRole
    // =========================================================================

    @Nested
    @DisplayName("updateRole")
    class UpdateRole {

        @Test
        @DisplayName("should update role fields and sync permissions")
        void shouldUpdateAndSyncPermissions() {
            Role existing = buildRole(1L, "ROLE_OLD");
            Permission oldPerm = buildPermission(10L, "OLD_PERM");
            existing.getRolePermissions().add(RolePermission.builder().role(existing).permission(oldPerm).build());

            Role updateInput = buildRole(1L, "ROLE_UPDATED");
            updateInput.setRoleDesc("Updated desc");

            Permission newPerm = buildPermission(20L, "NEW_PERM");
            when(roleRepository.findByIdWithPermissions(1L)).thenReturn(Optional.of(existing));
            when(permissionRepository.findById(20L)).thenReturn(Optional.of(newPerm));
            when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));

            Role result = service.updateRole(updateInput, List.of(20L));

            assertThat(result.getRoleName()).isEqualTo("ROLE_UPDATED");
            verify(eventBus).publish(any());
        }

        @Test
        @DisplayName("should throw when role not found")
        void shouldThrowWhenNotFound() {
            Role role = buildRole(999L, "ROLE_GHOST");
            when(roleRepository.findByIdWithPermissions(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.updateRole(role, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Role not found");
        }
    }

    // =========================================================================
    // deleteRole
    // =========================================================================

    @Nested
    @DisplayName("deleteRole")
    class DeleteRole {

        @Test
        @DisplayName("should delete role not in active hierarchy")
        void shouldDeleteWhenNotInHierarchy() {
            Role role = buildRole(1L, "ROLE_OLD");
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());

            service.deleteRole(1L);

            verify(roleRepository).deleteById(1L);
        }

        @Test
        @DisplayName("should throw when role is referenced in active hierarchy")
        void shouldThrowWhenInActiveHierarchy() {
            Role role = buildRole(1L, "ROLE_ADMIN");
            RoleHierarchyEntity hierarchy = buildHierarchy(1L, "ROLE_ADMIN > ROLE_USER", true);
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(List.of(hierarchy));

            assertThatThrownBy(() -> service.deleteRole(1L))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Cannot delete role")
                    .hasMessageContaining("ROLE_ADMIN");
        }

        @Test
        @DisplayName("a role accounts or groups still hold is refused with who holds it, and nothing is cleaned up, audited or deleted")
        void shouldRefuseARoleThatIsHeld() {
            Role role = buildRole(1L, "ROLE_SALES");
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());
            when(roleRepository.countAccountsHolding(1L)).thenReturn(2L);
            when(roleRepository.countGroupsHolding(1L)).thenReturn(1L);

            assertThatThrownBy(() -> service.deleteRole(1L))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("Cannot delete role 'ROLE_SALES'. It is held by 2 account(s) and 1 group(s). "
                            + "Revoke it from them first.");

            verify(roleRepository, never()).deleteById(any());
            verify(policySynchronizationService, never()).cleanupAutoPolicy(any());
            verify(centralAuditFacade, never()).recordAsync(any());
        }

        @Test
        @DisplayName("a role only groups hold, or only accounts hold, is refused as well")
        void shouldRefuseARoleThatOnlyOneKindHolds() {
            Role role = buildRole(1L, "ROLE_SALES");
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());
            when(roleRepository.countGroupsHolding(1L)).thenReturn(3L);

            assertThatThrownBy(() -> service.deleteRole(1L)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("held by 0 account(s) and 3 group(s)");

            when(roleRepository.countGroupsHolding(1L)).thenReturn(0L);
            when(roleRepository.countAccountsHolding(1L)).thenReturn(4L);

            assertThatThrownBy(() -> service.deleteRole(1L)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("held by 4 account(s) and 0 group(s)");
            verify(roleRepository, never()).deleteById(any());
        }

        @Test
        @DisplayName("the lock of the console's administrators stays the first thing: the holders are counted under it, before the deletion")
        void theHoldersAreCountedUnderTheLock() {
            Role role = buildRole(1L, "ROLE_OLD");
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());

            service.deleteRole(1L);

            InOrder order = inOrder(lastAdministratorGuard, roleRepository);
            order.verify(lastAdministratorGuard).serializeChanges();
            order.verify(lastAdministratorGuard).administrators();
            order.verify(roleRepository).findById(1L);
            order.verify(roleRepository).countAccountsHolding(1L);
            order.verify(roleRepository).countGroupsHolding(1L);
            order.verify(roleRepository).deleteById(1L);
            order.verify(lastAdministratorGuard).refuseLosingEveryAdministrator(any());
        }

        @Test
        @DisplayName("a role a hierarchy names is still refused for that, first")
        void aHierarchyIsToldBeforeTheHolders() {
            Role role = buildRole(1L, "ROLE_ADMIN");
            when(roleRepository.findById(1L)).thenReturn(Optional.of(role));
            when(roleHierarchyRepository.findAllByIsActiveTrue())
                    .thenReturn(List.of(buildHierarchy(1L, "ROLE_ADMIN > ROLE_USER", true)));
            when(roleRepository.countAccountsHolding(1L)).thenReturn(2L);

            assertThatThrownBy(() -> service.deleteRole(1L)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("Referenced in active hierarchies");
        }

        @Test
        @DisplayName("should throw when role not found")
        void shouldThrowWhenNotFound() {
            when(roleRepository.findById(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.deleteRole(999L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Role not found");
        }
    }

    @Test
    @DisplayName("a rename tells the name the role had, an edit without one tells none")
    void aRenameTellsTheFormerName() {
        when(roleRepository.findByIdWithPermissions(1L)).thenAnswer(inv -> Optional.of(buildRole(1L, "ROLE_OLD")));
        when(roleRepository.save(any(Role.class))).thenAnswer(inv -> inv.getArgument(0));

        service.updateRole(buildRole(1L, "ROLE_NEW"), null);
        service.updateRole(buildRole(1L, "ROLE_OLD"), null);

        ArgumentCaptor<RolePermissionsChangedEvent> told = ArgumentCaptor.forClass(RolePermissionsChangedEvent.class);
        verify(eventBus, times(2)).publish(told.capture());
        assertThat(told.getAllValues()).extracting(RolePermissionsChangedEvent::getPreviousRoleName)
                .containsExactly("ROLE_OLD", null);
    }

    @Test
    @DisplayName("the policies an administrator wrote with the role's name are listed without the automatic ones")
    void theWrittenPoliciesNamingARole() {
        when(policyRepository.findActivePoliciesReferencing(any())).thenReturn(List.of(
                Policy.builder().id(1L).name("AUTO_POLICY_FOR_ROLE_OLD").build(),
                Policy.builder().id(2L).name("Written by hand").build()));

        assertThat(service.writtenPoliciesNaming("ROLE_OLD")).containsExactly("Written by hand");
    }
}
