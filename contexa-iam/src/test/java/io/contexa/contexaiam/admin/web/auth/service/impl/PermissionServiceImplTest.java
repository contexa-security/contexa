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

import org.springframework.context.ApplicationEventPublisher;
import org.mockito.ArgumentCaptor;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith({MockitoExtension.class, I18nTestSupport.EnglishLocale.class})
@MockitoSettings(strictness = Strictness.LENIENT)
class PermissionServiceImplTest {

    @Mock
    private PermissionRepository permissionRepository;

    @Mock
    private ManagedResourceRepository managedResourceRepository;

    @Spy
    private MessageSource messageSource = I18nTestSupport.englishMessageSource();

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private LastAdministratorGuard lastAdministratorGuard;

    @InjectMocks
    private PermissionServiceImpl service;

    @Test
    @DisplayName("the policies of a permission are looked for by the authority it gives and by its name, as it is")
    void thePoliciesOfAPermissionAreLookedForByItsName() {
        when(permissionRepository.findById(1L)).thenReturn(Optional.of(buildPermission(1L, "URL_O'Neil")));
        when(policyRepository.findActivePoliciesReferencing(any())).thenReturn(List.of());

        service.getAffectedPolicies(1L);

        verify(policyRepository).findActivePoliciesReferencing(Set.of("URL_O'NEIL", "URL_O'Neil"));

        service.writtenPoliciesNaming("doc.read");

        verify(policyRepository).findActivePoliciesReferencing(Set.of("DOC.READ", "doc.read"));
    }

    // ===== Helper methods =====

    private Permission buildPermission(Long id, String name) {
        return Permission.builder()
                .id(id)
                .name(name)
                .friendlyName("Friendly " + name)
                .description("Description for " + name)
                .targetType("URL")
                .actionType("GET")
                .build();
    }

    private PermissionDto buildPermissionDto(String name) {
        return PermissionDto.builder()
                .name(name)
                .friendlyName("Friendly " + name)
                .description("Updated description")
                .targetType("URL")
                .actionType("POST")
                .conditionExpression(null)
                .build();
    }

    // =========================================================================
    // getAllPermissions
    // =========================================================================

    @Nested
    @DisplayName("getAllPermissions")
    class GetAllPermissions {

        @Test
        @DisplayName("should return all permissions")
        void shouldReturnAll() {
            Permission p1 = buildPermission(1L, "READ");
            Permission p2 = buildPermission(2L, "WRITE");
            when(permissionRepository.findAll()).thenReturn(List.of(p1, p2));

            List<Permission> result = service.getAllPermissions();

            assertThat(result).hasSize(2);
            verify(permissionRepository).findAll();
        }

        @Test
        @DisplayName("should return empty list when none exist")
        void shouldReturnEmpty() {
            when(permissionRepository.findAll()).thenReturn(Collections.emptyList());

            List<Permission> result = service.getAllPermissions();

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // getPermission
    // =========================================================================

    @Nested
    @DisplayName("getPermission")
    class GetPermission {

        @Test
        @DisplayName("should return permission when found")
        void shouldReturnWhenFound() {
            Permission perm = buildPermission(1L, "READ");
            when(permissionRepository.findWithManagedResourceById(1L)).thenReturn(Optional.of(perm));

            Optional<Permission> result = service.getPermission(1L);

            assertThat(result).isPresent();
            assertThat(result.get().getName()).isEqualTo("READ");
        }

        @Test
        @DisplayName("should return empty when not found")
        void shouldReturnEmpty() {
            when(permissionRepository.findWithManagedResourceById(999L)).thenReturn(Optional.empty());

            Optional<Permission> result = service.getPermission(999L);

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // findByName
    // =========================================================================

    @Nested
    @DisplayName("findByName")
    class FindByName {

        @Test
        @DisplayName("should return permission by name")
        void shouldReturnByName() {
            Permission perm = buildPermission(1L, "READ");
            when(permissionRepository.findByName("READ")).thenReturn(Optional.of(perm));

            Optional<Permission> result = service.findByName("READ");

            assertThat(result).isPresent();
            assertThat(result.get().getId()).isEqualTo(1L);
        }

        @Test
        @DisplayName("should return empty when name not found")
        void shouldReturnEmpty() {
            when(permissionRepository.findByName("NONEXISTENT")).thenReturn(Optional.empty());

            Optional<Permission> result = service.findByName("NONEXISTENT");

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // createPermission
    // =========================================================================

    @Nested
    @DisplayName("createPermission")
    class CreatePermission {

        @Test
        @DisplayName("should create permission successfully")
        void shouldCreate() {
            Permission perm = buildPermission(null, "NEW_PERM");
            when(permissionRepository.findByName("NEW_PERM")).thenReturn(Optional.empty());
            when(permissionRepository.save(any(Permission.class))).thenAnswer(inv -> {
                Permission p = inv.getArgument(0);
                p.setId(1L);
                return p;
            });

            Permission result = service.createPermission(perm);

            assertThat(result.getId()).isEqualTo(1L);
            verify(permissionRepository).save(perm);
        }

        @Test
        @DisplayName("should throw when duplicate name")
        void shouldThrowOnDuplicate() {
            Permission perm = buildPermission(null, "EXISTING");
            when(permissionRepository.findByName("EXISTING"))
                    .thenReturn(Optional.of(buildPermission(1L, "EXISTING")));

            assertThatThrownBy(() -> service.createPermission(perm))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("already exists");
        }

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"ROLE_ADMIN", "role_admin", "Role_Reader"})
        @DisplayName("a name that begins as the authority of a role does is refused, whatever its case")
        void aNameOfARole(String name) {
            assertThatThrownBy(() -> service.createPermission(buildPermission(null, name)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Permission name " + name + " begins with ROLE_");
            verify(permissionRepository, never()).save(any());
        }

        @Test
        @DisplayName("a name that differs from another only in case gives the same authority and is refused with the other")
        void aNameOfTheSameAuthority() {
            when(permissionRepository.findAllByNameIn(Set.of("WRITE"))).thenReturn(List.of(buildPermission(2L, "WRITE")));

            assertThatThrownBy(() -> service.createPermission(buildPermission(null, "write")))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("write gives the same authority as the existing permission WRITE");
            verify(permissionRepository, never()).save(any());
        }
    }

    // =========================================================================
    // updatePermission
    // =========================================================================

    @Nested
    @DisplayName("updatePermission")
    class UpdatePermission {

        @Test
        @DisplayName("should update permission fields")
        void shouldUpdateFields() {
            Permission existing = buildPermission(1L, "OLD_NAME");
            PermissionDto dto = buildPermissionDto("UPDATED_NAME");
            when(permissionRepository.findWithManagedResourceById(1L)).thenReturn(Optional.of(existing));
            when(permissionRepository.save(any(Permission.class))).thenAnswer(inv -> inv.getArgument(0));

            Permission result = service.updatePermission(1L, dto);

            assertThat(result.getName()).isEqualTo("UPDATED_NAME");
            assertThat(result.getActionType()).isEqualTo("POST");
            verify(permissionRepository).save(existing);
        }

        @Test
        @DisplayName("should throw when permission not found")
        void shouldThrowWhenNotFound() {
            PermissionDto dto = buildPermissionDto("X");
            when(permissionRepository.findWithManagedResourceById(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.updatePermission(999L, dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Permission not found");
        }

        private Permission stored(String name) {
            Permission existing = buildPermission(1L, name);
            when(permissionRepository.findWithManagedResourceById(1L)).thenReturn(Optional.of(existing));
            when(permissionRepository.save(any(Permission.class))).thenAnswer(inv -> inv.getArgument(0));
            return existing;
        }

        @Test
        @DisplayName("a rename meets the rules of a new name; the case of its own name can change, and an old name can stay")
        void aRenameMeetsTheRulesOfANewName() {
            Permission existing = stored("ROLE_OLD");
            assertThat(service.updatePermission(1L, buildPermissionDto("ROLE_OLD")).getName())
                    .as("saved before names of roles were refused").isEqualTo("ROLE_OLD");

            when(permissionRepository.findAllByNameIn(Set.of("WRITE"))).thenReturn(List.of(buildPermission(2L, "WRITE")));
            for (String refused : List.of("role_admin", "Write")) {
                assertThatThrownBy(() -> service.updatePermission(1L, buildPermissionDto(refused)))
                        .isInstanceOf(IllegalArgumentException.class);
            }

            existing.setName("doc.read");
            when(permissionRepository.findAllByNameIn(Set.of("DOC.READ"))).thenReturn(List.of(existing));
            assertThat(service.updatePermission(1L, buildPermissionDto("DOC.READ")).getName()).isEqualTo("DOC.READ");
        }

        @Test
        @DisplayName("the condition stays when the edit does not say one, and goes with an empty one")
        void theConditionStaysUnlessSaid() {
            Permission existing = stored("SIGN");
            existing.setConditionExpression("#amount < 10");

            assertThat(service.updatePermission(1L, buildPermissionDto("SIGN")).getConditionExpression())
                    .isEqualTo("#amount < 10");
            PermissionDto emptied = buildPermissionDto("SIGN");
            emptied.setConditionExpression("");
            assertThat(service.updatePermission(1L, emptied).getConditionExpression()).isNull();
        }

        @Test
        @DisplayName("the record of an edit says what each changed field was, and nothing of the others")
        void theRecordSaysWhatChanged() {
            CentralAuditFacade facade = mock(CentralAuditFacade.class);
            service.setCentralAuditFacade(facade);
            stored("SIGN");

            PermissionDto edit = buildPermissionDto("APPROVE");
            edit.setFriendlyName("Friendly SIGN");
            service.updatePermission(1L, edit);

            ArgumentCaptor<AuditRecord> record = ArgumentCaptor.forClass(AuditRecord.class);
            verify(facade).recordAsync(record.capture());
            assertThat(record.getValue().getDetails())
                    .contains(entry("permissionName", "APPROVE"), entry("previousPermissionName", "SIGN"),
                            entry("actionType", "POST"), entry("previousActionType", "GET"))
                    .doesNotContainKeys("previousFriendlyName", "previousTargetType");
        }
    }

    // =========================================================================
    // deletePermission
    // =========================================================================

    @Nested
    @DisplayName("deletePermission")
    class DeletePermission {

        @Test
        @DisplayName("should delete permission not assigned to roles")
        void shouldDeleteWhenNotAssigned() {
            Permission perm = buildPermission(1L, "DELETABLE");
            when(permissionRepository.countRoleAssignments(1L)).thenReturn(0L);
            when(permissionRepository.findById(1L)).thenReturn(Optional.of(perm));

            service.deletePermission(1L);

            verify(permissionRepository).delete(perm);
        }

        @Test
        @DisplayName("should orphan ManagedResource when linked")
        void shouldOrphanManagedResource() {
            Permission perm = buildPermission(1L, "LINKED");
            ManagedResource resource = new ManagedResource();
            resource.setPermission(perm);
            perm.setManagedResource(resource);
            when(permissionRepository.countRoleAssignments(1L)).thenReturn(0L);
            when(permissionRepository.findById(1L)).thenReturn(Optional.of(perm));

            service.deletePermission(1L);

            verify(managedResourceRepository).save(resource);
            assertThat(resource.getPermission()).isNull();
            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.NEEDS_DEFINITION);
            verify(permissionRepository).delete(perm);
        }

        @Test
        @DisplayName("should throw when permission is assigned to roles")
        void shouldThrowWhenAssigned() {
            when(permissionRepository.countRoleAssignments(1L)).thenReturn(3L);

            assertThatThrownBy(() -> service.deletePermission(1L))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("assigned to");
        }

        @Test
        @DisplayName("a permission roles were given to groups or accounts with is refused with where it is used, before anything is changed")
        void shouldRefuseAPermissionTheAssignmentsCarry() {
            ManagedResource resource = new ManagedResource();
            Permission perm = buildPermission(1L, "READ");
            resource.setPermission(perm);
            perm.setManagedResource(resource);
            when(permissionRepository.countRoleAssignments(1L)).thenReturn(0L);
            when(permissionRepository.findById(1L)).thenReturn(Optional.of(perm));
            when(permissionRepository.countGroupAssignments(1L)).thenReturn(2L);
            when(permissionRepository.countAccountAssignments(1L)).thenReturn(1L);

            assertThatThrownBy(() -> service.deletePermission(1L))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("Cannot delete permission 'READ'. It is given to 2 group role assignment(s) and "
                            + "1 account role assignment(s). Revoke it from them first.");

            verify(managedResourceRepository, never()).save(any());
            verify(permissionRepository, never()).delete(any());
            assertThat(resource.getPermission()).isSameAs(perm);
        }

        @Test
        @DisplayName("a permission only accounts were given is refused as well")
        void shouldRefuseAPermissionOnlyAccountsWereGiven() {
            Permission perm = buildPermission(1L, "READ");
            when(permissionRepository.findById(1L)).thenReturn(Optional.of(perm));
            when(permissionRepository.countAccountAssignments(1L)).thenReturn(4L);

            assertThatThrownBy(() -> service.deletePermission(1L)).isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("0 group role assignment(s) and 4 account role assignment(s)");
            verify(permissionRepository, never()).delete(any());
        }

        @Test
        @DisplayName("what a group was left with after losing the role goes before the uses are counted")
        void whatALostRoleLeftGoesFirst() {
            Permission perm = buildPermission(1L, "READ");
            when(permissionRepository.findById(1L)).thenReturn(Optional.of(perm));

            service.deletePermission(1L);

            InOrder order = inOrder(permissionRepository);
            order.verify(permissionRepository).deleteGroupAssignmentsOfRolesNotHeld(1L);
            order.verify(permissionRepository).countGroupAssignments(1L);
            order.verify(permissionRepository).delete(perm);
        }

        @Test
        @DisplayName("should throw when permission not found")
        void shouldThrowWhenNotFound() {
            when(permissionRepository.countRoleAssignments(999L)).thenReturn(0L);
            when(permissionRepository.findById(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.deletePermission(999L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Permission not found");
        }
    }

    @Test
    @DisplayName("a renamed permission has the automatic policy of each role that holds it written again")
    void aRenameReachesTheAutomaticPolicies() {
        when(permissionRepository.findWithManagedResourceById(1L))
                .thenReturn(Optional.of(buildPermission(1L, "OLD_NAME")));
        when(permissionRepository.save(any(Permission.class))).thenAnswer(inv -> inv.getArgument(0));
        when(permissionRepository.findRoleIdsHolding(1L)).thenReturn(List.of(7L, 8L));

        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);
        service.setApplicationEventPublisher(publisher);

        service.updatePermission(1L, buildPermissionDto("NEW_NAME"));

        ArgumentCaptor<Object> told = ArgumentCaptor.forClass(Object.class);
        verify(publisher, atLeastOnce()).publishEvent(told.capture());
        assertThat(told.getAllValues()).filteredOn(RolePermissionsChangedEvent.class::isInstance)
                .extracting(event -> ((RolePermissionsChangedEvent) event).getRoleId()).containsExactly(7L, 8L);
    }
}
