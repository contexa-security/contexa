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

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.domain.entity.RoleHierarchyEntity;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;

import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith({MockitoExtension.class, I18nTestSupport.EnglishLocale.class})
@MockitoSettings(strictness = Strictness.LENIENT)
class GroupServiceImplTest {

    @Mock
    private GroupRepository groupRepository;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private RoleHierarchyRepository roleHierarchyRepository;

    @Spy
    private MessageSource messageSource = I18nTestSupport.englishMessageSource();

    @Mock
    private LastAdministratorGuard lastAdministratorGuard;

    @InjectMocks
    private GroupServiceImpl service;

    // ===== Helper methods =====

    private Group buildGroup(Long id, String name) {
        return Group.builder()
                .id(id)
                .name(name)
                .description("Test group")
                .groupRoles(new HashSet<>())
                .build();
    }

    private Role buildRole(Long id, String roleName) {
        return Role.builder()
                .id(id)
                .roleName(roleName)
                .enabled(true)
                .build();
    }

    private RoleHierarchyEntity buildHierarchy(Long id, String hierarchyString, boolean active) {
        return RoleHierarchyEntity.builder()
                .id(id)
                .hierarchyString(hierarchyString)
                .isActive(active)
                .build();
    }

    // =========================================================================
    // getAllGroups
    // =========================================================================

    @Nested
    @DisplayName("getAllGroups")
    class GetAllGroups {

        @Test
        @DisplayName("should return all groups")
        void shouldReturnAll() {
            Group g1 = buildGroup(1L, "Admins");
            Group g2 = buildGroup(2L, "Users");
            when(groupRepository.findAllWithRolesAndUsers()).thenReturn(List.of(g1, g2));

            List<Group> result = service.getAllGroups();

            assertThat(result).hasSize(2);
            verify(groupRepository).findAllWithRolesAndUsers();
        }

        @Test
        @DisplayName("should return empty list when no groups exist")
        void shouldReturnEmpty() {
            when(groupRepository.findAllWithRolesAndUsers()).thenReturn(Collections.emptyList());

            List<Group> result = service.getAllGroups();

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // getGroup
    // =========================================================================

    @Nested
    @DisplayName("getGroup")
    class GetGroup {

        @Test
        @DisplayName("should return group when found")
        void shouldReturnGroup() {
            Group group = buildGroup(1L, "Admins");
            when(groupRepository.findByIdWithRoles(1L)).thenReturn(Optional.of(group));

            Optional<Group> result = service.getGroup(1L);

            assertThat(result).isPresent();
            assertThat(result.get().getName()).isEqualTo("Admins");
        }

        @Test
        @DisplayName("should return empty when not found")
        void shouldReturnEmpty() {
            when(groupRepository.findByIdWithRoles(999L)).thenReturn(Optional.empty());

            Optional<Group> result = service.getGroup(999L);

            assertThat(result).isEmpty();
        }
    }

    // =========================================================================
    // createGroup
    // =========================================================================

    @Nested
    @DisplayName("createGroup")
    class CreateGroup {

        @Test
        @DisplayName("should create group with roles")
        void shouldCreateWithRoles() {
            Group group = buildGroup(null, "NewGroup");
            Role role = buildRole(1L, "ROLE_USER");
            when(groupRepository.findByName("NewGroup")).thenReturn(Optional.empty());
            when(roleRepository.findAllById(List.of(1L))).thenReturn(List.of(role));
            when(groupRepository.save(any(Group.class))).thenAnswer(inv -> inv.getArgument(0));

            Group result = service.createGroup(group, List.of(1L));

            assertThat(result.getGroupRoles()).hasSize(1);
            verify(groupRepository).save(group);
        }

        @Test
        @DisplayName("should create group without roles")
        void shouldCreateWithoutRoles() {
            Group group = buildGroup(null, "NewGroup");
            when(groupRepository.findByName("NewGroup")).thenReturn(Optional.empty());
            when(groupRepository.save(any(Group.class))).thenAnswer(inv -> inv.getArgument(0));

            Group result = service.createGroup(group, null);

            assertThat(result).isNotNull();
            verify(groupRepository).save(group);
        }

        @Test
        @DisplayName("should throw when duplicate name")
        void shouldThrowOnDuplicateName() {
            Group group = buildGroup(null, "Existing");
            when(groupRepository.findByName("Existing")).thenReturn(Optional.of(buildGroup(1L, "Existing")));

            assertThatThrownBy(() -> service.createGroup(group, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("already exists");
        }

        @Test
        @DisplayName("should throw when role not found")
        void shouldThrowWhenRoleNotFound() {
            Group group = buildGroup(null, "NewGroup");
            when(groupRepository.findByName("NewGroup")).thenReturn(Optional.empty());
            when(roleRepository.findAllById(List.of(999L))).thenReturn(Collections.emptyList());

            assertThatThrownBy(() -> service.createGroup(group, List.of(999L)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("not found");
        }
    }

    // =========================================================================
    // updateGroup
    // =========================================================================

    @Nested
    @DisplayName("updateGroup")
    class UpdateGroup {

        @Test
        @DisplayName("should update group and sync roles")
        void shouldUpdateAndSyncRoles() {
            Group existing = buildGroup(1L, "OldName");
            Role role = buildRole(10L, "ROLE_ADMIN");
            existing.getGroupRoles().add(GroupRole.builder().group(existing).role(role).build());

            Role newRole = buildRole(20L, "ROLE_USER");
            Group updateInput = buildGroup(1L, "UpdatedName");
            updateInput.setDescription("Updated desc");

            when(groupRepository.findByIdWithRoles(1L)).thenReturn(Optional.of(existing));
            when(roleRepository.findAllById(List.of(20L))).thenReturn(List.of(newRole));
            when(groupRepository.save(any(Group.class))).thenAnswer(inv -> inv.getArgument(0));

            Group result = service.updateGroup(updateInput, List.of(20L));

            assertThat(result.getName()).isEqualTo("UpdatedName");
            assertThat(result.getDescription()).isEqualTo("Updated desc");
        }

        @Test
        @DisplayName("switching the group off is saved, before the last administrator is checked")
        void switchingOffIsSaved() {
            Group existing = buildGroup(1L, "Sales");
            when(groupRepository.findByIdWithRoles(1L)).thenReturn(Optional.of(existing));
            when(groupRepository.save(any(Group.class))).thenAnswer(inv -> inv.getArgument(0));
            Group edit = buildGroup(1L, "Sales");
            edit.setEnabled(false);

            assertThat(service.updateGroup(edit, List.of()).isEnabled()).isFalse();

            InOrder order = inOrder(groupRepository, lastAdministratorGuard);
            order.verify(groupRepository).save(existing);
            order.verify(lastAdministratorGuard).refuseLosingEveryAdministrator(any());
        }

        @Test
        @DisplayName("the permissions chosen with a role go with it, once its removal is in the database and before the new roles")
        void whatWasChosenWithARoleGoesWithIt() {
            Group existing = buildGroup(1L, "Sales");
            existing.getGroupRoles().add(GroupRole.builder().group(existing).role(buildRole(10L, "ROLE_SALES")).build());
            when(groupRepository.findByIdWithRoles(1L)).thenReturn(Optional.of(existing));
            when(groupRepository.save(any(Group.class))).thenAnswer(inv -> inv.getArgument(0));
            when(roleRepository.findAllById(List.of(20L))).thenReturn(List.of(buildRole(20L, "ROLE_USER")));

            service.updateGroup(buildGroup(1L, "Sales"), List.of(20L));

            InOrder order = inOrder(groupRepository, roleRepository);
            order.verify(groupRepository).flush();
            order.verify(groupRepository).deletePermissionsOfRolesNotHeld(1L);
            order.verify(roleRepository).findAllById(List.of(20L));
        }

        @Test
        @DisplayName("should throw when group not found")
        void shouldThrowWhenNotFound() {
            Group group = buildGroup(999L, "Ghost");
            when(groupRepository.findByIdWithRoles(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.updateGroup(group, null))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Group not found");
        }
    }

    // =========================================================================
    // deleteGroup
    // =========================================================================

    @Nested
    @DisplayName("deleteGroup")
    class DeleteGroup {

        @Test
        @DisplayName("should delete group by ID")
        void shouldDeleteById() {
            when(groupRepository.existsById(1L)).thenReturn(true);
            service.deleteGroup(1L);

            verify(groupRepository).deleteById(1L);
        }

        @Test
        @DisplayName("the permissions given to the group with its roles are deleted first, and the lock stays the first thing")
        void shouldDeleteTheRolePermissionsFirst() {
            when(groupRepository.existsById(1L)).thenReturn(true);
            service.deleteGroup(1L);

            InOrder order = inOrder(lastAdministratorGuard, groupRepository);
            order.verify(lastAdministratorGuard).serializeChanges();
            order.verify(groupRepository).deleteRolePermissionsOf(1L);
            order.verify(groupRepository).deleteById(1L);
            order.verify(lastAdministratorGuard).refuseLosingEveryAdministrator(any());
        }

        @Test
        @DisplayName("a group that is not there is refused with its ID, nothing deleted")
        void aGroupThatIsNotThere() {
            when(groupRepository.existsById(999999L)).thenReturn(false);

            assertThatThrownBy(() -> service.deleteGroup(999999L))
                    .isInstanceOf(IllegalArgumentException.class);
            verify(groupRepository, never()).deleteById(any());
        }
    }

    // =========================================================================
    // checkHierarchyWarnings
    // =========================================================================

    @Nested
    @DisplayName("checkHierarchyWarnings")
    class CheckHierarchyWarnings {

        @Test
        @DisplayName("should return empty for null roleIds")
        void shouldReturnEmptyForNull() {
            List<String> result = service.checkHierarchyWarnings(null);

            assertThat(result).isEmpty();
        }

        @Test
        @DisplayName("should return empty for single roleId")
        void shouldReturnEmptyForSingle() {
            List<String> result = service.checkHierarchyWarnings(List.of(1L));

            assertThat(result).isEmpty();
        }

        @Test
        @DisplayName("should detect redundant role via hierarchy")
        void shouldDetectRedundantRole() {
            Role admin = buildRole(1L, "ROLE_ADMIN");
            Role user = buildRole(2L, "ROLE_USER");
            when(roleRepository.findAllById(List.of(1L, 2L))).thenReturn(List.of(admin, user));

            RoleHierarchyEntity hierarchy = buildHierarchy(1L, "ROLE_ADMIN > ROLE_USER", true);
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(List.of(hierarchy));

            List<String> result = service.checkHierarchyWarnings(List.of(1L, 2L));

            assertThat(result).hasSize(1);
            assertThat(result.get(0)).contains("ROLE_USER").contains("inherited").contains("ROLE_ADMIN");
        }

        @Test
        @DisplayName("should return empty when no hierarchy exists")
        void shouldReturnEmptyWhenNoHierarchy() {
            Role admin = buildRole(1L, "ROLE_ADMIN");
            Role user = buildRole(2L, "ROLE_USER");
            when(roleRepository.findAllById(List.of(1L, 2L))).thenReturn(List.of(admin, user));
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());

            List<String> result = service.checkHierarchyWarnings(List.of(1L, 2L));

            assertThat(result).isEmpty();
        }

        @Test
        @DisplayName("should detect transitive redundancy via BFS")
        void shouldDetectTransitiveRedundancy() {
            Role admin = buildRole(1L, "ROLE_ADMIN");
            Role manager = buildRole(2L, "ROLE_MANAGER");
            Role user = buildRole(3L, "ROLE_USER");
            when(roleRepository.findAllById(List.of(1L, 3L))).thenReturn(List.of(admin, user));

            RoleHierarchyEntity hierarchy = buildHierarchy(1L,
                    "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER", true);
            when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(List.of(hierarchy));

            List<String> result = service.checkHierarchyWarnings(List.of(1L, 3L));

            assertThat(result).isNotEmpty();
            assertThat(result.get(0)).contains("ROLE_USER");
        }
    }
}
