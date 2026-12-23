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
package io.contexa.contexaiam.admin.web.center.service;

import org.springframework.context.ApplicationEventPublisher;
import io.contexa.contexacommon.security.UserAuthoritiesChangedEvent;
import io.contexa.contexacommon.entity.*;
import io.contexa.contexacommon.repository.*;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("AccessCenterService")
class AccessCenterServiceTest {

    @Mock private UserRepository userRepository;
    @Mock private UserRoleRepository userRoleRepository;
    @Mock private GroupRepository groupRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private PermissionRepository permissionRepository;
    @Mock private RoleService roleService;
    @Mock private UserRolePermissionRepository userRolePermissionRepository;
    @Mock private GroupRolePermissionRepository groupRolePermissionRepository;
    @Mock private LastAdministratorGuard lastAdministratorGuard;

    @InjectMocks
    private AccessCenterService service;

    @BeforeEach
    void setUpSecurity() {
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("admin", "password"));
    }

    @Nested
    @DisplayName("getStats")
    class GetStats {
        @Test
        @DisplayName("should aggregate repository counts")
        void success() {
            when(userRepository.count()).thenReturn(10L);
            when(groupRepository.count()).thenReturn(5L);
            when(roleRepository.count()).thenReturn(4L);
            when(permissionRepository.count()).thenReturn(20L);

            AccessCenterStats stats = service.getStats();

            assertThat(stats.userCount()).isEqualTo(10L);
            assertThat(stats.groupCount()).isEqualTo(5L);
            assertThat(stats.roleCount()).isEqualTo(4L);
            assertThat(stats.permissionCount()).isEqualTo(20L);
        }
    }

    @Nested
    @DisplayName("searchUsers")
    class SearchUsers {
        @Test
        @DisplayName("should find all users when keyword is empty")
        void emptyKeyword() {
            PageRequest pageable = PageRequest.of(0, 10);
            Users user = Users.builder().id(1L).username("alice").build();
            when(userRepository.findAll(pageable)).thenReturn(new PageImpl<>(List.of(user)));

            AccessPageResponse<AccessUserSummaryResponse> response = service.searchUsers(null, pageable);

            assertThat(response.content()).hasSize(1);
            assertThat(response.content().get(0).username()).isEqualTo("alice");
        }

        @Test
        @DisplayName("should filter by keyword when keyword is provided")
        void withKeyword() {
            PageRequest pageable = PageRequest.of(0, 10);
            Users user = Users.builder().id(2L).username("bob").build();
            when(userRepository.findByUsernameContainingIgnoreCaseOrNameContainingIgnoreCaseOrEmailContainingIgnoreCase(
                    "bob", "bob", "bob", pageable)).thenReturn(new PageImpl<>(List.of(user)));

            AccessPageResponse<AccessUserSummaryResponse> response = service.searchUsers(" bob ", pageable);

            assertThat(response.content()).hasSize(1);
            assertThat(response.content().get(0).username()).isEqualTo("bob");
        }
    }

    @Nested
    @DisplayName("getUserDetail")
    class GetUserDetail {
        @Test
        @DisplayName("should throw exception when user is not found")
        void notFound() {
            when(userRepository.findByIdWithGroupsRolesAndPermissions(999L)).thenReturn(Optional.empty());

            assertThrows(IllegalArgumentException.class, () -> service.getUserDetail(999L));
        }

        @Test
        @DisplayName("should map user group, roles, and permissions correctly")
        void success() {
            Permission p1 = Permission.builder().name("READ").friendlyName("Read Access").build();
            Permission p2 = Permission.builder().name("WRITE").friendlyName("Write Access").build();

            Role r1 = Role.builder().id(10L).roleName("ROLE_USER").roleDesc("Desc1").build();
            r1.setRolePermissions(Set.of(RolePermission.builder().role(r1).permission(p1).build()));

            Role r2 = Role.builder().id(11L).roleName("ROLE_GROUP").roleDesc("Desc2").build();
            r2.setRolePermissions(Set.of(RolePermission.builder().role(r2).permission(p2).build()));

            Group g1 = Group.builder().id(20L).name("GroupA").build();
            g1.setGroupRoles(Set.of(GroupRole.builder().group(g1).role(r2).build()));

            Users user = Users.builder()
                    .id(1L)
                    .username("alice")
                    .name("Alice")
                    .email("alice@test.com")
                    .enabled(true)
                    .build();

            Set<UserGroup> userGroups = new HashSet<>(List.of(UserGroup.builder().user(user).group(g1).build()));
            Set<UserRole> userRoles = new HashSet<>(List.of(UserRole.builder().user(user).role(r1).build()));
            user.setUserGroups(userGroups);
            user.setUserRoles(userRoles);

            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            AccessUserDetailResponse result = service.getUserDetail(1L);

            assertThat(result.id()).isEqualTo(1L);
            assertThat(result.groups()).hasSize(1);
            assertThat(result.groups().get(0).name()).isEqualTo("GroupA");
            assertThat(result.directRoles()).hasSize(1);
            assertThat(result.directRoles().get(0).name()).isEqualTo("ROLE_USER");
            assertThat(result.groupRoles()).hasSize(1);
            assertThat(result.groupRoles().get(0).name()).isEqualTo("ROLE_GROUP");
            assertThat(result.permissions()).hasSize(2);
        }
    }

    @Nested
    @DisplayName("the effective permissions of a user")
    class EffectivePermissions {

        private final Permission read = Permission.builder().id(1L).name("READ").build();
        private final Permission write = Permission.builder().id(2L).name("WRITE").build();
        private final Permission orders = Permission.builder().id(3L).name("URL_ORDERS").build();

        private Role role(long id, String name, boolean enabled, Permission... permissions) {
            Role role = Role.builder().id(id).roleName(name).enabled(enabled).build();
            Set<RolePermission> held = new HashSet<>();
            for (Permission permission : permissions) {
                held.add(RolePermission.builder().role(role).permission(permission).build());
            }
            role.setRolePermissions(held);
            return role;
        }

        private Users alice(Set<Role> own, Group group) {
            Users user = Users.builder().id(1L).username("alice").enabled(true).build();
            Set<UserRole> userRoles = new HashSet<>();
            own.forEach(role -> userRoles.add(UserRole.builder().user(user).role(role).build()));
            user.setUserRoles(userRoles);
            user.setUserGroups(group == null ? new HashSet<>()
                    : new HashSet<>(List.of(UserGroup.builder().user(user).group(group).build())));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));
            return user;
        }

        @Test
        @DisplayName("a permission taken out of a role when it was given is not listed, as the sign-in does not give it")
        void aPermissionTakenOutIsNotListed() {
            Role staff = role(10L, "ROLE_STAFF", true, read, write, orders);
            Role sales = role(11L, "ROLE_SALES", true, read, write, orders);
            Group group = Group.builder().id(20L).name("Sales").build();
            group.setGroupRoles(Set.of(GroupRole.builder().group(group).role(sales).build()));
            Users user = alice(Set.of(staff), group);
            UserRolePermission own = new UserRolePermission();
            own.setUser(user);
            own.setRole(staff);
            own.setPermission(read);
            when(userRolePermissionRepository.findByUserId(1L)).thenReturn(List.of(own));
            GroupRolePermission groups = new GroupRolePermission();
            groups.setGroup(group);
            groups.setRole(sales);
            groups.setPermission(orders);
            when(groupRolePermissionRepository.findByGroupIds(Set.of(20L))).thenReturn(List.of(groups));

            assertThat(service.getUserDetail(1L).permissions())
                    .extracting(permission -> permission.name() + " " + permission.source())
                    .containsExactlyInAnyOrder("READ direct", "URL_ORDERS group");
        }

        @Test
        @DisplayName("a role that is switched off gives nothing, and one given without a choice gives all of its permissions")
        void aRoleSwitchedOffGivesNothing() {
            alice(Set.of(role(10L, "ROLE_OFF", false, write), role(11L, "ROLE_ON", true, read)), null);

            assertThat(service.getUserDetail(1L).permissions()).extracting(permission -> permission.name())
                    .containsExactly("READ");
        }

        @Test
        @DisplayName("a group that is switched off gives nothing, and its roles are still told with that")
        void aGroupSwitchedOffGivesNothing() {
            Group off = Group.builder().id(20L).name("Sales").enabled(false).build();
            off.setGroupRoles(Set.of(GroupRole.builder().group(off).role(role(11L, "ROLE_SALES", true, write)).build()));
            alice(Set.of(role(10L, "ROLE_STAFF", true, read)), off);

            AccessUserDetailResponse detail = service.getUserDetail(1L);

            assertThat(detail.permissions()).extracting(permission -> permission.name()).containsExactly("READ");
            assertThat(detail.groupRoles()).containsExactly(
                    new AccessGroupRoleSourceResponse(11L, "ROLE_SALES", null, "group", true, "Sales", false));
        }
    }

    @Nested
    @DisplayName("updateUserGroups")
    class UpdateUserGroups {
        @Test
        @DisplayName("should update user groups successfully")
        void success() {
            Users user = Users.builder().id(1L).build();
            user.setUserGroups(new HashSet<>());
            Group group = Group.builder().id(10L).build();

            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            when(groupRepository.findById(10L)).thenReturn(Optional.of(group));

            UpdateUserGroupsRequest req = new UpdateUserGroupsRequest();
            req.setGroupIds(List.of(10L));

            AccessActionResponse res = service.updateUserGroups(1L, req);

            assertThat(res.success()).isTrue();
            verify(userRepository).save(user);
            assertThat(user.getUserGroups()).hasSize(1);
        }

        @Test
        @DisplayName("a group the user keeps stays the row it is: only the groups dropped and the new ones change")
        void keptGroupsStayTheRowsTheyAre() {
            Users user = Users.builder().id(1L).build();
            user.setUserGroups(new HashSet<>());
            UserGroup keptRow = UserGroup.builder().user(user).group(Group.builder().id(10L).build()).build();
            user.getUserGroups().add(keptRow);
            user.getUserGroups().add(UserGroup.builder().user(user).group(Group.builder().id(11L).build()).build());

            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            when(groupRepository.findById(12L)).thenReturn(Optional.of(Group.builder().id(12L).build()));

            UpdateUserGroupsRequest req = new UpdateUserGroupsRequest();
            req.setGroupIds(List.of(10L, 12L, 12L));

            assertThat(service.updateUserGroups(1L, req).success()).isTrue();

            assertThat(user.getUserGroups()).hasSize(2).anySatisfy(row -> assertThat(row).isSameAs(keptRow));
            assertThat(user.getUserGroups()).extracting(row -> row.getGroup().getId())
                    .containsExactlyInAnyOrder(10L, 12L);
            verify(groupRepository, never()).findById(10L);
        }
    }

    @Nested
    @DisplayName("updateUserDirectRoles")
    class UpdateUserDirectRoles {
        @Test
        @DisplayName("should assign explicit role and crud assignments")
        void explicitAssignments() {
            Users user = Users.builder().id(1L).build();
            user.setUserRoles(new HashSet<>());
            Role role = Role.builder().id(10L).roleName("ROLE_STAFF").build();
            Permission readPerm = Permission.builder().id(50L).name("READ").build();

            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            when(roleRepository.findById(10L)).thenReturn(Optional.of(role));
            when(permissionRepository.findByName("READ")).thenReturn(Optional.of(readPerm));

            AccessRoleAssignmentRequest assignment = new AccessRoleAssignmentRequest();
            assignment.setRoleId(10L);
            assignment.setCrudPermissions(List.of("READ"));
            assignment.setExtraPermissionIds(List.of());

            AccessRoleAssignmentsRequest request = new AccessRoleAssignmentsRequest();
            request.setRoleAssignments(List.of(assignment));

            AccessActionResponse res = service.updateUserDirectRoles(1L, request);

            assertThat(res.success()).isTrue();
            verify(userRolePermissionRepository).save(any(UserRolePermission.class));
            verify(userRepository).save(user);
        }

        @Test
        @DisplayName("should assign roles and copy its crud permissions when assignments are null")
        void nullAssignments() {
            Users user = Users.builder().id(1L).build();
            user.setUserRoles(new HashSet<>());
            Permission readPerm = Permission.builder().id(50L).name("READ").build();
            Role role = Role.builder().id(10L).roleName("ROLE_STAFF").build();
            role.setRolePermissions(Set.of(RolePermission.builder().role(role).permission(readPerm).build()));

            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            when(roleRepository.findById(10L)).thenReturn(Optional.of(role));

            AccessRoleAssignmentsRequest request = new AccessRoleAssignmentsRequest();
            request.setRoleIds(List.of(10L));

            AccessActionResponse res = service.updateUserDirectRoles(1L, request);

            assertThat(res.success()).isTrue();
            verify(userRolePermissionRepository).save(any(UserRolePermission.class));
            verify(userRepository).save(user);
        }

        private AccessRoleAssignmentsRequest staffWith(List<String> cruds, List<Long> others) {
            AccessRoleAssignmentRequest assignment = new AccessRoleAssignmentRequest();
            assignment.setRoleId(10L);
            assignment.setCrudPermissions(cruds);
            assignment.setExtraPermissionIds(others);
            AccessRoleAssignmentsRequest request = new AccessRoleAssignmentsRequest();
            request.setRoleAssignments(List.of(assignment));
            return request;
        }

        private Role staff(Permission... held) {
            Role role = Role.builder().id(10L).roleName("ROLE_STAFF").build();
            role.setRolePermissions(Stream.of(held).map(permission ->
                    RolePermission.builder().role(role).permission(permission).build()).collect(Collectors.toSet()));
            when(roleRepository.findById(10L)).thenReturn(Optional.of(role));
            return role;
        }

        @Test
        @DisplayName("a role whose chosen permissions are all gone is refused: without a choice it would give all of its own")
        void aChoiceThatIsGoneIsRefused() {
            Users user = Users.builder().id(1L).username("alice").build();
            user.setUserRoles(new HashSet<>());
            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            Group group = Group.builder().id(2L).name("Sales").build();
            when(groupRepository.findById(2L)).thenReturn(Optional.of(group));
            staff(Permission.builder().id(3L).name("DELETE_ALL").build());
            when(permissionRepository.findByName(any())).thenReturn(Optional.empty());
            when(permissionRepository.findById(9L)).thenReturn(Optional.empty());
            AccessRoleAssignmentsRequest gone = staffWith(List.of("READ"), List.of(9L));

            assertThat(assertThrows(IllegalArgumentException.class, () -> service.updateUserDirectRoles(1L, gone)))
                    .hasMessageContaining("Choose at least one permission for role ROLE_STAFF");
            assertThat(assertThrows(IllegalArgumentException.class, () -> service.updateGroupRoles(2L, gone)))
                    .hasMessageContaining("Choose at least one permission for role ROLE_STAFF");
            verify(userRepository, never()).save(any());
            verify(groupRepository, never()).save(any());

            staff();
            assertThat(service.updateUserDirectRoles(1L, gone).success()).as("a role that has none gives none").isTrue();
        }

        @Test
        @DisplayName("the record of an assignment says the permissions each role is given with, all of its own without a choice")
        void theRecordSaysThePermissions() {
            CentralAuditFacade facade = mock(CentralAuditFacade.class);
            service.setCentralAuditFacade(facade);
            Permission read = Permission.builder().id(1L).name("READ").build();
            Permission orders = Permission.builder().id(3L).name("URL_ORDERS").build();
            staff(read, orders);
            Users user = Users.builder().id(1L).username("alice").build();
            user.setUserRoles(new HashSet<>());
            when(userRepository.findById(1L)).thenReturn(Optional.of(user));
            Group group = Group.builder().id(2L).name("Sales").build();
            when(groupRepository.findById(2L)).thenReturn(Optional.of(group));
            when(permissionRepository.findByName("READ")).thenReturn(Optional.of(read), Optional.empty());
            when(permissionRepository.findById(3L)).thenReturn(Optional.of(orders));

            service.updateUserDirectRoles(1L, staffWith(List.of("READ"), List.of()));
            service.updateGroupRoles(2L, staffWith(List.of("READ"), List.of(3L)));
            service.updateGroupRoles(2L, staffWithout());

            ArgumentCaptor<AuditRecord> records = ArgumentCaptor.forClass(AuditRecord.class);
            verify(facade, times(3)).recordAsync(records.capture());
            assertThat(records.getAllValues()).extracting(record -> record.getDetails().get("permissions"))
                    .containsExactly(Map.of("ROLE_STAFF", List.of("READ")), Map.of("ROLE_STAFF", List.of("URL_ORDERS")), null);
        }

        private AccessRoleAssignmentsRequest staffWithout() {
            AccessRoleAssignmentsRequest request = new AccessRoleAssignmentsRequest();
            request.setRoleAssignments(List.of());
            return request;
        }
    }

    @Nested
    @DisplayName("groups and roles endpoints")
    class GroupsAndRoles {
        @Test
        @DisplayName("should return group detail and members")
        void groupDetail() {
            Group group = Group.builder().id(10L).name("GroupA").build();
            group.setGroupRoles(Set.of());
            when(groupRepository.findById(10L)).thenReturn(Optional.of(group));

            Users member = Users.builder().id(1L).username("alice").build();
            member.setUserGroups(new HashSet<>(List.of(UserGroup.builder().user(member).group(group).build())));
            when(userRepository.findMembersOfGroup(10L)).thenReturn(List.of(member));

            AccessGroupDetailResponse res = service.getGroupDetail(10L);

            assertThat(res.id()).isEqualTo(10L);
            assertThat(res.members()).hasSize(1);
            assertThat(res.members().get(0).username()).isEqualTo("alice");
        }

        @Test
        @DisplayName("should return role detail and direct users")
        void roleDetail() {
            Role role = Role.builder().id(5L).roleName("ROLE_USER").build();
            role.setRolePermissions(Set.of());
            when(roleService.getRole(5L)).thenReturn(role);

            Users user = Users.builder().id(1L).username("alice").build();
            UserRole ur = UserRole.builder().user(user).role(role).build();
            when(userRoleRepository.findByRoleIdWithUser(5L)).thenReturn(List.of(ur));

            AccessRoleDetailResponse res = service.getRoleDetail(5L);

            assertThat(res.id()).isEqualTo(5L);
            assertThat(res.directUsers()).hasSize(1);
            assertThat(res.directUsers().get(0).username()).isEqualTo("alice");
        }
    }

    @Nested
    @DisplayName("getAllRolesSimple")
    class GetAllRolesSimple {
        @Test
        @DisplayName("should separate CRUD permissions from extra permissions")
        void separation() {
            Permission read = Permission.builder().id(1L).name("READ").build();
            Permission custom = Permission.builder().id(2L).name("CUSTOM").friendlyName("F").build();

            Role role = Role.builder().id(10L).roleName("ROLE_USER").build();
            role.setRolePermissions(Set.of(
                    RolePermission.builder().role(role).permission(read).build(),
                    RolePermission.builder().role(role).permission(custom).build()
            ));

            when(roleRepository.findAllWithPermissions()).thenReturn(List.of(role));

            List<AccessRoleOptionResponse> res = service.getAllRolesSimple();

            assertThat(res).hasSize(1);
            assertThat(res.get(0).crudPermissions()).containsExactly("READ");
            assertThat(res.get(0).extraPermissions()).hasSize(1);
            assertThat(res.get(0).extraPermissions().get(0).name()).isEqualTo("CUSTOM");
        }
    }

    @Nested
    @DisplayName("cruds and helper query tests")
    class HelperQuery {
        @Test
        @DisplayName("should fetch user role cruds")
        void userRoleCruds() {
            Permission read = Permission.builder().name("READ").build();
            UserRolePermission urp = new UserRolePermission();
            urp.setPermission(read);

            when(userRolePermissionRepository.findByUserIdAndRoleId(1L, 10L)).thenReturn(List.of(urp));

            List<String> res = service.getUserRoleCruds(1L, 10L);

            assertThat(res).containsExactly("READ");
        }

        @Test
        @DisplayName("should fetch group role cruds")
        void groupRoleCruds() {
            Permission write = Permission.builder().name("WRITE").build();
            GroupRolePermission grp = new GroupRolePermission();
            grp.setPermission(write);

            when(groupRolePermissionRepository.findByGroupIdAndRoleId(2L, 20L)).thenReturn(List.of(grp));

            List<String> res = service.getGroupRoleCruds(2L, 20L);

            assertThat(res).containsExactly("WRITE");
        }

        @Test
        @DisplayName("a role given without a choice of permissions gives all of its own, as a sign-in does")
        void aRoleGivenWithoutAChoice() {
            Role given = roleWith(10L, "READ", "WRITE", "URL_ORDERS");
            Group group = Group.builder().id(2L).name("Sales").build();
            group.getGroupRoles().add(GroupRole.builder().group(group).role(given).build());
            when(groupRepository.findByIdWithRoles(2L)).thenReturn(Optional.of(group));
            when(userRoleRepository.findByUserIdWithRole(1L)).thenReturn(
                    List.of(UserRole.builder().role(roleWith(11L, "DELETE")).build(), UserRole.builder().role(given).build()));

            assertThat(service.getGroupRoleCruds(2L, 10L)).containsExactlyInAnyOrder("READ", "WRITE", "URL_ORDERS");
            assertThat(service.getUserRoleCruds(1L, 10L)).containsExactlyInAnyOrder("READ", "WRITE", "URL_ORDERS");
        }

        @Test
        @DisplayName("a role that is not given has no permissions here")
        void aRoleThatIsNotGiven() {
            when(groupRepository.findByIdWithRoles(2L)).thenReturn(Optional.of(Group.builder().id(2L).name("Sales").build()));
            when(userRoleRepository.findByUserIdWithRole(1L)).thenReturn(List.of());

            assertThat(service.getGroupRoleCruds(2L, 10L)).isEmpty();
            assertThat(service.getUserRoleCruds(1L, 10L)).isEmpty();
        }

        private Role roleWith(long id, String... permissionNames) {
            Role role = Role.builder().id(id).roleName("ROLE_" + id).build();
            role.setRolePermissions(Stream.of(permissionNames)
                    .map(name -> RolePermission.builder().role(role)
                            .permission(Permission.builder().id((long) name.hashCode()).name(name).build()).build())
                    .collect(Collectors.toSet()));
            return role;
        }
    }

    @Test
    @DisplayName("each change of an assignment is told to the open sessions")
    void eachAssignmentIsToldToTheOpenSessions() {
        Users user = Users.builder().id(1L).username("alice").build();
        user.setUserGroups(new HashSet<>());
        user.setUserRoles(new HashSet<>());
        Group group = Group.builder().id(2L).name("staff").build();
        group.setGroupRoles(new HashSet<>());
        when(userRepository.findById(1L)).thenReturn(Optional.of(user));
        when(groupRepository.findById(2L)).thenReturn(Optional.of(group));
        ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);
        service.setApplicationEventPublisher(publisher);
        UpdateUserGroupsRequest groups = new UpdateUserGroupsRequest();
        groups.setGroupIds(List.of());
        AccessRoleAssignmentsRequest roles = new AccessRoleAssignmentsRequest();
        roles.setRoleAssignments(List.of());

        service.updateUserGroups(1L, groups);
        service.updateUserDirectRoles(1L, roles);
        service.updateGroupRoles(2L, roles);

        verify(publisher, times(3)).publishEvent(any(UserAuthoritiesChangedEvent.class));
    }

    @Test
    @DisplayName("the policies in the way of an automatic policy are told, and failing to look for them is no failure of the change")
    void thePoliciesInTheWayAreTold() {
        when(roleService.policiesBlockingAutomaticPolicy(1L)).thenReturn(List.of("deny-one"));
        when(roleService.policiesBlockingAutomaticPolicy(2L)).thenThrow(new IllegalStateException("unreadable"));

        assertThat(service.policiesBlockingAutomaticPolicy(1L)).containsExactly("deny-one");
        assertThat(service.policiesBlockingAutomaticPolicy(2L)).isEmpty();
    }

    @Test
    @DisplayName("who keeps the permissions a role loses is told, and failing to look for them is no failure of the change")
    void whoKeepsThePermissionsIsTold() {
        RoleService.KeptGrant kept = new RoleService.KeptGrant("DELETE", List.of("Sales"), List.of("alice"));
        UpdateRolePermissionsRequest request = new UpdateRolePermissionsRequest();
        request.setPermissionIds(List.of(1L));
        when(roleService.grantsKeptWithout(1L, List.of(1L))).thenReturn(List.of(kept));
        when(roleService.grantsKeptWithout(2L, List.of(1L))).thenThrow(new IllegalStateException("unreadable"));

        assertThat(service.grantsKeptWithout(1L, request)).containsExactly(kept);
        assertThat(service.grantsKeptWithout(2L, request)).isEmpty();
    }
}
