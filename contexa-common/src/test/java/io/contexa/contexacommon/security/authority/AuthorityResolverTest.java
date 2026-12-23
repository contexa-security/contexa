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
package io.contexa.contexacommon.security.authority;

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.GroupRolePermission;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.UserRole;
import io.contexa.contexacommon.entity.UserRolePermission;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.GroupRolePermissionRepository;
import io.contexa.contexacommon.repository.UserRolePermissionRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A sign-in and a screen that says what a user may do read the permissions of the roles in the same place: the ones
 * chosen when a role was given, all of the role's when none was chosen, and none of a role or a group switched off.
 */
class AuthorityResolverTest {

    private final UserRolePermissionRepository ofUsers = mock(UserRolePermissionRepository.class);
    private final GroupRolePermissionRepository ofGroups = mock(GroupRolePermissionRepository.class);
    private final AuthorityResolver resolver = new AuthorityResolver(ofUsers, ofGroups, noHierarchy());

    private final Permission read = Permission.builder().id(1L).name("READ").build();
    private final Permission write = Permission.builder().id(2L).name("WRITE").build();
    private final Permission orders = Permission.builder().id(3L).name("url.orders").build();

    @Test
    @DisplayName("the permissions chosen when a role was given are the ones a sign-in grants and a screen lists")
    void thePermissionsChosenAreGranted() {
        Role staff = role(10L, "ROLE_STAFF", true, read, write);
        Role sales = role(11L, "ROLE_SALES", true, read, orders);
        Role off = role(12L, "ROLE_OFF", false, write);
        Group group = Group.builder().id(20L).name("Sales").build();
        group.setGroupRoles(Set.of(GroupRole.builder().group(group).role(sales).build()));
        Users user = Users.builder().id(1L).username("alice").build();
        user.setUserRoles(new LinkedHashSet<>(List.of(UserRole.builder().user(user).role(staff).build(),
                UserRole.builder().user(user).role(off).build())));
        user.setUserGroups(Set.of(UserGroup.builder().user(user).group(group).build()));
        UserRolePermission chosen = new UserRolePermission();
        chosen.setUser(user);
        chosen.setRole(staff);
        chosen.setPermission(read);
        when(ofUsers.findByUserId(1L)).thenReturn(List.of(chosen));
        GroupRolePermission chosenForTheGroup = new GroupRolePermission();
        chosenForTheGroup.setGroup(group);
        chosenForTheGroup.setRole(sales);
        chosenForTheGroup.setPermission(orders);
        when(ofGroups.findByGroupIds(Set.of(20L))).thenReturn(List.of(chosenForTheGroup));

        assertThat(resolver.permissionGrants(user))
                .extracting(grant -> grant.role().getRoleName() + " " + (grant.group() == null ? "own" : grant.group().getName())
                        + " " + grant.permission().getName())
                .containsExactly("ROLE_STAFF own READ", "ROLE_SALES Sales url.orders");
        assertThat(resolver.resolveAuthorities(user)).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_STAFF", "READ", "ROLE_SALES", "URL.ORDERS");
    }

    @Test
    @DisplayName("a role given without a choice gives all of its permissions")
    void aRoleGivenWithoutAChoice() {
        Users user = Users.builder().id(1L).username("alice").build();
        user.setUserRoles(Set.of(UserRole.builder().user(user).role(role(10L, "ROLE_STAFF", true, read, write)).build()));
        user.setUserGroups(Set.of());
        when(ofUsers.findByUserId(1L)).thenReturn(List.of());

        assertThat(resolver.permissionGrants(user)).extracting(grant -> grant.permission().getName())
                .containsExactlyInAnyOrder("READ", "WRITE");
    }

    @Test
    @DisplayName("a group that is switched off gives neither its roles nor their permissions")
    void aGroupSwitchedOffGivesNothing() {
        Role sales = role(11L, "ROLE_SALES", true, read, orders);
        Group group = Group.builder().id(20L).name("Sales").enabled(false).build();
        group.setGroupRoles(Set.of(GroupRole.builder().group(group).role(sales).build()));
        Users user = Users.builder().id(1L).username("alice").build();
        user.setUserRoles(Set.of(UserRole.builder().user(user).role(role(10L, "ROLE_STAFF", true, write)).build()));
        user.setUserGroups(Set.of(UserGroup.builder().user(user).group(group).build()));

        assertThat(resolver.resolveAuthorities(user)).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_STAFF", "WRITE");
        assertThat(user.getRoleNames()).containsExactly("ROLE_STAFF");
        assertThat(user.getPermissionNames()).containsExactly("WRITE");

        group.setEnabled(true);
        assertThat(resolver.resolveAuthorities(user)).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_STAFF", "WRITE", "ROLE_SALES", "READ", "URL.ORDERS");
    }

    @Test
    @DisplayName("a role that is switched off is not among the names of the user's roles, nor are its permissions")
    void aRoleSwitchedOffIsNotNamed() {
        Role off = role(12L, "ROLE_OFF", false, orders);
        Group group = Group.builder().id(20L).name("Sales").build();
        group.setGroupRoles(Set.of(GroupRole.builder().group(group).role(off).build(),
                GroupRole.builder().group(group).role(role(11L, "ROLE_SALES", true, read)).build()));
        Users user = Users.builder().id(1L).username("alice").build();
        user.setUserRoles(new LinkedHashSet<>(List.of(
                UserRole.builder().user(user).role(role(10L, "ROLE_STAFF", true, read, write)).build(),
                UserRole.builder().user(user).role(role(13L, "ROLE_FORMER", false, orders)).build())));
        user.setUserGroups(Set.of(UserGroup.builder().user(user).group(group).build()));

        assertThat(user.getRoleNames()).containsExactly("ROLE_SALES", "ROLE_STAFF");
        assertThat(user.getPermissionNames()).containsExactly("READ", "WRITE");
    }

    private static Role role(long id, String name, boolean enabled, Permission... permissions) {
        Role role = Role.builder().id(id).roleName(name).enabled(enabled).build();
        role.setRolePermissions(Arrays.stream(permissions)
                .map(permission -> RolePermission.builder().role(role).permission(permission).build())
                .collect(Collectors.toSet()));
        return role;
    }

    private static ReloadableRoleHierarchy noHierarchy() {
        ReloadableRoleHierarchy hierarchy = new ReloadableRoleHierarchy();
        hierarchy.setHierarchy("");
        return hierarchy;
    }
}
