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

import io.contexa.contexacommon.entity.*;
import io.contexa.contexacommon.repository.GroupRolePermissionRepository;
import io.contexa.contexacommon.repository.RolePermissionRepository;
import io.contexa.contexacommon.repository.UserRolePermissionRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;

import java.util.*;

/**
 * Central authority resolver that builds the complete set of granted authorities
 * for a user, respecting CRUD permission selections per user-role and group-role.
 */
@Slf4j
public class AuthorityResolver {

    private final UserRolePermissionRepository userRolePermissionRepository;
    private final GroupRolePermissionRepository groupRolePermissionRepository;
    private final RolePermissionRepository rolePermissionRepository;
    private final RoleHierarchy roleHierarchy;

    public AuthorityResolver(UserRolePermissionRepository userRolePermissionRepository,
                             GroupRolePermissionRepository groupRolePermissionRepository,
                             RoleHierarchy roleHierarchy) {
        this(userRolePermissionRepository, groupRolePermissionRepository, null, roleHierarchy);
    }

    public AuthorityResolver(UserRolePermissionRepository userRolePermissionRepository,
                             GroupRolePermissionRepository groupRolePermissionRepository,
                             RolePermissionRepository rolePermissionRepository,
                             RoleHierarchy roleHierarchy) {
        this.userRolePermissionRepository = userRolePermissionRepository;
        this.groupRolePermissionRepository = groupRolePermissionRepository;
        this.rolePermissionRepository = rolePermissionRepository;
        this.roleHierarchy = roleHierarchy;
    }

    /**
     * Resolve all authorities for a user:
     * 1. Direct roles -> UserRolePermission (selected CRUDs only)
     * 2. Group-inherited roles -> GroupRolePermission (selected CRUDs only); a group that is switched off gives nothing
     * 3. Role hierarchy expansion: it adds the roles below, not the permissions of those roles
     */
    public Set<GrantedAuthority> resolveAuthorities(Users user) {
        Set<GrantedAuthority> authorities = new HashSet<>();
        enabledRoles(user).forEach(held -> authorities.add(new RoleAuthority(held.role())));
        permissionGrants(user).forEach(grant -> authorities.add(new PermissionAuthority(grant.permission())));

        Collection<? extends GrantedAuthority> expanded = roleHierarchy.getReachableGrantedAuthorities(authorities);

        return new HashSet<>(expanded);
    }

    /** A permission a user has by a role, and the group the role came by: {@code null} for a role of the user's own. */
    public record PermissionGrant(Role role, Group group, Permission permission) {
    }

    private record HeldRole(Role role, Group group) {
    }

    /**
     * The permissions the roles of a user give, as a sign-in grants them: the ones chosen when the role was given to the
     * user or the group, all of the role's own when none was chosen, and none of a role or a group that is switched off.
     * The roles of the user come before those of the groups. A screen that says what a user may do reads this, so that it
     * says what the user gets.
     */
    public List<PermissionGrant> permissionGrants(Users user) {
        Map<Long, List<UserRolePermission>> userPermissionsByRole = loadUserPermissionsByRole(user);
        Map<Long, Map<Long, List<GroupRolePermission>>> groupPermissionsByGroupAndRole =
                loadGroupPermissionsByGroupAndRole(user);
        Map<Long, List<RolePermission>> rolePermissionsByRole = loadRolePermissionsByRole(user);

        List<PermissionGrant> grants = new ArrayList<>();
        for (HeldRole held : enabledRoles(user)) {
            Long roleId = held.role().getId();
            List<Permission> chosen = held.group() == null
                    ? userPermissionsByRole.getOrDefault(roleId, Collections.emptyList()).stream()
                            .map(UserRolePermission::getPermission).toList()
                    : groupPermissionsByGroupAndRole.getOrDefault(held.group().getId(), Collections.emptyMap())
                            .getOrDefault(roleId, Collections.emptyList()).stream()
                            .map(GroupRolePermission::getPermission).toList();
            List<Permission> given = !chosen.isEmpty() ? chosen
                    : rolePermissionsByRole.getOrDefault(roleId, Collections.emptyList()).stream()
                            .map(RolePermission::getPermission).toList();
            given.stream()
                    .filter(Objects::nonNull)
                    .forEach(permission -> grants.add(new PermissionGrant(held.role(), held.group(), permission)));
        }
        return grants;
    }

    /** The roles that are switched on, the user's own first and then the ones of each group that is switched on. */
    private static List<HeldRole> enabledRoles(Users user) {
        List<HeldRole> held = new ArrayList<>();
        Optional.ofNullable(user.getUserRoles())
                .orElse(Collections.emptySet()).stream()
                .map(UserRole::getRole)
                .filter(Objects::nonNull)
                .filter(Role::isEnabled)
                .forEach(role -> held.add(new HeldRole(role, null)));
        Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet()).stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .filter(Group::isEnabled)
                .forEach(group -> Optional.ofNullable(group.getGroupRoles())
                        .orElse(Collections.emptySet()).stream()
                        .map(GroupRole::getRole)
                        .filter(Objects::nonNull)
                        .filter(Role::isEnabled)
                        .forEach(role -> held.add(new HeldRole(role, group))));
        return held;
    }

    private Map<Long, List<UserRolePermission>> loadUserPermissionsByRole(Users user) {
        if (user == null || user.getId() == null) {
            return Collections.emptyMap();
        }
        List<UserRolePermission> permissions = userRolePermissionRepository.findByUserId(user.getId());
        Map<Long, List<UserRolePermission>> byRole = new HashMap<>();
        for (UserRolePermission permission : permissions) {
            Long roleId = permission.getRole() != null ? permission.getRole().getId() : null;
            if (roleId != null) {
                byRole.computeIfAbsent(roleId, ignored -> new ArrayList<>()).add(permission);
            }
        }
        return byRole;
    }

    private Map<Long, Map<Long, List<GroupRolePermission>>> loadGroupPermissionsByGroupAndRole(Users user) {
        if (user == null) {
            return Collections.emptyMap();
        }
        Set<Long> groupIds = new HashSet<>();
        Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet()).stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .map(Group::getId)
                .filter(Objects::nonNull)
                .forEach(groupIds::add);

        if (groupIds.isEmpty()) {
            return Collections.emptyMap();
        }

        List<GroupRolePermission> permissions = groupRolePermissionRepository.findByGroupIds(groupIds);
        Map<Long, Map<Long, List<GroupRolePermission>>> byGroupAndRole = new HashMap<>();
        for (GroupRolePermission permission : permissions) {
            Long groupId = permission.getGroup() != null ? permission.getGroup().getId() : null;
            Long roleId = permission.getRole() != null ? permission.getRole().getId() : null;
            if (groupId != null && roleId != null) {
                byGroupAndRole
                        .computeIfAbsent(groupId, ignored -> new HashMap<>())
                        .computeIfAbsent(roleId, ignored -> new ArrayList<>())
                        .add(permission);
            }
        }
        return byGroupAndRole;
    }

    private Map<Long, List<RolePermission>> loadRolePermissionsByRole(Users user) {
        Set<Long> roleIds = collectRoleIds(user);
        if (roleIds.isEmpty()) {
            return Collections.emptyMap();
        }

        List<RolePermission> permissions = rolePermissionRepository != null
                ? rolePermissionRepository.findByRoleIds(roleIds)
                : collectLoadedRolePermissions(user);
        Map<Long, List<RolePermission>> byRole = new HashMap<>();
        for (RolePermission permission : permissions) {
            Long roleId = permission.getRole() != null ? permission.getRole().getId() : null;
            if (roleId != null) {
                byRole.computeIfAbsent(roleId, ignored -> new ArrayList<>()).add(permission);
            }
        }
        return byRole;
    }

    private List<RolePermission> collectLoadedRolePermissions(Users user) {
        if (user == null) {
            return Collections.emptyList();
        }
        List<RolePermission> permissions = new ArrayList<>();
        Optional.ofNullable(user.getUserRoles())
                .orElse(Collections.emptySet()).stream()
                .map(UserRole::getRole)
                .filter(Objects::nonNull)
                .forEach(role -> permissions.addAll(Optional.ofNullable(role.getRolePermissions())
                        .orElse(Collections.emptySet())));

        Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet()).stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .flatMap(group -> Optional.ofNullable(group.getGroupRoles())
                        .orElse(Collections.emptySet()).stream())
                .map(GroupRole::getRole)
                .filter(Objects::nonNull)
                .forEach(role -> permissions.addAll(Optional.ofNullable(role.getRolePermissions())
                        .orElse(Collections.emptySet())));
        return permissions;
    }

    private Set<Long> collectRoleIds(Users user) {
        Set<Long> roleIds = new HashSet<>();
        if (user == null) {
            return roleIds;
        }

        Optional.ofNullable(user.getUserRoles())
                .orElse(Collections.emptySet()).stream()
                .map(UserRole::getRole)
                .filter(Objects::nonNull)
                .map(Role::getId)
                .filter(Objects::nonNull)
                .forEach(roleIds::add);

        Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet()).stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .flatMap(group -> Optional.ofNullable(group.getGroupRoles())
                        .orElse(Collections.emptySet()).stream())
                .map(GroupRole::getRole)
                .filter(Objects::nonNull)
                .map(Role::getId)
                .filter(Objects::nonNull)
                .forEach(roleIds::add);

        return roleIds;
    }
}
