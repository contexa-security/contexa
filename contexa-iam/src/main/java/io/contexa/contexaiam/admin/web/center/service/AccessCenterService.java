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

import java.util.Objects;

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.auth.service.AdminChangeAudit;
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.GroupRolePermission;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.UserRole;
import io.contexa.contexacommon.entity.UserRolePermission;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.GroupRolePermissionRepository;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.repository.UserRolePermissionRepository;
import io.contexa.contexacommon.repository.UserRoleRepository;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexacommon.security.UserAuthoritiesChangedEvent;
import io.contexa.contexacommon.security.authority.AuthorityResolver;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessActionResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessCenterStats;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessGroupDetailResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessGroupReferenceResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessGroupRoleSourceResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessGroupSummaryResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessPageResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessPermissionSourceResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessPermissionSummaryResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleAssignmentRequest;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleAssignmentsRequest;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleDetailResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleListResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleOptionResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRolePermissionCheckResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleSourceResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessRoleSummaryResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessUserDetailResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessUserMemberResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.AccessUserSummaryResponse;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.UpdateRolePermissionsRequest;
import io.contexa.contexaiam.admin.web.center.dto.AccessCenterDtos.UpdateUserGroupsRequest;
import java.text.MessageFormat;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.stream.Stream;
import lombok.extern.slf4j.Slf4j;
import lombok.RequiredArgsConstructor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

@RequiredArgsConstructor
@Slf4j
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
public class AccessCenterService implements ApplicationEventPublisherAware {

    private final UserRepository userRepository;
    private final UserRoleRepository userRoleRepository;
    private final GroupRepository groupRepository;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final RoleService roleService;
    private final UserRolePermissionRepository userRolePermissionRepository;
    private final GroupRolePermissionRepository groupRolePermissionRepository;
    private final LastAdministratorGuard lastAdministratorGuard;
    /** A role assignment of the access center is audited; without the facade nothing is recorded. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;
    /** The words of a refusal in the language of the page; without it they are said in English. */
    private MessageSource messageSource;

    /** The actions of the access center's role assignments. */
    static final String USER_GROUPS_ASSIGNED = "USER_GROUPS_ASSIGNED";
    static final String USER_ROLES_ASSIGNED = "USER_ROLES_ASSIGNED";
    static final String GROUP_ROLES_ASSIGNED = "GROUP_ROLES_ASSIGNED";

    /** Tells the open sessions that what accounts may do has changed; without it they learn of it at the next sign-in. */
    private ApplicationEventPublisher eventPublisher;

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher eventPublisher) {
        this.eventPublisher = eventPublisher;
    }

    /** Said in the transaction of the change: the listeners run once it has committed. */
    private void authoritiesChanged() {
        if (eventPublisher != null) {
            eventPublisher.publishEvent(new UserAuthoritiesChangedEvent());
        }
    }

    /** Records the role assignments of the access center. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    public void setMessageSource(MessageSource messageSource) {
        this.messageSource = messageSource;
    }

    private String msg(String key, String fallback, Object... args) {
        return messageSource == null ? MessageFormat.format(fallback, args)
                : messageSource.getMessage(key, args, fallback, LocaleContextHolder.getLocale());
    }

    private IllegalArgumentException noSuchUser(Long id) {
        return new IllegalArgumentException(msg("msg.user.not.found.id", "User not found with ID: {0}", String.valueOf(id)));
    }

    private IllegalArgumentException noSuchGroup(Long id) {
        return new IllegalArgumentException(
                msg("msg.group.not.found.id", "Group not found with ID: {0}", String.valueOf(id)));
    }

    private IllegalArgumentException noSuchRole(Long id) {
        return new IllegalArgumentException(msg("msg.role.not.found.id", "Role not found with ID: {0}", String.valueOf(id)));
    }

    private void auditAssignment(String action, String target, String idKey, Long id, String listKey,
                                 List<String> names) {
        auditAssignment(action, target, idKey, id, listKey, names, Map.of());
    }

    /** @param permissions what each role was given with, by the name of the role; empty when no role was given */
    private void auditAssignment(String action, String target, String idKey, Long id, String listKey,
                                 List<String> names, Map<String, List<String>> permissions) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put(idKey, id);
        details.put(listKey, names);
        if (!permissions.isEmpty()) {
            details.put("permissions", permissions);
        }
        audit.record(AuditEventCategory.ROLE_ASSIGNMENT_CHANGED, action, target, details);
    }

    private static <T> List<String> names(Collection<T> items, Function<T, String> name) {
        return items == null ? List.of() : items.stream().map(name).filter(Objects::nonNull).sorted().toList();
    }

    public AccessCenterStats getStats() {
        return new AccessCenterStats(
                userRepository.count(),
                groupRepository.count(),
                roleRepository.count(),
                permissionRepository.count()
        );
    }

    public AccessPageResponse<AccessUserSummaryResponse> searchUsers(String keyword, Pageable pageable) {
        Page<Users> page;
        if (keyword != null && !keyword.isBlank()) {
            String text = keyword.trim();
            page = userRepository
                    .findByUsernameContainingIgnoreCaseOrNameContainingIgnoreCaseOrEmailContainingIgnoreCase(
                            text, text, text, pageable);
        } else {
            page = userRepository.findAll(pageable);
        }

        List<AccessUserSummaryResponse> content = page.getContent().stream()
                .map(u -> new AccessUserSummaryResponse(
                        u.getId(),
                        u.getUsername(),
                        u.getName(),
                        u.getEmail(),
                        u.isEnabled(),
                        u.getDepartment()
                ))
                .toList();

        return new AccessPageResponse<>(content, page.getTotalElements(), page.getTotalPages());
    }

    public AccessUserDetailResponse getUserDetail(Long userId) {
        log.debug("[AccessCenterController] findByIdWithGroupsRolesAndPermissions userId={}", userId);
        Users user = userRepository.findByIdWithGroupsRolesAndPermissions(userId)
                .orElseThrow(() -> noSuchUser(userId));

        List<AccessGroupReferenceResponse> groups = user.getUserGroups().stream()
                .map(ug -> new AccessGroupReferenceResponse(
                        ug.getGroup().getId(),
                        ug.getGroup().getName()
                ))
                .toList();

        List<AccessRoleSourceResponse> directRoles = user.getUserRoles().stream()
                .map(ur -> new AccessRoleSourceResponse(
                        ur.getRole().getId(),
                        ur.getRole().getRoleName(),
                        ur.getRole().getRoleDesc(),
                        "direct"
                ))
                .toList();

        List<AccessGroupRoleSourceResponse> groupRoles = user.getUserGroups().stream()
                .flatMap(ug -> ug.getGroup().getGroupRoles().stream()
                        .map(gr -> new AccessGroupRoleSourceResponse(
                                gr.getRole().getId(),
                                gr.getRole().getRoleName(),
                                gr.getRole().getRoleDesc(),
                                "group",
                                gr.getRole().isEnabled(),
                                ug.getGroup().getName(),
                                ug.getGroup().isEnabled()
                        )))
                .toList();

        // What a sign-in grants, which is not every permission of the roles: some were left out when a role was given.
        Set<String> seenPermNames = new HashSet<>();
        List<AccessPermissionSourceResponse> permissions = new AuthorityResolver(
                userRolePermissionRepository, groupRolePermissionRepository, null).permissionGrants(user).stream()
                .filter(grant -> seenPermNames.add(grant.permission().getName()))
                .map(grant -> new AccessPermissionSourceResponse(
                        grant.permission().getName(),
                        grant.permission().getFriendlyName(),
                        grant.group() == null ? "direct" : "group"
                ))
                .toList();

        return new AccessUserDetailResponse(
                user.getId(),
                user.getUsername(),
                user.getName(),
                user.getEmail(),
                user.getDepartment(),
                user.isEnabled(),
                groups,
                directRoles,
                groupRoles,
                permissions
        );
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public AccessActionResponse updateUserGroups(Long userId, UpdateUserGroupsRequest request) {
        lastAdministratorGuard.serializeChanges();
        List<Long> groupIds = request.groupIdsOrEmpty();
        Users user = userRepository.findById(userId)
                .orElseThrow(() -> noSuchUser(userId));
        boolean wasActiveAdministrator = lastAdministratorGuard.activeAdministrator(user);

        // A group the user keeps stays the row it is. Dropped and made again under the same key, it would meet itself in
        // the session as soon as a query flushes, and the check of the last administrator below runs one.
        Set<Long> desiredGroupIds = new HashSet<>(groupIds);
        user.getUserGroups().removeIf(userGroup -> !desiredGroupIds.contains(userGroup.getGroup().getId()));
        Set<Long> keptGroupIds = new HashSet<>();
        user.getUserGroups().forEach(userGroup -> keptGroupIds.add(userGroup.getGroup().getId()));
        desiredGroupIds.stream().filter(gid -> !keptGroupIds.contains(gid)).forEach(gid -> {
            Group group = groupRepository.findById(gid)
                    .orElseThrow(() -> noSuchGroup(gid));
            user.getUserGroups().add(UserGroup.builder().user(user).group(group).build());
        });
        lastAdministratorGuard.refuseLosingTheLast(user, wasActiveAdministrator);
        userRepository.save(user);
        authoritiesChanged();
        auditAssignment(USER_GROUPS_ASSIGNED, user.getUsername(), "userId", userId, "groups",
                names(user.getUserGroups(), userGroup -> userGroup.getGroup() != null ? userGroup.getGroup().getName() : null));

        return new AccessActionResponse(true, "Groups updated successfully.");
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public AccessActionResponse updateUserDirectRoles(Long userId, AccessRoleAssignmentsRequest request) {
        lastAdministratorGuard.serializeChanges();
        Users user = userRepository.findById(userId)
                .orElseThrow(() -> noSuchUser(userId));
        String principal = extractCurrentUsername();
        boolean wasActiveAdministrator = lastAdministratorGuard.activeAdministrator(user);

        user.getUserRoles().clear();
        userRolePermissionRepository.deleteByUserId(userId);
        userRolePermissionRepository.flush();

        Map<String, List<String>> given = new TreeMap<>();
        for (GivenRole assigned : givenRoles(request)) {
            user.getUserRoles().add(UserRole.builder().user(user).role(assigned.role()).build());
            for (Permission permission : assigned.chosen()) {
                UserRolePermission urp = new UserRolePermission();
                urp.setUser(user);
                urp.setRole(assigned.role());
                urp.setPermission(permission);
                urp.setAssignedBy(principal);
                userRolePermissionRepository.save(urp);
            }
            given.put(assigned.role().getRoleName(), assigned.permissionNames());
        }
        lastAdministratorGuard.refuseLosingTheLast(user, wasActiveAdministrator);

        userRepository.save(user);
        authoritiesChanged();
        auditAssignment(USER_ROLES_ASSIGNED, user.getUsername(), "userId", userId, "roles",
                names(user.getUserRoles(), userRole -> userRole.getRole() != null ? userRole.getRole().getRoleName() : null),
                given);
        return new AccessActionResponse(true, "Direct roles updated successfully.");
    }

    /** A role to be given and the permissions chosen for it; none chosen gives all of the role's own. */
    private record GivenRole(Role role, List<Permission> chosen) {

        /** What a sign-in gives by it. */
        List<String> permissionNames() {
            return names(chosen.isEmpty() ? permissionsOf(role) : chosen, Permission::getName);
        }
    }

    private List<GivenRole> givenRoles(AccessRoleAssignmentsRequest request) {
        if (request.getRoleAssignments() == null) {
            return request.roleIdsOrEmpty().stream()
                    .map(roleId -> roleRepository.findById(roleId).orElseThrow(() -> noSuchRole(roleId)))
                    .map(role -> new GivenRole(role,
                            permissionsOf(role).stream().filter(AccessCenterService::isCrudPermission).toList()))
                    .toList();
        }
        return request.getRoleAssignments().stream()
                .map(assignment -> {
                    Role role = roleRepository.findById(assignment.getRoleId())
                            .orElseThrow(() -> noSuchRole(assignment.getRoleId()));
                    return new GivenRole(role, chosenPermissions(assignment, role));
                })
                .toList();
    }

    /**
     * READ, which goes with every role, the CRUD permissions named, and the others by their ids; the ones that are gone
     * are left out. When none is left of a role that has permissions, the role is refused: given without a choice it
     * would give all of them, the opposite of what was asked for.
     */
    private List<Permission> chosenPermissions(AccessRoleAssignmentRequest assignment, Role role) {
        Set<String> cruds = new LinkedHashSet<>(assignment.crudPermissionsOrDefault());
        cruds.add("READ");
        List<Permission> chosen = Stream.concat(
                cruds.stream().map(permissionRepository::findByName),
                assignment.extraPermissionIdsOrEmpty().stream().map(permissionRepository::findById))
                .flatMap(Optional::stream)
                .distinct()
                .toList();
        if (chosen.isEmpty() && !permissionsOf(role).isEmpty()) {
            throw new IllegalArgumentException(msg("msg.access.role.permission.required",
                    "Choose at least one permission for role {0}. A role given without one gives all of its permissions.",
                    role.getRoleName()));
        }
        return chosen;
    }

    private static List<Permission> permissionsOf(Role role) {
        return role.getRolePermissions() == null ? List.of() : role.getRolePermissions().stream()
                .map(RolePermission::getPermission).filter(Objects::nonNull).toList();
    }

    public List<AccessGroupSummaryResponse> getAllGroups() {
        return groupRepository.findAll().stream()
                .map(g -> new AccessGroupSummaryResponse(g.getId(), g.getName(), g.getDescription(), g.isEnabled()))
                .toList();
    }

    public AccessGroupDetailResponse getGroupDetail(Long groupId) {
        Group group = groupRepository.findById(groupId)
                .orElseThrow(() -> noSuchGroup(groupId));

        List<AccessRoleSummaryResponse> roles = group.getGroupRoles().stream()
                .map(gr -> new AccessRoleSummaryResponse(
                        gr.getRole().getId(),
                        gr.getRole().getRoleName(),
                        gr.getRole().getRoleDesc()
                ))
                .toList();

        List<AccessUserMemberResponse> members = userRepository.findMembersOfGroup(groupId).stream()
                .map(u -> new AccessUserMemberResponse(u.getId(), u.getUsername(), u.getName()))
                .toList();

        return new AccessGroupDetailResponse(
                group.getId(),
                group.getName(),
                group.getDescription(),
                group.isEnabled(),
                roles,
                members
        );
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public AccessActionResponse updateGroupRoles(Long groupId, AccessRoleAssignmentsRequest request) {
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        Group group = groupRepository.findById(groupId)
                .orElseThrow(() -> noSuchGroup(groupId));
        String principal = extractCurrentUsername();

        group.getGroupRoles().clear();
        groupRolePermissionRepository.deleteByGroupId(groupId);
        groupRolePermissionRepository.flush();

        Map<String, List<String>> given = new TreeMap<>();
        for (GivenRole assigned : givenRoles(request)) {
            group.getGroupRoles().add(GroupRole.builder().group(group).role(assigned.role()).build());
            for (Permission permission : assigned.chosen()) {
                GroupRolePermission grp = new GroupRolePermission();
                grp.setGroup(group);
                grp.setRole(assigned.role());
                grp.setPermission(permission);
                grp.setAssignedBy(principal);
                groupRolePermissionRepository.save(grp);
            }
            given.put(assigned.role().getRoleName(), assigned.permissionNames());
        }

        groupRepository.save(group);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators);
        authoritiesChanged();
        auditAssignment(GROUP_ROLES_ASSIGNED, group.getName(), "groupId", groupId, "roles",
                names(group.getGroupRoles(), groupRole -> groupRole.getRole() != null ? groupRole.getRole().getRoleName() : null),
                given);
        return new AccessActionResponse(true, "Group roles updated successfully.");
    }

    public List<AccessRoleListResponse> getAllRoles() {
        return roleRepository.findAllWithPermissions().stream()
                .map(r -> new AccessRoleListResponse(
                        r.getId(),
                        r.getRoleName(),
                        r.getRoleDesc(),
                        r.isEnabled(),
                        r.getRolePermissions() != null ? r.getRolePermissions().size() : 0
                ))
                .toList();
    }

    /**
     * The role as it is stored now. The one the role service keeps in its cache may be from before a change another
     * screen made, and saving it back would undo that change. A role that is not there is refused by the service.
     */
    private Role currentRole(Long roleId) {
        return roleService.findRole(roleId).orElseGet(() -> roleService.getRole(roleId));
    }

    public AccessRoleDetailResponse getRoleDetail(Long roleId) {
        Role role = currentRole(roleId);

        List<AccessPermissionSummaryResponse> permissions = role.getRolePermissions().stream()
                .map(rp -> AccessPermissionSummaryResponse.from(rp.getPermission()))
                .toList();

        List<AccessUserMemberResponse> directUsers = userRoleRepository.findByRoleIdWithUser(roleId).stream()
                .map(ur -> new AccessUserMemberResponse(
                        ur.getUser().getId(),
                        ur.getUser().getUsername(),
                        ur.getUser().getName()
                ))
                .toList();

        return new AccessRoleDetailResponse(
                role.getId(),
                role.getRoleName(),
                role.getRoleDesc(),
                role.isEnabled(),
                permissions,
                directUsers
        );
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public AccessActionResponse updateRolePermissions(Long roleId, UpdateRolePermissionsRequest request) {
        lastAdministratorGuard.serializeChanges();
        Role role = currentRole(roleId);
        roleService.updateRole(role, request.permissionIdsOrEmpty());
        return new AccessActionResponse(true, "Role permissions updated successfully.");
    }

    /** What saving these permissions would leave without a policy; nothing is changed. */
    public AccessRolePermissionCheckResponse checkRolePermissions(Long roleId, UpdateRolePermissionsRequest request) {
        return new AccessRolePermissionCheckResponse(
                roleService.targetsOpenedBy(roleId, request.permissionIdsOrEmpty()));
    }

    /** As {@link #checkRolePermissions}, for a save, which goes on when it cannot be found out. */
    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public List<String> targetsOpenedBy(Long roleId, UpdateRolePermissionsRequest request) {
        try {
            return roleService.targetsOpenedBy(roleId, request.permissionIdsOrEmpty());
        } catch (Exception e) {
            log.error("Could not look for what the permissions of role {} leave without a policy", roleId, e);
            return List.of();
        }
    }

    /** Who keeps the permissions the role loses with this save; asked before it, and a failure stops no save. */
    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public List<RoleService.KeptGrant> grantsKeptWithout(Long roleId, UpdateRolePermissionsRequest request) {
        try {
            return roleService.grantsKeptWithout(roleId, request.permissionIdsOrEmpty());
        } catch (Exception e) {
            log.error("Could not look for who keeps the permissions role {} loses", roleId, e);
            return List.of();
        }
    }

    /** Why the automatic policy of the role cannot be written, apart from a conflict; empty when it can or is not known. */
    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public Optional<String> refusalOfAutomaticPolicy(Long roleId) {
        try {
            return roleService.refusalOfAutomaticPolicy(roleId);
        } catch (Exception e) {
            log.error("Could not check the automatic policy of role {}", roleId, e);
            return Optional.empty();
        }
    }

    /** The policies the automatic policy of the role conflicts with; empty when none does or they cannot be read. */
    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public List<String> policiesBlockingAutomaticPolicy(Long roleId) {
        try {
            return roleService.policiesBlockingAutomaticPolicy(roleId);
        } catch (Exception e) {
            log.error("Could not look for the policies that block the automatic policy of role {}", roleId, e);
            return List.of();
        }
    }

    private static final Set<String> CRUD_PERMISSION_NAMES =
            Set.of("READ", "WRITE", "UPDATE", "DELETE");

    private static boolean isCrudPermission(Permission p) {
        return p != null && p.getName() != null && CRUD_PERMISSION_NAMES.contains(p.getName());
    }

    public List<AccessRoleOptionResponse> getAllRolesSimple() {
        return roleRepository.findAllWithPermissions().stream()
                .map(r -> {
                    List<Permission> mapped = r.getRolePermissions() != null
                            ? r.getRolePermissions().stream()
                                    .map(rp -> rp.getPermission())
                                    .filter(Objects::nonNull)
                                    .toList()
                            : List.of();
                    // Classification is name-based (not target_type-based) so admins can
                    // create non-CRUD permissions with any target_type without breaking the UI
                    List<String> cruds = mapped.stream()
                            .filter(AccessCenterService::isCrudPermission)
                            .map(Permission::getName)
                            .toList();
                    List<AccessPermissionSummaryResponse> extras = mapped.stream()
                            .filter(p -> !isCrudPermission(p))
                            .map(AccessPermissionSummaryResponse::from)
                            .toList();
                    // Return only the CRUDs actually mapped to this role.
                    // Empty list means "no CRUD mapped" — JS shows the chips there are but only READ default-checked.
                    return new AccessRoleOptionResponse(
                            r.getId(),
                            r.getRoleName(),
                            r.getRoleDesc(),
                            r.isEnabled(),
                            cruds,
                            extras
                    );
                })
                .toList();
    }

    public List<AccessPermissionSummaryResponse> getAllPermissions() {
        return permissionRepository.findAll().stream()
                .map(AccessPermissionSummaryResponse::from)
                .toList();
    }

    /**
     * The permissions the user has with the role, by the rule of a sign-in ({@link AuthorityResolver}): the ones chosen
     * when the role was given, or all of the role's when it was given without a choice, as the group screen gives it.
     */
    public List<String> getUserRoleCruds(Long userId, Long roleId) {
        List<String> chosen = userRolePermissionRepository.findByUserIdAndRoleId(userId, roleId)
                .stream().map(urp -> urp.getPermission().getName()).toList();
        return !chosen.isEmpty() ? chosen
                : permissionNamesOf(roleId, userRoleRepository.findByUserIdWithRole(userId).stream()
                        .map(UserRole::getRole));
    }

    /** As {@link #getUserRoleCruds}, for the role a group was given. */
    public List<String> getGroupRoleCruds(Long groupId, Long roleId) {
        List<String> chosen = groupRolePermissionRepository.findByGroupIdAndRoleId(groupId, roleId)
                .stream().map(grp -> grp.getPermission().getName()).toList();
        return !chosen.isEmpty() ? chosen
                : permissionNamesOf(roleId, groupRepository.findByIdWithRoles(groupId).stream()
                        .flatMap(group -> group.getGroupRoles().stream())
                        .map(GroupRole::getRole));
    }

    /** The names of the permissions of the role, none when it is not among the roles given. */
    private static List<String> permissionNamesOf(Long roleId, Stream<Role> given) {
        return given.filter(role -> Objects.equals(role.getId(), roleId))
                .flatMap(role -> role.getRolePermissions().stream())
                .map(rolePermission -> rolePermission.getPermission().getName())
                .toList();
    }

    private String extractCurrentUsername() {
        var auth = SecurityContextHolder.getContext().getAuthentication();
        return auth != null ? auth.getName() : "SYSTEM";
    }
}
