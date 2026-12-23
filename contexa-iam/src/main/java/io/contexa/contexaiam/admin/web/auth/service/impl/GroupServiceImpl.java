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

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.auth.service.AdminChangeAudit;
import io.contexa.contexaiam.admin.web.auth.service.GroupService;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.domain.entity.RoleHierarchyEntity;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.CacheConfig;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.*;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
@CacheConfig(cacheManager = "contexaCacheManager")
public class GroupServiceImpl extends AccountAuthoritiesService implements GroupService {
    private final GroupRepository groupRepository;
    private final RoleRepository roleRepository;
    private final RoleHierarchyRepository roleHierarchyRepository;
    private final MessageSource messageSource;
    private final LastAdministratorGuard lastAdministratorGuard;
    /** A change of a group is audited; without the facade nothing is recorded. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;

    /** The lengths of the columns of a group. */
    private static final int NAME_LENGTH = 100;
    private static final int DESCRIPTION_LENGTH = 500;

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    /** Records the changes of the groups. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    private void auditGroupChange(AuditEventCategory category, Group group) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("groupId", group.getId());
        details.put("groupName", group.getName());
        details.put("enabled", group.isEnabled());
        if (group.getGroupRoles() != null) {
            details.put("roles", group.getGroupRoles().stream()
                    .map(groupRole -> groupRole.getRole() != null ? groupRole.getRole().getRoleName() : null)
                    .filter(Objects::nonNull).sorted().toList());
        }
        audit.record(category, category.name(), group.getName(), details);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    // The console's own administration of its groups, behind ROLE_ADMIN like the users and roles beside it: not a
    // resource of the business whose prompts are certified, so the certificate gate is not asked (verificationRequired).
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public Group createGroup(Group group, List<Long> selectedRoleIds) {
        // First in the transaction: the console's lock (LastAdministratorGuard.serializeChanges). A creation of the same
        // name that came a moment before is committed by the time this one has the lock, and is found below; the unique
        // constraint of the table stays the last defense, for a write that does not come through the console.
        lastAdministratorGuard.serializeChanges();
        group.setName(ConsoleInput.required(messageSource, "crud.field.group.name", group.getName(), NAME_LENGTH));
        group.setDescription(ConsoleInput.optional(messageSource, "crud.field.group.description", group.getDescription(),
                DESCRIPTION_LENGTH));
        if (groupRepository.findByName(group.getName()).isPresent()) {
            throw new IllegalArgumentException(msg("msg.group.name.duplicate"));
        }

        if (selectedRoleIds != null && !selectedRoleIds.isEmpty()) {
            List<Role> roles = roleRepository.findAllById(selectedRoleIds);
            if (roles.size() != selectedRoleIds.size()) {
                throw new IllegalArgumentException(msg("msg.role.not.found"));
            }
            Set<GroupRole> groupRoles = roles.stream()
                    .map(role -> GroupRole.builder().group(group).role(role).build())
                    .collect(Collectors.toSet());
            group.setGroupRoles(groupRoles);
        }

        try {
            // Flushed here, so that a constraint of the table, should a write from outside the console meet this one,
            // is told with its reason.
            Group saved = groupRepository.save(group);
            groupRepository.flush();
            auditGroupChange(AuditEventCategory.GROUP_CREATED, saved);
            return saved;
        } catch (DataIntegrityViolationException e) {
            throw new IllegalArgumentException(msg("msg.group.name.duplicate"), e);
        }
    }

    public Optional<Group> getGroup(Long id) {
        return groupRepository.findByIdWithRoles(id);
    }

    public List<Group> getAllGroups() {
        return groupRepository.findAllWithRolesAndUsers();
    }
    @Override
    public Page<Group> searchGroups(String keyword, Pageable pageable) {
        if (StringUtils.hasText(keyword)) {
            String trimmedKeyword = keyword.trim();
            return groupRepository.findByNameContainingIgnoreCaseOrDescriptionContainingIgnoreCase(
                    trimmedKeyword,
                    trimmedKeyword,
                    pageable
            );
        }
        return groupRepository.findAll(pageable);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    // The console's own administration of its groups, behind ROLE_ADMIN like the users and roles beside it: not a
    // resource of the business whose prompts are certified, so the certificate gate is not asked (verificationRequired).
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public void deleteGroup(Long id) {
        // First in the transaction: a change of who administers the console waits for the one before it.
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        if (!groupRepository.existsById(id)) {
            throw new IllegalArgumentException(msg("msg.group.not.found.id", String.valueOf(id)));
        }
        String deletedName = groupRepository.findById(id).map(Group::getName).orElse(null);
        // The group's memberships and roles go with it by the database's cascade; the permissions given with its roles
        // reference it without one and go here, as the rows that reference an account go with the account.
        groupRepository.deleteRolePermissionsOf(id);
        groupRepository.deleteById(id);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators);
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("groupId", id);
        details.put("groupName", deletedName);
        audit.record(AuditEventCategory.GROUP_DELETED, AuditEventCategory.GROUP_DELETED.name(), deletedName, details);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    // The console's own administration of its groups, behind ROLE_ADMIN like the users and roles beside it: not a
    // resource of the business whose prompts are certified, so the certificate gate is not asked (verificationRequired).
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public Group updateGroup(Group group, List<Long> selectedRoleIds) {
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        Group existingGroup = groupRepository.findByIdWithRoles(group.getId())
                .orElseThrow(() -> new IllegalArgumentException(
                        msg("msg.group.not.found.id", String.valueOf(group.getId()))));

        String name = ConsoleInput.required(messageSource, "crud.field.group.name", group.getName(), NAME_LENGTH);
        if (!name.equals(existingGroup.getName())) {
            groupRepository.findByName(name)
                    .filter(other -> !Objects.equals(other.getId(), existingGroup.getId()))
                    .ifPresent(other -> {
                        throw new IllegalArgumentException(msg("msg.group.name.duplicate"));
                    });
        }
        existingGroup.setName(name);
        existingGroup.setDescription(ConsoleInput.optional(messageSource, "crud.field.group.description",
                group.getDescription(), DESCRIPTION_LENGTH));
        // Switched off, the group gives its members nothing. The check of the last administrator below refuses switching
        // off the group that the console's last administrator holds ROLE_ADMIN by.
        existingGroup.setEnabled(group.isEnabled());

        Set<Long> desiredRoleIds = selectedRoleIds != null ? new HashSet<>(selectedRoleIds) : new HashSet<>();
        Set<GroupRole> currentGroupRoles = existingGroup.getGroupRoles();

        currentGroupRoles.removeIf(groupRole -> !desiredRoleIds.contains(groupRole.getRole().getId()));

        // What was chosen with a role goes with it: left behind, it came back with the role when the group was given it
        // again, in place of all the permissions of the role. Gone before the new roles are given below.
        groupRepository.flush();
        groupRepository.deletePermissionsOfRolesNotHeld(existingGroup.getId());

        Set<Long> currentRoleIds = currentGroupRoles.stream()
                .map(gr -> gr.getRole().getId())
                .collect(Collectors.toSet());

        List<Long> newRoleIds = desiredRoleIds.stream()
                .filter(desiredId -> !currentRoleIds.contains(desiredId))
                .toList();

        if (!newRoleIds.isEmpty()) {
            List<Role> newRoles = roleRepository.findAllById(newRoleIds);
            if (newRoles.size() != newRoleIds.size()) {
                throw new IllegalArgumentException(msg("msg.role.not.found"));
            }
            for (Role role : newRoles) {
                currentGroupRoles.add(GroupRole.builder().group(existingGroup).role(role).build());
            }
        }

        Group saved = groupRepository.save(existingGroup);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators);
        auditGroupChange(AuditEventCategory.GROUP_UPDATED, saved);
        return saved;
    }

    @Override
    public List<String> checkHierarchyWarnings(List<Long> roleIds) {
        List<String> warnings = new ArrayList<>();
        if (roleIds == null || roleIds.size() < 2) return warnings;

        List<Role> roles = roleRepository.findAllById(roleIds);
        Set<String> roleNames = roles.stream().map(Role::getRoleName).collect(Collectors.toSet());

        Map<String, Set<String>> graph = new HashMap<>();
        roleHierarchyRepository.findAllByIsActiveTrue().forEach(h -> {
            String hs = h.getHierarchyString();
            if (hs == null) return;
            hs = hs.replace("\\n", "\n");
            for (String line : hs.split("[\\r\\n]+")) {
                String[] parts = line.split("\\s*>\\s*");
                if (parts.length == 2) {
                    String parent = parts[0].trim();
                    String child = parts[1].trim();
                    graph.computeIfAbsent(parent, k -> new HashSet<>()).add(child);
                }
            }
        });

        if (graph.isEmpty()) return warnings;

        Set<String> warnedChildRoles = new HashSet<>();
        for (Role parentRole : roles) {
            Set<String> reachable = getReachableRoles(graph, parentRole.getRoleName());
            for (Role childRole : roles) {
                if (!parentRole.getId().equals(childRole.getId())
                        && reachable.contains(childRole.getRoleName())
                        && !warnedChildRoles.contains(childRole.getRoleName())) {
                    warnings.add("'" + childRole.getRoleName() + "' is already inherited from '" +
                            parentRole.getRoleName() + "' via hierarchy. It may be redundant in this group.");
                    warnedChildRoles.add(childRole.getRoleName());
                }
            }
        }

        return warnings;
    }

    private Set<String> getReachableRoles(Map<String, Set<String>> graph, String start) {
        Set<String> visited = new HashSet<>();
        Queue<String> queue = new LinkedList<>();
        queue.add(start);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            Set<String> children = graph.getOrDefault(current, Collections.emptySet());
            for (String child : children) {
                if (visited.add(child)) {
                    queue.add(child);
                }
            }
        }
        return visited;
    }
}
