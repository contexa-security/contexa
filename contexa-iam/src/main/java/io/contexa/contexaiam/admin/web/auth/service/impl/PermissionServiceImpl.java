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
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPoliciesResponse;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPolicyResponse;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.admin.web.auth.service.PermissionService;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.service.PolicySynchronizationService;
import lombok.RequiredArgsConstructor;
import org.springframework.cache.annotation.CacheConfig;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Caching;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

@RequiredArgsConstructor
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
@CacheConfig(cacheManager = "contexaCacheManager")
public class PermissionServiceImpl extends AccountAuthoritiesService implements PermissionService {
    private final PermissionRepository permissionRepository;
    private final ManagedResourceRepository managedResourceRepository;
    private final PolicyRepository policyRepository;
    private final MessageSource messageSource;
    private final LastAdministratorGuard lastAdministratorGuard;
    /** A change of a permission is audited; without the facade nothing is recorded. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;

    /** No policy has it: the policies that target a resource are counted with none left out. */
    private static final long NO_POLICY = -1L;

    /** The lengths of the columns of a permission. */
    private static final int NAME_LENGTH = 255;
    private static final int TEXT_LENGTH = 255;
    private static final int DESCRIPTION_LENGTH = 1024;
    private static final int TYPE_LENGTH = 100;
    private static final int CONDITION_LENGTH = 2048;

    /** What the authority of every role begins with. */
    private static final String ROLE_PREFIX = "ROLE_";

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    /** Records the changes of the permissions. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    private void auditPermissionChange(AuditEventCategory category, Long id, Permission permission) {
        auditPermissionChange(category, id, permission, Map.of());
    }

    /** @param previous the fields the change gave another value, with the one they had */
    private void auditPermissionChange(AuditEventCategory category, Long id, Permission permission,
                                       Map<String, Object> previous) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("permissionId", id);
        details.putAll(auditedFields(permission));
        details.putAll(previous);
        audit.record(category, category.name(), permission.getName(), details);
    }

    private static Map<String, Object> auditedFields(Permission permission) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("permissionName", permission.getName());
        fields.put("friendlyName", permission.getFriendlyName());
        fields.put("targetType", permission.getTargetType());
        fields.put("actionType", permission.getActionType());
        return fields;
    }

    /** {@code previousPermissionName} for {@code permissionName}, and so on, of the fields that changed. */
    private static Map<String, Object> previousValues(Map<String, Object> before, Map<String, Object> after) {
        Map<String, Object> previous = new LinkedHashMap<>();
        before.forEach((field, value) -> {
            if (!Objects.equals(value, after.get(field))) {
                previous.put("previous" + StringUtils.capitalize(field), value);
            }
        });
        return previous;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    @Override
    public Permission createPermission(Permission permission) {
        // First in the transaction: the console's lock (LastAdministratorGuard.serializeChanges). A creation of the same
        // name that came a moment before is committed by the time this one has the lock, and is found below; the unique
        // constraint of the table stays the last defense, for a write that does not come through the console.
        lastAdministratorGuard.serializeChanges();
        permission.setName(ConsoleInput.required(messageSource, "crud.field.permission.name", permission.getName(),
                NAME_LENGTH));
        checkFields(permission);
        refuseNameOfAnother(permission.getName(), null);
        try {
            // Flushed here, so that a constraint of the table, should a write from outside the console meet this one,
            // is told with its reason.
            Permission saved = permissionRepository.save(permission);
            permissionRepository.flush();
            auditPermissionChange(AuditEventCategory.PERMISSION_CREATED, saved.getId(), saved);
            return saved;
        } catch (DataIntegrityViolationException e) {
            throw new IllegalArgumentException(msg("msg.permission.name.duplicate", permission.getName()), e);
        }
    }

    /**
     * A new name of a permission, checked by the authority it gives its holders ({@link PermissionAuthority#authorityOf}):
     * one that begins with {@code ROLE_} would pass for the authority of a role, {@code ROLE_ADMIN} for that of the
     * console's administrators, and one that differs from another only in case gives the authority of the other.
     *
     * @param ownId the permission being renamed, or {@code null} for a new one
     */
    private void refuseNameOfAnother(String name, Long ownId) {
        permissionRepository.findByName(name)
                .filter(other -> ownId == null || !ownId.equals(other.getId()))
                .ifPresent(other -> {
                    throw new IllegalArgumentException(msg("msg.permission.name.duplicate", name));
                });
        String authority = PermissionAuthority.authorityOf(name);
        if (authority.startsWith(ROLE_PREFIX)) {
            throw new IllegalArgumentException(msg("msg.permission.name.reserved", name));
        }
        permissionRepository.findAllByNameIn(Set.of(authority)).stream()
                .filter(other -> ownId == null || !ownId.equals(other.getId()))
                .findFirst()
                .ifPresent(other -> {
                    throw new IllegalArgumentException(msg("msg.permission.name.same.authority", name, other.getName()));
                });
    }

    /** The fields of a permission other than its name, each within its column. */
    private void checkFields(Permission permission) {
        permission.setFriendlyName(ConsoleInput.optional(messageSource, "crud.field.permission.friendly.name",
                permission.getFriendlyName(), TEXT_LENGTH));
        permission.setDescription(ConsoleInput.optional(messageSource, "crud.field.permission.description",
                permission.getDescription(), DESCRIPTION_LENGTH));
        permission.setTargetType(ConsoleInput.optional(messageSource, "crud.field.permission.target.type",
                permission.getTargetType(), TYPE_LENGTH));
        permission.setActionType(ConsoleInput.optional(messageSource, "crud.field.permission.action.type",
                permission.getActionType(), TYPE_LENGTH));
        permission.setConditionExpression(ConsoleInput.optional(messageSource, "crud.field.permission.condition",
                permission.getConditionExpression(), CONDITION_LENGTH));
    }

    // The permissions are read as they are, never from a cache: the policy center writes and deletes them too, and a
    // screen that offered a deleted permission, or left out a new one, would last as long as the cache keeps it.
    @Override
    public Optional<Permission> getPermission(Long id) {
        return permissionRepository.findWithManagedResourceById(id);
    }

    @Override
    public List<Permission> getAllPermissions() {
        return permissionRepository.findAll();
    }

    @Override
    public Page<Permission> searchPermissions(String keyword, Pageable pageable) {
        if (StringUtils.hasText(keyword)) {
            String trimmedKeyword = keyword.trim();
            return permissionRepository.findByNameContainingIgnoreCaseOrFriendlyNameContainingIgnoreCaseOrDescriptionContainingIgnoreCase(
                    trimmedKeyword,
                    trimmedKeyword,
                    trimmedKeyword,
                    pageable
            );
        }
        return permissionRepository.findAllWithManagedResourceBy(pageable);
    }

    @Override
    public Optional<AffectedPoliciesResponse> getAffectedPolicies(Long id) {
        return permissionRepository.findById(id)
                .map(permission -> {
                    long roleCount = permissionRepository.countRoleAssignments(id);
                    Map<Long, Policy> affected = new LinkedHashMap<>();
                    policyRepository.findActivePoliciesReferencing(namesInConditions(permission.getName()))
                            .forEach(policy -> affected.put(policy.getId(), policy));
                    // A policy the policy center makes guards the resource of the permission without naming it.
                    policiesTargeting(permission.getManagedResource())
                            .forEach(policy -> affected.putIfAbsent(policy.getId(), policy));
                    List<AffectedPolicyResponse> policyList = affected.values().stream()
                            .map(AffectedPolicyResponse::from)
                            .toList();
                    return AffectedPoliciesResponse.forPermission(permission.getName(), policyList, roleCount);
                });
    }

    /** What a condition can call the permission: the authority it gives its holders, or its own name, written by hand. */
    private static Set<String> namesInConditions(String permissionName) {
        Set<String> names = new LinkedHashSet<>();
        names.add(PermissionAuthority.authorityOf(permissionName));
        names.add(permissionName);
        return names;
    }

    private List<Policy> policiesTargeting(ManagedResource resource) {
        return resource == null || resource.getResourceType() == null ? List.of()
                : policyRepository.findActivePoliciesTargeting(resource.getResourceType().name(),
                        resource.getResourceIdentifier());
    }

    @Override
    public Optional<String> nameOf(Long id) {
        return permissionRepository.findNameById(id);
    }

    @Override
    public List<String> writtenPoliciesNaming(String permissionName) {
        return policyRepository.findActivePoliciesReferencing(namesInConditions(permissionName)).stream()
                .map(Policy::getName)
                .filter(name -> !PolicySynchronizationService.isAutomatic(name))
                .toList();
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @Caching(
            evict = {
                    @CacheEvict(value = "usersWithAuthorities", allEntries = true),
                    @CacheEvict(value = "roles", allEntries = true)
            }
    )
    @Override
    public void deletePermission(Long id) {
        authoritiesChanged();
        long roleCount = permissionRepository.countRoleAssignments(id);
        Permission permission = permissionRepository.findById(id).orElse(null);
        if (roleCount > 0) {
            throw new IllegalStateException(msg("msg.permission.delete.assigned",
                    permission != null ? permission.getName() : String.valueOf(id), roleCount));
        }
        if (permission == null) {
            throw new IllegalArgumentException(msg("msg.permission.not.found.id", String.valueOf(id)));
        }

        // Counted before anything is changed, so a refusal leaves nothing behind. The database refuses the deletion of a
        // permission that roles were given to groups or accounts with, with a constraint nobody can read; it stays the
        // backstop when such a grant comes in between the count and the deletion. A permission is no part of who
        // administers the console, so the deletion does not take the lock that serializes those changes.
        permissionRepository.deleteGroupAssignmentsOfRolesNotHeld(id);
        long groups = permissionRepository.countGroupAssignments(id);
        long accounts = permissionRepository.countAccountAssignments(id);
        if (groups > 0 || accounts > 0) {
            throw new IllegalStateException(msg("msg.permission.delete.used", permission.getName(), groups, accounts));
        }

        ManagedResource resource = permission.getManagedResource();
        if (resource != null) {
            resource.setPermission(null);
            // A policy that targets the resource goes on guarding it without the permission.
            resource.setStatus(isTargeted(resource)
                    ? ManagedResource.Status.POLICY_CONNECTED : ManagedResource.Status.NEEDS_DEFINITION);
            permission.setManagedResource(null);
            managedResourceRepository.save(resource);
        }

        permissionRepository.delete(permission);
        auditPermissionChange(AuditEventCategory.PERMISSION_DELETED, id, permission);
    }

    private boolean isTargeted(ManagedResource resource) {
        return resource.getResourceType() != null && policyRepository.countOtherPoliciesForTarget(
                resource.getResourceType().name(), resource.getResourceIdentifier(), NO_POLICY) > 0;
    }

    @Caching(
            evict = {
                    @CacheEvict(value = "usersWithAuthorities", allEntries = true),
                    @CacheEvict(value = "roles", allEntries = true)
            }
    )
    @Transactional(transactionManager = "contexaTransactionManager")
    @Override
    public Permission updatePermission(Long id, PermissionDto permissionDto) {
        // First in the transaction, as a creation: a rename to a name another rename takes at the same moment is found.
        lastAdministratorGuard.serializeChanges();
        authoritiesChanged();
        Permission permission = permissionRepository.findWithManagedResourceById(id)
                .orElseThrow(() -> new IllegalArgumentException(msg("msg.permission.not.found.id", String.valueOf(id))));

        String name = ConsoleInput.required(messageSource, "crud.field.permission.name", permissionDto.getName(),
                NAME_LENGTH);
        boolean renamed = !name.equals(permission.getName());
        if (renamed) {
            refuseNameOfAnother(name, id);
        }
        Map<String, Object> before = auditedFields(permission);
        permission.setName(name);
        permission.setFriendlyName(permissionDto.getFriendlyName());
        permission.setDescription(permissionDto.getDescription());
        permission.setTargetType(permissionDto.getTargetType());
        permission.setActionType(permissionDto.getActionType());
        // The screen has no field for the condition: an edit that does not say one leaves it as it is, an empty one
        // takes it away.
        if (permissionDto.getConditionExpression() != null) {
            permission.setConditionExpression(permissionDto.getConditionExpression());
        }
        checkFields(permission);

        try {
            Permission saved = permissionRepository.save(permission);
            permissionRepository.flush();
            auditPermissionChange(AuditEventCategory.PERMISSION_UPDATED, id, saved,
                    previousValues(before, auditedFields(saved)));
            if (renamed) {
                // The automatic policy of each role that holds the permission names it in its condition.
                permissionRepository.findRoleIdsHolding(id)
                        .forEach(roleId -> publish(new RolePermissionsChangedEvent(roleId)));
            }
            return saved;
        } catch (DataIntegrityViolationException e) {
            throw new IllegalArgumentException(msg("msg.permission.name.duplicate", name), e);
        }
    }

    @Override
    public Optional<Permission> findByName(String name) {
        return permissionRepository.findByName(name);
    }
}
