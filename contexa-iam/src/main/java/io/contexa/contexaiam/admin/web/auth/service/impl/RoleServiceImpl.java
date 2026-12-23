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
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPoliciesResponse;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPolicyResponse;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexaiam.common.event.service.IntegrationEventBus;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import io.contexa.contexaiam.security.xacml.pap.service.PolicySynchronizationService;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.CacheConfig;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.CachePut;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.cache.annotation.Caching;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.lang.Nullable;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;
import java.util.*;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
@CacheConfig(cacheManager = "contexaCacheManager")
public class RoleServiceImpl extends AccountAuthoritiesService implements RoleService {

    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final IntegrationEventBus eventBus;
    private final CentralAuditFacade centralAuditFacade;
    private final RoleHierarchyRepository roleHierarchyRepository;
    private final PolicyRepository policyRepository;
    private final PolicySynchronizationService policySynchronizationService;
    private final MessageSource messageSource;
    private final LastAdministratorGuard lastAdministratorGuard;

    /** The role hierarchies a renamed role is kept in; without it they keep the old name. */
    @Nullable
    private RoleHierarchyService roleHierarchyService;

    public void setRoleHierarchyService(@Nullable RoleHierarchyService roleHierarchyService) {
        this.roleHierarchyService = roleHierarchyService;
    }

    /** The hierarchy in force; without it nobody is known to have a role by it. */
    @Nullable
    private RoleHierarchy roleHierarchy;

    public void setRoleHierarchy(@Nullable RoleHierarchy roleHierarchy) {
        this.roleHierarchy = roleHierarchy;
    }

    /** The lengths of the columns of a role. */
    private static final int NAME_LENGTH = 100;
    private static final int DESCRIPTION_LENGTH = 500;

    /**
     * What a new name of a role may be made of: no blank, no {@code >} that separates the roles of a hierarchy, and no
     * comma, quote or parenthesis that would break a condition naming the role.
     */
    private static final Pattern ROLE_NAME = Pattern.compile("[^\\s>,'\"()]+");

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    @Cacheable(value = "roles", key = "#id")
    public Role getRole(long id) {
        return roleRepository.findByIdWithPermissions(id)
                .orElseThrow(() -> new IllegalArgumentException(msg("msg.role.not.found.id", String.valueOf(id))));
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<Role> findRole(long id) {
        return roleRepository.findByIdWithPermissions(id);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<String> nameOf(long id) {
        return roleRepository.findRoleNameById(id);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<String> writtenPoliciesNaming(String roleName) {
        // A condition names the authority the role gives; one written before that kept the role's own name.
        return policyRepository.findActivePoliciesReferencing(List.of(roleName, RoleAuthority.authorityOf(roleName)))
                .stream()
                .map(Policy::getName)
                .filter(name -> !PolicySynchronizationService.isAutomatic(name))
                .toList();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<String> policiesBlockingAutomaticPolicy(long id) {
        return policySynchronizationService.policiesConflictingWith(id);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<String> refusalOfAutomaticPolicy(long id) {
        return policySynchronizationService.refusalOf(id);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<String> targetsOpenedBy(long id, Collection<Long> permissionIds) {
        return roleRepository.findRoleNameById(id)
                .map(name -> policySynchronizationService.targetsLeftOpen(name,
                        permissionRepository.findAllById(permissionIds)))
                .orElseGet(List::of);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<KeptGrant> grantsKeptWithout(long id, Collection<Long> permissionIds) {
        Set<Long> taken = roleRepository.findByIdWithPermissions(id)
                .map(role -> permissionsOf(role).stream().map(Permission::getId).collect(Collectors.toSet()))
                .orElseGet(HashSet::new);
        taken.removeAll(new HashSet<>(permissionIds));
        if (taken.isEmpty()) {
            return List.of();
        }
        Map<String, List<String>> groups = holdersByPermission(roleRepository.findChosenByGroups(id, taken));
        Map<String, List<String>> accounts = holdersByPermission(roleRepository.findChosenByAccounts(id, taken));
        Set<String> kept = new TreeSet<>(groups.keySet());
        kept.addAll(accounts.keySet());
        return kept.stream()
                .map(name -> new KeptGrant(name, groups.getOrDefault(name, List.of()),
                        accounts.getOrDefault(name, List.of())))
                .toList();
    }

    private static Map<String, List<String>> holdersByPermission(List<RoleRepository.ChosenPermission> chosen) {
        return chosen.stream().collect(Collectors.groupingBy(RoleRepository.ChosenPermission::getPermissionName,
                Collectors.mapping(RoleRepository.ChosenPermission::getHolderName, Collectors.toList())));
    }

    private static List<Permission> permissionsOf(Role role) {
        return role.getRolePermissions() == null ? List.of() : role.getRolePermissions().stream()
                .map(RolePermission::getPermission).filter(Objects::nonNull).toList();
    }

    private static List<String> permissionNamesOf(Role role) {
        return permissionsOf(role).stream().map(Permission::getName).filter(Objects::nonNull).sorted().toList();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<InheritedRoleGap> inheritedHoldersWithout(long id, Collection<String> permissionNames) {
        String authority = roleRepository.findRoleNameById(id).map(RoleAuthority::authorityOf).orElse(null);
        if (roleHierarchy == null || authority == null) {
            return List.of();
        }
        List<InheritedRoleGap> gaps = new ArrayList<>();
        for (Role upper : roleRepository.findAll()) {
            if (!upper.isEnabled() || upper.getId() == id || !reaches(upper.getRoleName(), authority)) {
                continue;
            }
            long groups = roleRepository.countGroupsInheritingWithout(upper.getId(), id, permissionNames);
            long accounts = roleRepository.countAccountsInheritingWithout(upper.getId(), id, permissionNames);
            if (groups > 0 || accounts > 0) {
                gaps.add(new InheritedRoleGap(upper.getRoleName(), groups, accounts));
            }
        }
        return gaps;
    }

    /** Whether the hierarchy in force gives the authority to the people who hold the role. */
    private boolean reaches(String roleName, String authority) {
        return roleHierarchy.getReachableGrantedAuthorities(
                        List.of(new SimpleGrantedAuthority(RoleAuthority.authorityOf(roleName)))).stream()
                .anyMatch(granted -> authority.equals(granted.getAuthority()));
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public long groupsHoldingWithout(long id, Collection<String> permissionNames) {
        return roleRepository.countGroupsHoldingWithout(id, permissionNames);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public long accountsHoldingWithout(long id, Collection<String> permissionNames) {
        return roleRepository.countAccountsHoldingWithout(id, permissionNames);
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    @Cacheable(value = "roles", key = "'allRoles'")
    public List<Role> getRoles() {
        return roleRepository.findAllWithPermissions();
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    @Cacheable(value = "rolesWithoutExpression", key = "'allRolesWithoutExpression'")
    public List<Role> getRolesWithoutExpression() {
        return roleRepository.findAllRolesWithoutExpression();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<Role> searchRoles(String keyword, Pageable pageable) {
        String effectiveKeyword = StringUtils.hasText(keyword) ? keyword.trim() : null;
        Pageable effectivePageable = PageRequest.of(pageable.getPageNumber(), pageable.getPageSize());
        return roleRepository.searchByKeyword(effectiveKeyword, effectivePageable);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<Role> searchAllRoles(String keyword, Pageable pageable) {
        Pageable newestFirst = PageRequest.of(pageable.getPageNumber(), pageable.getPageSize(),
                Sort.by(Sort.Direction.DESC, "id"));
        if (!StringUtils.hasText(keyword)) {
            return roleRepository.findAll(newestFirst);
        }
        String text = keyword.trim();
        return roleRepository.findByRoleNameContainingIgnoreCaseOrRoleDescContainingIgnoreCase(text, text, newestFirst);
    }

    @Override
    public Optional<AffectedPoliciesResponse> getAffectedPolicies(Long id) {
        return roleRepository.findById(id)
                .map(role -> {
                    // The authority the role gives its holders; a condition written before that was kept in step with it
                    // asks for the name of the role itself.
                    Set<String> names = new LinkedHashSet<>();
                    names.add(RoleAuthority.authorityOf(role.getRoleName()));
                    names.add(role.getRoleName());
                    List<AffectedPolicyResponse> policyList = policyRepository
                            .findActivePoliciesReferencing(names)
                            .stream()
                            .map(AffectedPolicyResponse::from)
                            .toList();
                    return AffectedPoliciesResponse.forRole(role.getRoleName(), policyList,
                            policySynchronizationService.targetsLeftOpen(role.getRoleName(), List.of()));
                });
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @Caching(
            evict = {
                    @CacheEvict(value = "usersWithAuthorities", allEntries = true),
                    @CacheEvict(value = "roles", allEntries = true),
                    @CacheEvict(value = "rolesWithoutExpression", allEntries = true)
            },
            put = {@CachePut(value = "roles", key = "#result.id")}
    )
    public Role createRole(Role role, List<Long> permissionIds) {
        // First in the transaction: the console's lock (LastAdministratorGuard.serializeChanges). A creation of the same
        // name that came a moment before is committed by the time this one has the lock, and is found below; the unique
        // constraint of the table stays the last defense, for a write that does not come through the console.
        lastAdministratorGuard.serializeChanges();
        role.setRoleName(newRoleName(role.getRoleName(), null));
        role.setRoleDesc(ConsoleInput.optional(messageSource, "crud.field.role.description", role.getRoleDesc(),
                DESCRIPTION_LENGTH));

        if (permissionIds != null && !permissionIds.isEmpty()) {
            List<Permission> permissions = permissionRepository.findAllById(permissionIds);
            if (permissions.size() != permissionIds.size()) {
                throw new IllegalArgumentException(msg("msg.permission.not.found"));
            }
            Set<RolePermission> rolePermissions = permissions.stream()
                    .map(p -> RolePermission.builder().role(role).permission(p).build())
                    .collect(Collectors.toSet());
            role.setRolePermissions(rolePermissions);
        }

        Role saved;
        try {
            // Flushed here, so that a constraint of the table, should a write from outside the console meet this one,
            // is told with its reason.
            saved = roleRepository.save(role);
            roleRepository.flush();
        } catch (DataIntegrityViolationException e) {
            throw new IllegalArgumentException(msg("msg.role.name.duplicate", role.getRoleName()), e);
        }
        Map<String, Object> given = new LinkedHashMap<>();
        given.put("enabled", saved.isEnabled());
        given.put("permissions", permissionNamesOf(saved));
        auditRoleChange(AuditEventCategory.ROLE_CREATED, saved, given);

        if (permissionIds != null && !permissionIds.isEmpty()) {
            eventBus.publish(new RolePermissionsChangedEvent(saved.getId()));
        }

        return saved;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @Caching(
            evict = {
                    @CacheEvict(value = "usersWithAuthorities", allEntries = true),
                    @CacheEvict(value = "roles", allEntries = true),
                    @CacheEvict(value = "rolesWithoutExpression", allEntries = true)
            },
            put = {@CachePut(value = "roles", key = "#result.id")}
    )
    public Role updateRole(Role role, List<Long> permissionIds) {
        // First in the transaction: a change of who administers the console waits for the one before it.
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        Role existingRole = roleRepository.findByIdWithPermissions(role.getId())
                .orElseThrow(() -> new IllegalArgumentException(
                        msg("msg.role.not.found.id", String.valueOf(role.getId()))));

        String previousName = existingRole.getRoleName();
        List<String> previousPermissions = permissionNamesOf(existingRole);
        String roleName = ConsoleInput.required(messageSource, "crud.field.role.name", role.getRoleName(), NAME_LENGTH);
        if (!roleName.equals(previousName)) {
            roleName = newRoleName(roleName, existingRole.getId());
        }
        existingRole.setRoleName(roleName);
        existingRole.setRoleDesc(ConsoleInput.optional(messageSource, "crud.field.role.description", role.getRoleDesc(),
                DESCRIPTION_LENGTH));
        existingRole.setExpression(role.isExpression());
        // Switched off, the role gives its holders nothing. The check of the last administrator below refuses switching
        // off the role that the console's last administrator holds ROLE_ADMIN by.
        existingRole.setEnabled(role.isEnabled());

        Set<RolePermission> currentRolePermissions = existingRole.getRolePermissions();
        // An edit that does not say the permissions leaves them as they are; an empty list takes them all.
        Set<Long> desiredPermissionIds = permissionIds != null ? new HashSet<>(permissionIds)
                : currentRolePermissions.stream().map(rp -> rp.getPermission().getId()).collect(Collectors.toSet());

        currentRolePermissions.removeIf(rp -> !desiredPermissionIds.contains(rp.getPermission().getId()));

        Set<Long> currentPermissionIds = currentRolePermissions.stream()
                .map(rp -> rp.getPermission().getId())
                .collect(Collectors.toSet());

        Set<Long> newPermIds = desiredPermissionIds.stream()
                .filter(desiredId -> !currentPermissionIds.contains(desiredId))
                .collect(Collectors.toSet());
        if (!newPermIds.isEmpty()) {
            permissionRepository.findAllById(newPermIds).forEach(permission ->
                    currentRolePermissions.add(RolePermission.builder().role(existingRole).permission(permission).build()));
        }

        Role savedRole = roleRepository.save(existingRole);
        if (roleHierarchyService != null && !roleName.equals(previousName)) {
            roleHierarchyService.renameRole(previousName, roleName);
        }
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators);
        // The automatic policy is named after the role and names the authority the role gives: a rename takes it along.
        eventBus.publish(new RolePermissionsChangedEvent(savedRole.getId(),
                roleName.equals(previousName) ? null : previousName));
        auditRoleChange(AuditEventCategory.ROLE_UPDATED, savedRole,
                changesOf(savedRole, previousName, previousPermissions));

        return savedRole;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @Caching(
            evict = {
                    @CacheEvict(value = "usersWithAuthorities", allEntries = true),
                    @CacheEvict(value = "roles", allEntries = true),
                    @CacheEvict(value = "rolesWithoutExpression", allEntries = true),
                    @CacheEvict(value = "roles", key = "#id")
            }
    )
    public void deleteRole(long id) {
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        // Check if role is referenced in any active hierarchy (exact token matching)
        Role role = roleRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException(msg("msg.role.not.found.id", String.valueOf(id))));
        List<String> referencedIn = new ArrayList<>();
        roleHierarchyRepository.findAllByIsActiveTrue().forEach(hierarchy -> {
            String hs = hierarchy.getHierarchyString();
            if (hs != null) {
                String normalized = hs.replace("\\n", "\n");
                boolean referenced = Arrays.stream(normalized.split("[\\r\\n]+"))
                        .flatMap(line -> Arrays.stream(line.split("\\s*>\\s*")))
                        .map(String::trim)
                        .anyMatch(token -> token.equals(role.getRoleName()));
                if (referenced) {
                    referencedIn.add(hierarchy.getDescription() != null ? hierarchy.getDescription() : "ID:" + hierarchy.getId());
                }
            }
        });
        if (!referencedIn.isEmpty()) {
            throw new IllegalStateException(msg("msg.role.delete.referenced",
                    role.getRoleName(), String.join(", ", referencedIn)));
        }
        // Counted under the lock taken first and before anything is cleaned up, audited or deleted, so a refusal leaves
        // nothing behind. The database refuses the deletion of a role an account holds, with a constraint nobody can read,
        // and drops a role from the groups that hold it without a word.
        long accounts = roleRepository.countAccountsHolding(id);
        long groups = roleRepository.countGroupsHolding(id);
        if (accounts > 0 || groups > 0) {
            throw new IllegalStateException(msg("msg.role.delete.held", role.getRoleName(), accounts, groups));
        }
        roleRepository.deleteGroupPermissionsOfRoleNotHeld(id);
        policySynchronizationService.cleanupAutoPolicy(role.getRoleName());
        auditRoleChange(AuditEventCategory.ROLE_DELETED, role, Map.of());
        roleRepository.deleteById(id);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators);
    }

    /**
     * The name a role is given, checked against every other role by the authority it gives (RoleAuthority): a name that
     * differs from another only in case or in the {@code ROLE_} prefix gives the same authority, and one that gives
     * {@code ROLE_ADMIN} without being that role makes its holders administrators of the console.
     *
     * @param ownId the role being renamed, or {@code null} for a new one
     */
    private String newRoleName(String requested, Long ownId) {
        String name = ConsoleInput.required(messageSource, "crud.field.role.name", requested, NAME_LENGTH);
        if (!ROLE_NAME.matcher(name).matches()) {
            throw new IllegalArgumentException(msg("msg.role.name.invalid", name));
        }
        String authority = RoleAuthority.authorityOf(name);
        if (ConsoleSession.ADMIN_AUTHORITY.equalsIgnoreCase(authority) && !ConsoleSession.ADMIN_AUTHORITY.equals(name)) {
            throw new IllegalArgumentException(msg("msg.role.name.reserved", name, ConsoleSession.ADMIN_AUTHORITY));
        }
        String key = authority.toUpperCase(Locale.ROOT);
        for (Role other : roleRepository.findAll()) {
            if (other == null || !StringUtils.hasText(other.getRoleName()) || Objects.equals(other.getId(), ownId)) {
                continue;
            }
            if (other.getRoleName().equals(name)) {
                throw new IllegalArgumentException(msg("msg.role.name.duplicate", name));
            }
            if (RoleAuthority.authorityOf(other.getRoleName()).toUpperCase(Locale.ROOT).equals(key)) {
                throw new IllegalArgumentException(msg("msg.role.name.same.authority", name, other.getRoleName()));
            }
        }
        return name;
    }

    /** What an edit changed: the name the role had when it has another, and the permissions it gained and lost. */
    private static Map<String, Object> changesOf(Role role, String previousName, List<String> previousPermissions) {
        Map<String, Object> changes = new LinkedHashMap<>();
        if (!Objects.equals(previousName, role.getRoleName())) {
            changes.put("previousRoleName", previousName);
        }
        changes.put("enabled", role.isEnabled());
        List<String> permissions = permissionNamesOf(role);
        List<String> added = permissions.stream().filter(name -> !previousPermissions.contains(name)).toList();
        List<String> removed = previousPermissions.stream().filter(name -> !permissions.contains(name)).toList();
        if (!added.isEmpty()) {
            changes.put("permissionsAdded", added);
        }
        if (!removed.isEmpty()) {
            changes.put("permissionsRemoved", removed);
        }
        return changes;
    }

    private void auditRoleChange(AuditEventCategory category, Role role, Map<String, Object> changes) {
        try {
            String principal = "SYSTEM";
            var auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.getName() != null) principal = auth.getName();

            Map<String, Object> details = new LinkedHashMap<>();
            details.put("roleId", role.getId() != null ? role.getId() : 0L);
            details.put("roleName", role.getRoleName() != null ? role.getRoleName() : "");
            details.putAll(changes);
            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(category)
                    .principalName(principal)
                    .resourceIdentifier(role.getRoleName() != null ? role.getRoleName() : "")
                    .eventSource("IAM")
                    .action(category.name())
                    .decision("SUCCESS")
                    .outcome("SUCCESS")
                    .details(details)
                    .build());
        } catch (Exception e) {
            log.error("Failed to audit role change: {}", role.getRoleName(), e);
        }
    }
}
