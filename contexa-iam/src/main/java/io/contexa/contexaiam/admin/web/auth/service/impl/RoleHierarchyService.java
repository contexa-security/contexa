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
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.authority.ReloadableRoleHierarchy;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.admin.web.auth.service.RoleHierarchyText;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexaiam.domain.entity.RoleHierarchyEntity;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.CacheConfig;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.context.MessageSource;
import org.springframework.context.event.ContextRefreshedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.StringUtils;
import java.util.*;
import java.util.function.Predicate;
import java.util.stream.Collectors;

@RequiredArgsConstructor
@Slf4j
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
@CacheConfig(cacheManager = "contexaCacheManager")
public class RoleHierarchyService extends AccountAuthoritiesService {

    private final RoleHierarchyRepository roleHierarchyRepository;
    private final RoleRepository roleRepository;
    private final ReloadableRoleHierarchy roleHierarchy;
    private final MessageSource messageSource;
    private final LastAdministratorGuard lastAdministratorGuard;
    /** A change of a role hierarchy is audited; without the facade nothing is recorded. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;
    private volatile Runnable hierarchyChanged = () -> { };

    /** The actions of the role hierarchy changes. */
    static final String CREATED = "ROLE_HIERARCHY_CREATED";
    static final String UPDATED = "ROLE_HIERARCHY_UPDATED";
    static final String DELETED = "ROLE_HIERARCHY_DELETED";
    static final String ACTIVATED = "ROLE_HIERARCHY_ACTIVATED";
    static final String DEACTIVATED = "ROLE_HIERARCHY_DEACTIVATED";

    /** The length of the column of a hierarchy's description. */
    private static final int DESCRIPTION_LENGTH = 255;

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    /** Records the changes of the role hierarchies. */
    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    /**
     * Sets what runs once a change of the hierarchy in force made here is committed, as the announcement to the other
     * nodes: each node keeps the hierarchy it runs on in memory.
     */
    public void onHierarchyChanged(Runnable hook) {
        this.hierarchyChanged = hook != null ? hook : () -> { };
    }

    private void auditHierarchyChange(String action, RoleHierarchyEntity hierarchy) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("hierarchyId", hierarchy.getId());
        details.put("description", hierarchy.getDescription());
        details.put("hierarchy", hierarchy.getHierarchyString());
        details.put("active", hierarchy.getIsActive());
        audit.record(AuditEventCategory.ROLE_HIERARCHY_CHANGED, action, hierarchy.getDescription(), details);
    }

    @EventListener
    public void onApplicationEvent(ContextRefreshedEvent event) {
        reloadRoleHierarchyBean();
    }

    public List<RoleHierarchyEntity> getAllRoleHierarchies() {
        return roleHierarchyRepository.findAll();
    }

    public Optional<RoleHierarchyEntity> getRoleHierarchy(Long id) {
        return roleHierarchyRepository.findById(id);
    }
    public Page<RoleHierarchyEntity> searchRoleHierarchies(String keyword, Pageable pageable) {
        if (StringUtils.hasText(keyword)) {
            String likePattern = "%" + keyword.trim().toLowerCase(Locale.ROOT) + "%";
            return roleHierarchyRepository.searchByKeyword(likePattern, pageable);
        }
        return roleHierarchyRepository.findAll(pageable);
    }

    public String getActiveRoleHierarchyString() {
        return getMergedActiveHierarchyString();
    }

    /**
     * Merge all active hierarchy strings into one.
     * Multiple hierarchies can be active simultaneously.
     */
    public String getMergedActiveHierarchyString() {
        List<RoleHierarchyEntity> activeList = roleHierarchyRepository.findAllByIsActiveTrue();
        if (activeList.isEmpty()) return "";
        return activeList.stream()
                .map(RoleHierarchyEntity::getHierarchyString)
                .collect(Collectors.joining("\n"));
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public RoleHierarchyEntity createRoleHierarchy(RoleHierarchyEntity roleHierarchyEntity) {
        // First in the transaction: the console's lock (LastAdministratorGuard.serializeChanges). A creation of the same
        // name that came a moment before is committed by the time this one has the lock, and is found below; the unique
        // constraint of the table stays the last defense, for a write that does not come through the console.
        lastAdministratorGuard.serializeChanges();
        authoritiesChanged();
        String hierarchyString = requiredHierarchy(roleHierarchyEntity.getHierarchyString());
        roleHierarchyEntity.setHierarchyString(hierarchyString);
        roleHierarchyEntity.setDescription(ConsoleInput.required(messageSource, "crud.field.hierarchy.description",
                roleHierarchyEntity.getDescription(), DESCRIPTION_LENGTH));
        if (roleHierarchyEntity.getIsActive() == null) {
            roleHierarchyEntity.setIsActive(false);
        }

        if (roleHierarchyRepository.findByHierarchyString(hierarchyString).isPresent()) {
            throw new IllegalArgumentException(msg("msg.role.hierarchy.duplicate"));
        }

        validateHierarchyString(hierarchyString);

        validateHierarchyLogic(hierarchyString);

        // Refused even when registered as inactive: switching it on later would make the holders administrators at once.
        lastAdministratorGuard.refuseRolesAboveAdministrator(hierarchyString);

        // Validate against existing active hierarchies (even if registering as inactive)
        String currentMerged = getMergedActiveHierarchyString();
        if (!currentMerged.isEmpty()) {
            String candidateMerged = currentMerged + "\n" + hierarchyString;
            validateMergedHierarchy(candidateMerged);
        }

        RoleHierarchyEntity savedEntity = roleHierarchyRepository.save(roleHierarchyEntity);

        if (savedEntity.getIsActive()) {
            hierarchyChangedHere();
        }
        auditHierarchyChange(CREATED, savedEntity);
        return savedEntity;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public RoleHierarchyEntity updateRoleHierarchy(RoleHierarchyEntity roleHierarchyEntity) {
        // First in the transaction: a change of who administers the console waits for the one before it.
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        RoleHierarchyEntity existingEntity = roleHierarchyRepository.findById(roleHierarchyEntity.getId())
                .orElseThrow(() -> new IllegalArgumentException(
                        msg("msg.role.hierarchy.not.found.id", String.valueOf(roleHierarchyEntity.getId()))));

        String hierarchyString = requiredHierarchy(roleHierarchyEntity.getHierarchyString());
        String description = ConsoleInput.required(messageSource, "crud.field.hierarchy.description",
                roleHierarchyEntity.getDescription(), DESCRIPTION_LENGTH);
        boolean takenByAnother = roleHierarchyRepository.findByHierarchyString(hierarchyString)
                .filter(other -> !Objects.equals(other.getId(), existingEntity.getId()))
                .isPresent();
        if (takenByAnother) {
            throw new IllegalArgumentException(msg("msg.role.hierarchy.duplicate"));
        }

        validateHierarchyString(hierarchyString);

        validateHierarchyLogic(hierarchyString);

        lastAdministratorGuard.refuseRolesAboveAdministrator(hierarchyString);

        existingEntity.setHierarchyString(hierarchyString);
        existingEntity.setDescription(description);
        // A request that does not say whether the hierarchy is in force leaves it as it is.
        if (roleHierarchyEntity.getIsActive() != null) {
            existingEntity.setIsActive(roleHierarchyEntity.getIsActive());
        }

        RoleHierarchyEntity updatedEntity = roleHierarchyRepository.save(existingEntity);

        // Always validate merged hierarchy if any hierarchy is active
        String merged = getMergedActiveHierarchyString();
        if (!merged.isEmpty()) {
            validateMergedHierarchy(merged);
        }

        // Read by the hierarchy the change leaves, before the console runs on it.
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators, merged);
        hierarchyChangedHere();
        auditHierarchyChange(UPDATED, updatedEntity);

        return updatedEntity;
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public void deleteRoleHierarchy(Long id) {
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        RoleHierarchyEntity target = roleHierarchyRepository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException(
                        msg("msg.role.hierarchy.not.found.id", String.valueOf(id))));
        roleHierarchyRepository.delete(target);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators, getMergedActiveHierarchyString());
        hierarchyChangedHere();
        auditHierarchyChange(DELETED, target);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    @CacheEvict(value = "usersWithAuthorities", allEntries = true)
    public boolean activateRoleHierarchy(Long activeId) {
        lastAdministratorGuard.serializeChanges();
        List<String> administrators = lastAdministratorGuard.administrators();
        authoritiesChanged();
        RoleHierarchyEntity target = roleHierarchyRepository.findById(activeId)
                .orElseThrow(() -> new IllegalArgumentException(
                        msg("msg.role.hierarchy.not.found.id", String.valueOf(activeId))));

        // Toggle activation
        boolean newState = !Boolean.TRUE.equals(target.getIsActive());

        if (newState) {
            // A hierarchy kept from before the check of ROLE_ADMIN is not switched on with such a relation.
            lastAdministratorGuard.refuseRolesAboveAdministrator(target.getHierarchyString());
            // Validate merged hierarchy with this one added
            String currentMerged = getMergedActiveHierarchyString();
            String candidateMerged = currentMerged.isEmpty()
                    ? target.getHierarchyString()
                    : currentMerged + "\n" + target.getHierarchyString();
            validateMergedHierarchy(candidateMerged);
        }

        target.setIsActive(newState);
        roleHierarchyRepository.save(target);
        lastAdministratorGuard.refuseLosingEveryAdministrator(administrators, getMergedActiveHierarchyString());
        hierarchyChangedHere();
        auditHierarchyChange(newState ? ACTIVATED : DEACTIVATED, target);
        return newState;
    }

    /**
     * Gives a renamed role its new name in every hierarchy that has it, in force or not: a hierarchy knows a role by its
     * name alone. Called in the transaction of the rename, once the role has its new name; the console runs on the
     * changed hierarchy when that transaction has committed.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public void renameRole(String previousName, String newName) {
        // A hierarchy may name a role in another case. One that is the name of another role stays that role's.
        Set<String> roleNames = roleRepository.findAll().stream().map(Role::getRoleName).collect(Collectors.toSet());
        Predicate<String> isTheRole = name -> name.equals(previousName)
                || name.equalsIgnoreCase(previousName) && !roleNames.contains(name);

        List<RoleHierarchyEntity> hierarchies = roleHierarchyRepository.findAll();
        // A hierarchy can hold the new name from a role that is gone: with both in it, relations can repeat or turn round.
        boolean nameInUse = hierarchies.stream()
                .anyMatch(hierarchy -> RoleHierarchyText.names(hierarchy.getHierarchyString()).contains(newName));
        boolean inForceChanged = false;
        for (RoleHierarchyEntity hierarchy : hierarchies) {
            String renamed = RoleHierarchyText.renamed(hierarchy.getHierarchyString(), isTheRole, newName);
            if (renamed == null || renamed.equals(hierarchy.getHierarchyString())) {
                continue;
            }
            roleHierarchyRepository.findByHierarchyString(renamed)
                    .filter(other -> !Objects.equals(other.getId(), hierarchy.getId()))
                    .ifPresent(other -> {
                        throw new IllegalArgumentException(msg("msg.role.hierarchy.rename.duplicate", newName,
                                nameOf(hierarchy) + ", " + nameOf(other)));
                    });
            if (nameInUse) {
                validateMergedHierarchy(renamed);
            }
            if (isAdministratorRole(newName)) {
                lastAdministratorGuard.refuseRolesAboveAdministrator(renamed);
            }
            hierarchy.setHierarchyString(renamed);
            roleHierarchyRepository.save(hierarchy);
            auditHierarchyChange(UPDATED, hierarchy);
            inForceChanged |= Boolean.TRUE.equals(hierarchy.getIsActive());
        }
        if (inForceChanged) {
            String merged = getMergedActiveHierarchyString();
            if (nameInUse) {
                validateMergedHierarchy(merged);
            }
            runOnAfterCommit(hierarchyToRunOn(merged));
            announceAfterCommit();
        }
    }

    private static String nameOf(RoleHierarchyEntity hierarchy) {
        return StringUtils.hasText(hierarchy.getDescription()) ? hierarchy.getDescription() : "ID:" + hierarchy.getId();
    }

    /** Runs the console on the hierarchies as they are now, and announces the change to the other nodes. */
    private void hierarchyChangedHere() {
        reloadRoleHierarchyBean();
        announceAfterCommit();
    }

    /** The other nodes read the hierarchies from the database, where the change is once it is committed. */
    private void announceAfterCommit() {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            announce();
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public void afterCommit() {
                announce();
            }
        });
    }

    private void announce() {
        try {
            hierarchyChanged.run();
        } catch (RuntimeException e) {
            log.error("The change of the role hierarchy could not be announced to the other nodes", e);
        }
    }

    /** Before the listeners of the change, which answer for the accounts by the hierarchy in force. */
    private void runOnAfterCommit(String hierarchyInForce) {
        if (!TransactionSynchronizationManager.isSynchronizationActive()) {
            runOn(hierarchyInForce);
            return;
        }
        TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
            @Override
            public int getOrder() {
                return HIGHEST_PRECEDENCE;
            }

            @Override
            public void afterCommit() {
                runOn(hierarchyInForce);
            }
        });
    }

    private void runOn(String hierarchyInForce) {
        try {
            roleHierarchy.setHierarchy(hierarchyInForce);
        } catch (Exception e) {
            log.error("Failed to reload RoleHierarchyImpl bean dynamically. Error: {}", e.getMessage(), e);
        }
    }

    /**
     * Validate merged hierarchy string for conflicts across multiple active hierarchies.
     * Checks: circular references, reverse relations, duplicate relations.
     */
    public void validateMergedHierarchy(String mergedString) {
        if (mergedString == null || mergedString.trim().isEmpty()) return;
        String normalized = mergedString.replace("\\n", "\n");
        validateHierarchyLogic(normalized);
    }

    public void reloadRoleHierarchyBean() {
        try {
            runOn(hierarchyToRunOn(getActiveRoleHierarchyString()));
        } catch (Exception e) {
            log.error("Failed to reload RoleHierarchyImpl bean dynamically. Error: {}", e.getMessage(), e);
        }
    }

    /**
     * The hierarchy in force, of the authorities the roles give: a role called {@code manager} gives {@code ROLE_MANAGER},
     * and its relations took no effect while the hierarchy kept them under the name.
     */
    private static String hierarchyToRunOn(String hierarchyString) {
        String lines = hierarchyString == null ? "" : hierarchyString.replace("\\n", "\n");
        return RoleHierarchyText.asAuthorities(withoutRolesAboveAdministrator(lines));
    }

    /**
     * The hierarchy without a relation that places a role above {@code ROLE_ADMIN}. Such a relation is refused when a
     * hierarchy is saved or switched on; one kept from before that check would make the holders of the role above it
     * administrators of the console, so the console does not run on it.
     */
    static String withoutRolesAboveAdministrator(String hierarchyString) {
        if (hierarchyString == null || hierarchyString.isBlank()) {
            return hierarchyString;
        }
        List<String> kept = new ArrayList<>();
        for (String line : hierarchyString.split("\n")) {
            String[] roles = line.split(">");
            boolean aboveAdministrator = Arrays.stream(roles).skip(1)
                    .map(String::trim)
                    .anyMatch(RoleHierarchyService::isAdministratorRole);
            if (aboveAdministrator) {
                log.warn("[RoleHierarchy] A relation that places a role above {} is left out of the hierarchy in force: "
                        + "{}", ConsoleSession.ADMIN_AUTHORITY, line.trim());
                continue;
            }
            kept.add(line);
        }
        return String.join("\n", kept);
    }

    private static boolean isAdministratorRole(String token) {
        return StringUtils.hasText(token)
                && (ConsoleSession.ADMIN_AUTHORITY.equalsIgnoreCase(token)
                || ConsoleSession.ADMIN_AUTHORITY.equalsIgnoreCase(RoleAuthority.authorityOf(token)));
    }

    /** The relations of a hierarchy, refused when there is none. */
    private String requiredHierarchy(String hierarchyString) {
        String value = hierarchyString == null ? "" : hierarchyString.trim();
        if (value.isEmpty() || !value.contains(">")) {
            throw new IllegalArgumentException(msg("msg.role.hierarchy.empty"));
        }
        return value;
    }

    private void validateHierarchyString(String hierarchyString) {
        if (hierarchyString == null || hierarchyString.trim().isEmpty()) {
            return;
        }

        if (hierarchyString.contains("\\n")) {
            hierarchyString = hierarchyString.replace("\\n", "\n");
        }

        Set<String> referencedRoleNames = Arrays.stream(hierarchyString.split("[\\r\\n]+"))
                .flatMap(line -> Arrays.stream(line.split("\\s*>\\s*")))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());

        Set<String> existingRoleNames = roleRepository.findAll().stream()
                .map(role -> role.getRoleName().toUpperCase(Locale.ROOT))
                .collect(Collectors.toSet());

        for (String roleName : referencedRoleNames) {
            if (!existingRoleNames.contains(roleName.toUpperCase(Locale.ROOT))) {
                throw new IllegalArgumentException(msg("msg.role.hierarchy.role.missing", roleName));
            }
        }
    }

    private void validateHierarchyLogic(String hierarchyString) {
        if (hierarchyString == null || hierarchyString.trim().isEmpty()) {
            return;
        }

        Map<String, Set<String>> graph = new HashMap<>();
        Set<String> allRoles = new HashSet<>();
        List<String[]> relations = new ArrayList<>();

        Arrays.stream(hierarchyString.split("\\n"))
                .map(String::trim)
                .filter(s -> s.contains(">"))
                .forEach(relation -> {
                    String[] parts = relation.split(">");
                    if (parts.length == 2) {
                        String parent = parts[0].trim();
                        String child = parts[1].trim();

                        allRoles.add(parent);
                        allRoles.add(child);
                        relations.add(new String[]{parent, child});

                        graph.computeIfAbsent(parent, k -> new HashSet<>()).add(child);
                    }
                });

        Set<String> seenRelations = new HashSet<>();
        for (String[] relation : relations) {
            String relationKey = relation[0] + ">" + relation[1];
            if (!seenRelations.add(relationKey)) {
                throw new IllegalArgumentException(msg("msg.role.hierarchy.duplicate.relation", relationKey));
            }
        }

        for (String[] relation : relations) {
            String reverseKey = relation[1] + ">" + relation[0];
            if (seenRelations.contains(reverseKey)) {
                throw new IllegalArgumentException(msg("msg.role.hierarchy.reverse.relation", relation[0], relation[1]));
            }
        }

        for (String[] relation : relations) {
            if (isTransitivelyConnected(graph, relation[0], relation[1])) {
                throw new IllegalArgumentException(msg("msg.role.hierarchy.redundant", relation[0], relation[1]));
            }
        }

        for (String role : allRoles) {
            if (hasCycle(graph, role, new HashSet<>(), new HashSet<>())) {
                throw new IllegalArgumentException(msg("msg.role.hierarchy.cycle", role));
            }
        }
    }

    private boolean isTransitivelyConnected(Map<String, Set<String>> graph, String start, String end) {

        Map<String, Set<String>> tempGraph = new HashMap<>();
        for (Map.Entry<String, Set<String>> entry : graph.entrySet()) {
            tempGraph.put(entry.getKey(), new HashSet<>(entry.getValue()));
        }

        if (tempGraph.containsKey(start)) {
            tempGraph.get(start).remove(end);
        }

        Queue<String> queue = new LinkedList<>();
        Set<String> visited = new HashSet<>();
        queue.offer(start);

        while (!queue.isEmpty()) {
            String current = queue.poll();
            if (visited.contains(current)) continue;
            visited.add(current);

            Set<String> children = tempGraph.get(current);
            if (children != null) {
                for (String child : children) {
                    if (child.equals(end)) {
                        return true;
                    }
                    queue.offer(child);
                }
            }
        }

        return false;
    }

    private boolean hasCycle(Map<String, Set<String>> graph, String node, Set<String> visited, Set<String> recursionStack) {
        visited.add(node);
        recursionStack.add(node);

        Set<String> children = graph.get(node);
        if (children != null) {
            for (String child : children) {
                if (!visited.contains(child)) {
                    if (hasCycle(graph, child, visited, recursionStack)) {
                        return true;
                    }
                } else if (recursionStack.contains(child)) {
                    return true;
                }
            }
        }

        recursionStack.remove(node);
        return false;
    }

}
