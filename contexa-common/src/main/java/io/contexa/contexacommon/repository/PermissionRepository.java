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
package io.contexa.contexacommon.repository;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PermissionRepository extends JpaRepository<Permission, Long> {

    @Query(value = "SELECT p FROM Permission p LEFT JOIN FETCH p.managedResource mr " +
            "WHERE mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.NEEDS_DEFINITION " +
            "AND mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.EXCLUDED " +
            "AND p.id NOT IN :excludeIds " +
            "AND (:pattern IS NULL OR LOWER(p.name) LIKE :pattern " +
            "OR LOWER(p.friendlyName) LIKE :pattern)",
            countQuery = "SELECT COUNT(p) FROM Permission p LEFT JOIN p.managedResource mr " +
            "WHERE mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.NEEDS_DEFINITION " +
            "AND mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.EXCLUDED " +
            "AND p.id NOT IN :excludeIds " +
            "AND (:pattern IS NULL OR LOWER(p.name) LIKE :pattern " +
            "OR LOWER(p.friendlyName) LIKE :pattern)")
    Page<Permission> searchAvailablePermissions(
            @Param("pattern") String pattern,
            @Param("excludeIds") Collection<Long> excludeIds,
            Pageable pageable);
    Optional<Permission> findByName(String name);

    /** A page of all permissions, each read together with the resource it guards. */
    @EntityGraph(attributePaths = "managedResource")
    Page<Permission> findAllWithManagedResourceBy(Pageable pageable);

    /** The permission, read together with the resource it guards. */
    @EntityGraph(attributePaths = "managedResource")
    Optional<Permission> findWithManagedResourceById(Long id);

    /**
     * The permissions whose name, friendly name or description contains the text, each read together with the resource it
     * guards: a screen that lists them shows that resource after the session of this query has ended.
     */
    @EntityGraph(attributePaths = "managedResource")
    Page<Permission> findByNameContainingIgnoreCaseOrFriendlyNameContainingIgnoreCaseOrDescriptionContainingIgnoreCase(
            String name, String friendlyName, String description, Pageable pageable);

    /**
     * The permissions of the names. A policy condition names a permission by the authority it gives its holders, its name
     * in upper case ({@link PermissionAuthority#authorityOf}), so one with a name in lower case is found by that too.
     */
    @Query("SELECT DISTINCT p FROM Permission p LEFT JOIN FETCH p.managedResource "
            + "WHERE p.name IN :names OR UPPER(p.name) IN :names")
    List<Permission> findAllByNameIn(@Param("names") Set<String> names);

    
    @Query("SELECT p FROM Permission p " +
            "LEFT JOIN FETCH p.managedResource mr " +
            "WHERE mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.NEEDS_DEFINITION " +
            "AND mr.status <> io.contexa.contexacommon.entity.ManagedResource.Status.EXCLUDED")
    List<Permission> findDefinedPermissionsWithDetails();

    @Query("SELECT p FROM Permission p " +
            "JOIN p.managedResource mr " +
            "WHERE mr.resourceType = :resourceType " +
            "AND mr.resourceIdentifier = :resourceIdentifier")
    List<Permission> findByResourceTypeAndIdentifier(
            @Param("resourceType") ManagedResource.ResourceType resourceType,
            @Param("resourceIdentifier") String resourceIdentifier
    );

    @Query("SELECT COUNT(rp) FROM RolePermission rp WHERE rp.permission.id = :permissionId")
    long countRoleAssignments(@Param("permissionId") Long permissionId);

    /** The name of the permission alone, without loading the permission into the session. */
    @Query("SELECT p.name FROM Permission p WHERE p.id = :permissionId")
    Optional<String> findNameById(@Param("permissionId") Long permissionId);

    /** The roles that hold the permission. */
    @Query("SELECT rp.role.id FROM RolePermission rp WHERE rp.permission.id = :permissionId ORDER BY rp.role.id")
    List<Long> findRoleIdsHolding(@Param("permissionId") Long permissionId);

    /**
     * The choices of the permission that groups were left with after losing the role they were made for
     * ({@link GroupRepository#deletePermissionsOfRolesNotHeld}): they give nobody the permission, yet reference it.
     */
    @Modifying
    @Query("DELETE FROM GroupRolePermission grp WHERE grp.permission.id = :permissionId AND NOT EXISTS "
            + "(SELECT 1 FROM GroupRole held WHERE held.group.id = grp.group.id AND held.role.id = grp.role.id)")
    void deleteGroupAssignmentsOfRolesNotHeld(@Param("permissionId") Long permissionId);

    /** How many roles given to groups carry the permission with them. */
    @Query("SELECT COUNT(grp) FROM GroupRolePermission grp WHERE grp.permission.id = :permissionId")
    long countGroupAssignments(@Param("permissionId") Long permissionId);

    /** How many roles given to accounts carry the permission with them. */
    @Query("SELECT COUNT(urp) FROM UserRolePermission urp WHERE urp.permission.id = :permissionId")
    long countAccountAssignments(@Param("permissionId") Long permissionId);

    /**
     * The names of the permissions no resource links and no role carries, by itself, to a group or to an account:
     * the ones the policy center's cleanup keeps only when a policy names them.
     */
    @Query("SELECT p.name FROM Permission p WHERE p.managedResource IS NULL "
            + "AND NOT EXISTS (SELECT rp FROM RolePermission rp WHERE rp.permission = p) "
            + "AND NOT EXISTS (SELECT grp FROM GroupRolePermission grp WHERE grp.permission = p) "
            + "AND NOT EXISTS (SELECT urp FROM UserRolePermission urp WHERE urp.permission = p)")
    List<String> findNamesWithoutResourceOrAssignment();

    @Modifying
    @Query("DELETE FROM Permission p WHERE p.id IN :ids")
    void deleteAllByIds(@Param("ids") Collection<Long> ids);
}