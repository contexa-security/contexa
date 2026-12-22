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

import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {

    @Query(value = "SELECT * FROM ctxa_role r WHERE r.expression = false " +
            "AND (CAST(:keyword AS text) IS NULL OR r.role_name ILIKE '%' || CAST(:keyword AS text) || '%' " +
            "OR r.role_desc ILIKE '%' || CAST(:keyword AS text) || '%') " +
            "ORDER BY r.role_id DESC",
            countQuery = "SELECT COUNT(*) FROM ctxa_role r WHERE r.expression = false " +
            "AND (CAST(:keyword AS text) IS NULL OR r.role_name ILIKE '%' || CAST(:keyword AS text) || '%' " +
            "OR r.role_desc ILIKE '%' || CAST(:keyword AS text) || '%')",
            nativeQuery = true)
    Page<Role> searchByKeyword(@Param("keyword") String keyword, Pageable pageable);
    Page<Role> findByRoleNameContainingIgnoreCaseOrRoleDescContainingIgnoreCase(String roleName, String roleDesc, Pageable pageable);

    Optional<Role> findByRoleName(String name);

    /**
     * Every role, each row locked for the rest of the transaction. The console takes it first when it changes who may
     * administer it, so that two such changes follow one another instead of both reading the other's state as it was.
     * The rows are taken in the order of their identifiers, so two of them never wait on each other.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from Role r order by r.id")
    List<Role> findAllForUpdate();

    /** How many accounts hold the role directly. */
    @Query("select count(ur) from UserRole ur where ur.role.id = :roleId")
    long countAccountsHolding(@Param("roleId") Long roleId);

    /** How many groups hold the role. */
    @Query("select count(gr) from GroupRole gr where gr.role.id = :roleId")
    long countGroupsHolding(@Param("roleId") Long roleId);

    /**
     * The roles that give their holders the authority, by the rule of {@link RoleAuthority#authorityOf}: a role named
     * {@code ROLE_SALES} and a role named {@code sales} both give {@code ROLE_SALES}. The authority of every role starts
     * with {@code ROLE_}, so any other name gives an empty list.
     */
    default List<Role> findAllGrantingAuthority(String authority) {
        if (authority == null || !authority.startsWith("ROLE_")) {
            return List.of();
        }
        return findAll().stream()
                .filter(role -> role.getRoleName() != null && !role.getRoleName().isEmpty()
                        && RoleAuthority.authorityOf(role.getRoleName()).equals(authority))
                .toList();
    }

    @Override
    void delete(Role role);

    /** The name of the role alone, without loading the role into the session. */
    @Query("select r.roleName from Role r where r.id = :id")
    Optional<String> findRoleNameById(@Param("id") Long id);

    /** How many groups were given the role without any of the permissions named. */
    @Query("SELECT COUNT(gr.group.id) FROM GroupRole gr WHERE gr.role.id = :id AND NOT EXISTS ("
            + "SELECT 1 FROM GroupRolePermission grp WHERE grp.role.id = gr.role.id AND grp.group.id = gr.group.id"
            + " AND grp.permission.name IN :permissionNames)")
    long countGroupsHoldingWithout(@Param("id") Long id, @Param("permissionNames") Collection<String> permissionNames);

    /** How many accounts were given the role directly without any of the permissions named. */
    @Query("SELECT COUNT(ur.user.id) FROM UserRole ur WHERE ur.role.id = :id AND NOT EXISTS ("
            + "SELECT 1 FROM UserRolePermission urp WHERE urp.role.id = ur.role.id AND urp.user.id = ur.user.id"
            + " AND urp.permission.name IN :permissionNames)")
    long countAccountsHoldingWithout(@Param("id") Long id,
                                     @Param("permissionNames") Collection<String> permissionNames);

    /**
     * How many groups were given the upper role, but not the role itself, and get none of the permissions named by any
     * of their roles: a role given without a choice of permissions gives all of its own.
     */
    @Query("SELECT COUNT(gr.group.id) FROM GroupRole gr WHERE gr.role.id = :upperId"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRole own WHERE own.group.id = gr.group.id AND own.role.id = :id)"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission grp WHERE grp.group.id = gr.group.id"
            + " AND grp.role.enabled = true AND grp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRole held JOIN held.role.rolePermissions rp"
            + " WHERE held.group.id = gr.group.id AND held.role.enabled = true AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission chosen WHERE chosen.group.id = held.group.id"
            + " AND chosen.role.id = held.role.id))")
    long countGroupsInheritingWithout(@Param("upperId") Long upperId, @Param("id") Long id,
                                      @Param("permissionNames") Collection<String> permissionNames);

    /**
     * As {@link #countGroupsInheritingWithout}, for the accounts given the upper role directly: the permissions counted
     * are the ones of their own roles and of the roles of their groups.
     */
    @Query("SELECT COUNT(ur.user.id) FROM UserRole ur WHERE ur.role.id = :upperId"
            + " AND NOT EXISTS (SELECT 1 FROM UserRole own WHERE own.user.id = ur.user.id AND own.role.id = :id)"
            + " AND NOT EXISTS (SELECT 1 FROM UserRolePermission urp WHERE urp.user.id = ur.user.id"
            + " AND urp.role.enabled = true AND urp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM UserRole held JOIN held.role.rolePermissions rp"
            + " WHERE held.user.id = ur.user.id AND held.role.enabled = true AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM UserRolePermission chosen WHERE chosen.user.id = held.user.id"
            + " AND chosen.role.id = held.role.id))"
            + " AND NOT EXISTS (SELECT 1 FROM UserGroup ug, GroupRolePermission grp WHERE ug.user.id = ur.user.id"
            + " AND grp.group.id = ug.group.id AND grp.role.enabled = true AND grp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM UserGroup ug, GroupRole held JOIN held.role.rolePermissions rp"
            + " WHERE ug.user.id = ur.user.id AND held.group.id = ug.group.id AND held.role.enabled = true"
            + " AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission chosen WHERE chosen.group.id = held.group.id"
            + " AND chosen.role.id = held.role.id))")
    long countAccountsInheritingWithout(@Param("upperId") Long upperId, @Param("id") Long id,
                                        @Param("permissionNames") Collection<String> permissionNames);

    @Query("select r from Role r where r.expression = false")
    List<Role> findAllRolesWithoutExpression();

    @Query("SELECT r FROM Role r LEFT JOIN FETCH r.rolePermissions rp LEFT JOIN FETCH rp.permission p LEFT JOIN FETCH p.managedResource WHERE r.id = :id")
    Optional<Role> findByIdWithPermissions(Long id);

    @Query("SELECT DISTINCT r FROM Role r LEFT JOIN FETCH r.rolePermissions rp LEFT JOIN FETCH rp.permission p LEFT JOIN FETCH p.managedResource")
    List<Role> findAllWithPermissions();

    @Query("SELECT DISTINCT r FROM Role r LEFT JOIN FETCH r.rolePermissions rp LEFT JOIN FETCH rp.permission p LEFT JOIN FETCH p.managedResource WHERE r.id IN :ids")
    List<Role> findAllByIdWithPermissions(@Param("ids") Collection<Long> ids);

    
    @Query("SELECT r FROM Role r " +
            "LEFT JOIN FETCH r.rolePermissions rp " +
            "LEFT JOIN FETCH rp.permission p " +
            "LEFT JOIN FETCH p.managedResource " +
            "WHERE r.id = :id")
    Optional<Role> findByIdWithPermissionsAndResources(@Param("id") Long id);
}

