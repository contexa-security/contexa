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
package io.contexa.contexaiam.admin.web.auth.service;

import io.contexa.contexacommon.entity.Role;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPoliciesResponse;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface RoleService {
    Role getRole(long id);

    /** The role with its permissions, or empty when there is none: for a caller that must not throw to say so. */
    Optional<Role> findRole(long id);

    /** The name of the role, read without the role itself; empty when there is none. */
    default Optional<String> nameOf(long id) {
        return Optional.empty();
    }

    /**
     * The names of the active policies whose conditions name the role, without the automatic ones, which follow a
     * rename by themselves: the ones an administrator has to change after a rename.
     */
    default List<String> writtenPoliciesNaming(String roleName) {
        return List.of();
    }

    /** The names of the policies the automatic policy of the role conflicts with, so that it is not written. */
    default List<String> policiesBlockingAutomaticPolicy(long id) {
        return List.of();
    }

    /** Why the automatic policy of the role cannot be written, when it is not for a conflict; empty when it can. */
    default Optional<String> refusalOfAutomaticPolicy(long id) {
        return Optional.empty();
    }

    /**
     * What no policy guards any more once the role holds only these permissions, or with none of them once the role is
     * deleted: addresses, as {@code GET /orders}, and methods that open to every signed-in user.
     */
    default List<String> targetsOpenedBy(long id, Collection<Long> permissionIds) {
        return List.of();
    }

    /**
     * A permission of a role that groups and accounts were given by name with the role: they keep it when the role itself
     * loses it.
     *
     * @param groups   the names of the groups
     * @param accounts the user names of the accounts given the role directly
     */
    record KeptGrant(String permissionName, List<String> groups, List<String> accounts) {
    }

    /**
     * What stays given once the role holds only these permissions: the permissions it holds now and then does not, with
     * the groups and accounts that keep them. Those are taken back in the access center, from each of them.
     */
    default List<KeptGrant> grantsKeptWithout(long id, Collection<Long> permissionIds) {
        return List.of();
    }

    /** The holders of a role above another in the role hierarchy who get none of the permissions asked for with it. */
    record InheritedRoleGap(String roleName, long groups, long accounts) {
    }

    /**
     * The groups and accounts that have the role by the hierarchy in force alone, from a role above it, and get none of the
     * permissions named: one entry for each role above that has such holders.
     */
    default List<InheritedRoleGap> inheritedHoldersWithout(long id, Collection<String> permissionNames) {
        return List.of();
    }

    /** How many groups were given the role without any of the permissions named. */
    default long groupsHoldingWithout(long id, Collection<String> permissionNames) {
        return 0;
    }

    /** How many accounts were given the role directly without any of the permissions named. */
    default long accountsHoldingWithout(long id, Collection<String> permissionNames) {
        return 0;
    }

    List<Role> getRoles();
    List<Role> getRolesWithoutExpression();
    Page<Role> searchRoles(String keyword, Pageable pageable);

    /** As {@link #searchRoles}, with the expression roles too: for the list a role is edited and deleted from. */
    default Page<Role> searchAllRoles(String keyword, Pageable pageable) {
        return searchRoles(keyword, pageable);
    }

    Optional<AffectedPoliciesResponse> getAffectedPolicies(Long id);
    Role createRole(Role role, List<Long> permissionIds);
    Role updateRole(Role role, List<Long> permissionIds);
    void deleteRole(long id);
}