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

/**
 * The part of the queries on who holds a role that says a holder gets none of the permissions named
 * ({@code :permissionNames}), by the rule of a sign-in: a role gives the permissions chosen when it was given, or all of
 * its own when none was chosen, and a role or a group switched off gives none.
 */
final class RoleHolderQueries {

    /** Of the group {@code gr.group}. */
    static final String GROUP_WITHOUT = ""
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission grp WHERE grp.group.id = gr.group.id"
            + " AND grp.role.enabled = true AND grp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRole held JOIN held.role.rolePermissions rp"
            + " WHERE held.group.id = gr.group.id AND held.role.enabled = true AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission chosen WHERE chosen.group.id = held.group.id"
            + " AND chosen.role.id = held.role.id))";

    /** Of the account {@code ur.user}, by its own roles and by the roles of its groups. */
    static final String ACCOUNT_WITHOUT = ""
            + " AND NOT EXISTS (SELECT 1 FROM UserRolePermission urp WHERE urp.user.id = ur.user.id"
            + " AND urp.role.enabled = true AND urp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM UserRole held JOIN held.role.rolePermissions rp"
            + " WHERE held.user.id = ur.user.id AND held.role.enabled = true AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM UserRolePermission chosen WHERE chosen.user.id = held.user.id"
            + " AND chosen.role.id = held.role.id))"
            + " AND NOT EXISTS (SELECT 1 FROM UserGroup ug, GroupRolePermission grp WHERE ug.user.id = ur.user.id"
            + " AND ug.group.enabled = true"
            + " AND grp.group.id = ug.group.id AND grp.role.enabled = true AND grp.permission.name IN :permissionNames)"
            + " AND NOT EXISTS (SELECT 1 FROM UserGroup ug, GroupRole held JOIN held.role.rolePermissions rp"
            + " WHERE ug.user.id = ur.user.id AND ug.group.enabled = true"
            + " AND held.group.id = ug.group.id AND held.role.enabled = true"
            + " AND rp.permission.name IN :permissionNames"
            + " AND NOT EXISTS (SELECT 1 FROM GroupRolePermission chosen WHERE chosen.group.id = held.group.id"
            + " AND chosen.role.id = held.role.id))";

    private RoleHolderQueries() {
    }
}
