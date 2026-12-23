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
package io.contexa.contexaiam.admin.web.center.dto;

import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexaiam.admin.web.auth.service.RoleService.KeptGrant;

import java.util.Collections;
import java.util.List;

public final class AccessCenterDtos {

    private AccessCenterDtos() {
    }

    public record AccessCenterStats(
            long userCount,
            long groupCount,
            long roleCount,
            long permissionCount
    ) {
    }

    public record AccessPageResponse<T>(
            List<T> content,
            long totalElements,
            int totalPages
    ) {
    }

    /**
     * The answer to a change of the access center.
     *
     * @param blockingPolicies the policies the automatic policy of a role whose permissions were saved conflicts with, so
     *                         that it is not written; null when nothing blocks it
     * @param keptGrants       the permissions a role lost that groups and users keep, because they were chosen for them;
     *                         null when there are none
     */
    public record AccessActionResponse(
            boolean success,
            String message,
            List<String> blockingPolicies,
            String policyRefusal,
            List<String> openedTargets,
            List<KeptGrant> keptGrants
    ) {
        public AccessActionResponse(boolean success, String message) {
            this(success, message, null);
        }

        public AccessActionResponse(boolean success, String message, List<String> blockingPolicies) {
            this(success, message, blockingPolicies, null, null, null);
        }
    }

    /** What saving the permissions of a role would leave without a policy: addresses, and methods. */
    public record AccessRolePermissionCheckResponse(List<String> openedTargets) {
    }

    public record AccessUserSummaryResponse(
            Long id,
            String username,
            String name,
            String email,
            boolean enabled,
            String department
    ) {
    }

    public record AccessUserDetailResponse(
            Long id,
            String username,
            String name,
            String email,
            String department,
            boolean enabled,
            List<AccessGroupReferenceResponse> groups,
            List<AccessRoleSourceResponse> directRoles,
            List<AccessGroupRoleSourceResponse> groupRoles,
            List<AccessPermissionSourceResponse> permissions
    ) {
    }

    public record AccessGroupSummaryResponse(
            Long id,
            String name,
            String description,
            boolean enabled
    ) {
    }

    public record AccessGroupReferenceResponse(
            Long id,
            String name
    ) {
    }

    public record AccessGroupDetailResponse(
            Long id,
            String name,
            String description,
            boolean enabled,
            List<AccessRoleSummaryResponse> roles,
            List<AccessUserMemberResponse> members
    ) {
    }

    public record AccessUserMemberResponse(
            Long id,
            String username,
            String name
    ) {
    }

    public record AccessRoleSummaryResponse(
            Long id,
            String name,
            String desc
    ) {
    }

    public record AccessRoleListResponse(
            Long id,
            String name,
            String desc,
            boolean enabled,
            int permCount
    ) {
    }

    public record AccessRoleOptionResponse(
            Long id,
            String name,
            String desc,
            boolean enabled,
            List<String> crudPermissions,
            List<AccessPermissionSummaryResponse> extraPermissions
    ) {
    }

    public record AccessRoleSourceResponse(
            Long id,
            String name,
            String desc,
            String source
    ) {
    }

    public record AccessGroupRoleSourceResponse(
            Long id,
            String name,
            String desc,
            String source,
            boolean enabled,
            String groupName,
            boolean groupEnabled
    ) {
    }

    public record AccessRoleDetailResponse(
            Long id,
            String name,
            String desc,
            boolean enabled,
            List<AccessPermissionSummaryResponse> permissions,
            List<AccessUserMemberResponse> directUsers
    ) {
    }

    /** A permission; {@code guardsResource} when an address or method is linked to it. */
    public record AccessPermissionSummaryResponse(
            Long id,
            String name,
            String friendlyName,
            String description,
            boolean guardsResource
    ) {
        public static AccessPermissionSummaryResponse from(Permission permission) {
            return new AccessPermissionSummaryResponse(
                    permission.getId(),
                    permission.getName(),
                    permission.getFriendlyName(),
                    permission.getDescription(),
                    permission.getManagedResource() != null
            );
        }
    }

    public record AccessPermissionSourceResponse(
            String name,
            String friendlyName,
            String source
    ) {
    }

    public static class UpdateUserGroupsRequest {
        private List<Long> groupIds;
        private boolean groupIdsSet;

        public List<Long> getGroupIds() {
            return groupIds;
        }

        public void setGroupIds(List<Long> groupIds) {
            this.groupIdsSet = true;
            this.groupIds = groupIds;
        }

        public List<Long> groupIdsOrEmpty() {
            if (groupIdsSet && groupIds == null) {
                throw new IllegalArgumentException("groupIds must not be null");
            }
            return groupIds != null ? groupIds : Collections.emptyList();
        }
    }

    public static class UpdateRolePermissionsRequest {
        private List<Long> permissionIds;
        private boolean permissionIdsSet;

        public List<Long> getPermissionIds() {
            return permissionIds;
        }

        public void setPermissionIds(List<Long> permissionIds) {
            this.permissionIdsSet = true;
            this.permissionIds = permissionIds;
        }

        public List<Long> permissionIdsOrEmpty() {
            if (permissionIdsSet && permissionIds == null) {
                throw new IllegalArgumentException("permissionIds must not be null");
            }
            return permissionIds != null ? permissionIds : Collections.emptyList();
        }
    }

    public static class AccessRoleAssignmentsRequest {
        private List<AccessRoleAssignmentRequest> roleAssignments;
        private List<Long> roleIds;
        private boolean roleIdsSet;

        public List<AccessRoleAssignmentRequest> getRoleAssignments() {
            return roleAssignments;
        }

        public void setRoleAssignments(List<AccessRoleAssignmentRequest> roleAssignments) {
            this.roleAssignments = roleAssignments;
        }

        public List<Long> getRoleIds() {
            return roleIds;
        }

        public void setRoleIds(List<Long> roleIds) {
            this.roleIdsSet = true;
            this.roleIds = roleIds;
        }

        public List<Long> roleIdsOrEmpty() {
            if (roleIdsSet && roleIds == null) {
                throw new IllegalArgumentException("roleIds must not be null");
            }
            return roleIds != null ? roleIds : Collections.emptyList();
        }
    }

    public static class AccessRoleAssignmentRequest {
        private Long roleId;
        private List<String> crudPermissions;
        private boolean crudPermissionsSet;
        private List<Long> extraPermissionIds;

        public Long getRoleId() {
            return roleId;
        }

        public void setRoleId(Long roleId) {
            this.roleId = roleId;
        }

        public List<String> getCrudPermissions() {
            return crudPermissions;
        }

        public void setCrudPermissions(List<String> crudPermissions) {
            this.crudPermissionsSet = true;
            this.crudPermissions = crudPermissions;
        }

        public List<String> crudPermissionsOrDefault() {
            if (crudPermissionsSet && crudPermissions == null) {
                throw new IllegalArgumentException("crudPermissions must not be null");
            }
            return crudPermissions != null ? crudPermissions : List.of("READ");
        }

        public List<Long> getExtraPermissionIds() {
            return extraPermissionIds;
        }

        public void setExtraPermissionIds(List<Long> extraPermissionIds) {
            this.extraPermissionIds = extraPermissionIds;
        }

        public List<Long> extraPermissionIdsOrEmpty() {
            return extraPermissionIds != null ? extraPermissionIds : Collections.emptyList();
        }
    }
}
