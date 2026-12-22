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

import io.contexa.contexaiam.domain.entity.policy.Policy;
import lombok.Data;

import java.util.List;
import java.util.Set;

@Data
public class BatchCreateRequest {
    private Set<Long> roleIds;
    private Policy.Effect effect = Policy.Effect.ALLOW;
    private List<BatchItem> items;
    /** The name typed in, the start of the name of each policy; without it each is named after its rule and resource. */
    private String policyName;
    /** The description of each policy; without it each is described by its resource. */
    private String description;
    /** An expression permission, the whole condition of each policy in place of the roles and CRUD permissions. */
    private Long spelId;

    @Data
    public static class BatchItem {
        private Long resourceId;
        private Long permissionId;
        private String permissionName;
        private String resourceIdentifier;
        private String resourceType;
        private String httpMethod;
        private Set<String> crudPermissions;
    }
}
