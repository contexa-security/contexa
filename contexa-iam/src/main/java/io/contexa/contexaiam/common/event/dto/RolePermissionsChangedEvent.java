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
package io.contexa.contexaiam.common.event.dto;

import lombok.Getter;

@Getter
public class RolePermissionsChangedEvent extends DomainEvent {
    private final Long roleId;
    /** The name the role had before this change, or null when the change did not rename it. */
    private final String previousRoleName;

    public RolePermissionsChangedEvent(Long roleId) {
        this(roleId, null);
    }

    public RolePermissionsChangedEvent(Long roleId, String previousRoleName) {
        this.roleId = roleId;
        this.previousRoleName = previousRoleName;
    }
}
