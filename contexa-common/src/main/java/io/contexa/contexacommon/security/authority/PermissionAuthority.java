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
package io.contexa.contexacommon.security.authority;

import java.util.Locale;
import io.contexa.contexacommon.entity.Permission;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.util.Assert;

import java.io.Serializable;
import java.util.Objects;


public class PermissionAuthority implements GrantedAuthority, Serializable {
    private static final long serialVersionUID = 1L;

    private final String authority;
    private final Long permissionId; 
    private final String permissionName; 
    private final String targetType; 
    private final String actionType; 

    public PermissionAuthority(Permission permission) {
        Assert.notNull(permission, "Permission cannot be null");
        Assert.notNull(permission.getId(), "Permission ID cannot be null");
        Assert.hasText(permission.getName(), "Permission name cannot be empty");

        this.authority = authorityOf(permission.getName());
        this.permissionId = permission.getId();
        this.permissionName = permission.getName();
        this.targetType = permission.getTargetType();
        this.actionType = permission.getActionType();
    }

    /**
     * The authority a permission gives to the people who hold it: its name in upper case. This is the one place the rule
     * is written. A policy condition that asks for a permission, and anything that reads such a condition back, must use
     * this name: the name of a permission in lower case is not an authority of anybody.
     */
    public static String authorityOf(String permissionName) {
        Assert.hasText(permissionName, "Permission name cannot be empty");
        return permissionName.toUpperCase(Locale.ROOT);
    }

    @Override
    public String getAuthority() {
        return authority;
    }

    public Long getPermissionId() {
        return permissionId;
    }

    public String getPermissionName() {
        return permissionName;
    }

    public String getTargetType() {
        return targetType;
    }

    public String getActionType() {
        return actionType;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false; 
        PermissionAuthority that = (PermissionAuthority) o;
        return Objects.equals(permissionId, that.permissionId) && Objects.equals(permissionName, that.permissionName);
        
    }

    @Override
    public int hashCode() {
        return Objects.hash(permissionId, permissionName);
    }

    @Override
    public String toString() {
        return "PermissionAuthority{" +
                "authority='" + authority + '\'' +
                ", permissionId=" + permissionId +
                '}';
    }
}
