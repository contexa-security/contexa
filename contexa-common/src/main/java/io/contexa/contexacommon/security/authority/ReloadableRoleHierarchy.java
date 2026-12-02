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

import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;

import java.util.Collection;

/**
 * Contexa's own role hierarchy, whose rules the console reloads while the application runs: the policies and accounts that
 * were given this instance follow the new rules at once.
 * <p>
 * Spring Security 7 made {@link RoleHierarchyImpl} immutable (no public constructor, no {@code setHierarchy}); this keeps the
 * reloading that Contexa did with {@code RoleHierarchyImpl#setHierarchy} on Spring Security 6. A hierarchy is read by
 * {@link RoleHierarchyImpl#fromHierarchy(String)}, which parses the text as {@code setHierarchy} did. Until the first
 * {@link #setHierarchy(String)} there are no rules, and a non-empty collection of authorities cannot be expanded, as with a
 * {@code RoleHierarchyImpl} built by its no-argument constructor; a text that cannot be read keeps the rules already set.
 */
public class ReloadableRoleHierarchy implements RoleHierarchy {

    private volatile RoleHierarchyImpl rules;

    /**
     * Replaces the rules with the given hierarchy text (lines of {@code ROLE_A > ROLE_B}).
     */
    public void setHierarchy(String hierarchy) {
        this.rules = RoleHierarchyImpl.fromHierarchy(hierarchy);
    }

    @Override
    public Collection<GrantedAuthority> getReachableGrantedAuthorities(Collection<? extends GrantedAuthority> authorities) {
        if (authorities == null || authorities.isEmpty()) {
            return AuthorityUtils.NO_AUTHORITIES;
        }
        return rules.getReachableGrantedAuthorities(authorities);
    }
}
