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
package io.contexa.autoconfigure.identity;

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.UserRole;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import lombok.extern.slf4j.Slf4j;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;

/** The administrator seed's accounts through the user, group and role repositories, in Contexa's JPA transaction. */
@Slf4j
final class JpaAdministratorAccounts implements AdministratorAccounts {

    private static final String ADMIN_AUTHORITY = "ROLE_ADMIN";

    private final UserRepository users;
    private final GroupRepository groups;
    private final RoleRepository roles;
    private final TransactionTemplate transactions;

    JpaAdministratorAccounts(UserRepository users, GroupRepository groups, RoleRepository roles,
                             TransactionTemplate transactions) {
        this.users = users;
        this.groups = groups;
        this.roles = roles;
        this.transactions = transactions;
    }

    @Override
    public boolean exists(String username, String email) {
        return users.findByUsername(username).isPresent()
                || users.findFirstByEmailIgnoreCaseAndBridgeManagedFalse(email).isPresent();
    }

    @Override
    public long create(String username, String email, String encodedPassword, String name) {
        Users saved = users.save(Users.builder()
                .username(username)
                .email(email)
                .password(encodedPassword)
                .name(name)
                .enabled(true)
                .accountLocked(false)
                .credentialsExpired(false)
                .failedLoginAttempts(0)
                .mfaEnabled(true)
                .bridgeManaged(false)
                .externalAuthOnly(false)
                // The password policy counts a password's age from this: without it the password never expired
                .passwordChangedAt(LocalDateTime.now())
                .build());
        return saved.getId();
    }

    @Override
    public boolean makeAdministrator(long userId, long administratorsGroupId) {
        return Boolean.TRUE.equals(transactions.execute(status -> {
            Users user = users.findById(userId)
                    .orElseThrow(() -> new IllegalStateException("The administrator " + userId + " is gone"));
            Group group = groups.findById(administratorsGroupId).orElse(null);
            if (group != null) {
                user.getUserGroups().add(UserGroup.builder().user(user).group(group).build());
                if (group.isEnabled() && group.getGroupRoles().stream()
                        .anyMatch(given -> givesAdministration(given.getRole()))) {
                    return true;
                }
            }
            // The one who asks for this account may have no other way into the console: a group that someone deleted,
            // switched off or took the role from stays as it is, and the account is given the role itself.
            Role administrator = roles.findAll().stream().filter(JpaAdministratorAccounts::givesAdministration)
                    .findFirst().orElse(null);
            if (administrator == null) {
                return false;
            }
            user.getUserRoles().add(UserRole.builder().user(user).role(administrator).build());
            log.info("[IamSeedData] The administrators group {} {}, so '{}' is given the role {} itself",
                    administratorsGroupId, group == null ? "is missing" : "is switched off or gives no "
                            + ADMIN_AUTHORITY, user.getUsername(), administrator.getRoleName());
            return true;
        }));
    }

    private static boolean givesAdministration(Role role) {
        return role != null && role.isEnabled() && ADMIN_AUTHORITY.equals(RoleAuthority.authorityOf(role.getRoleName()));
    }
}
