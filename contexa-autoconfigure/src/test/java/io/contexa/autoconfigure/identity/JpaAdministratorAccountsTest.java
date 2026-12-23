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
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.UserRole;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.UserRepository;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.data.jpa.test.autoconfigure.DataJpaTest;
import org.springframework.boot.persistence.autoconfigure.EntityScan;
import org.springframework.context.annotation.ComponentScan;
import org.springframework.context.annotation.FilterType;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The account of contexa.iam.seed.admin.password brings back a console nobody can enter any more, so it is an
 * administrator whatever became of the administrators group. The roles are read as a sign-in counts them: a role or a
 * group that is switched off gives nothing.
 */
@DataJpaTest(properties = {
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "spring.liquibase.enabled=false"
})
class JpaAdministratorAccountsTest {

    @Autowired
    private UserRepository users;

    @Autowired
    private GroupRepository groups;

    @Autowired
    private RoleRepository roles;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private EntityManager entityManager;

    private AdministratorAccounts accounts;
    private Role administrator;
    private Group administrators;

    @BeforeEach
    void theAdministratorsGroup() {
        accounts = new JpaAdministratorAccounts(users, groups, roles, new TransactionTemplate(transactions));
        administrator = keep(Role.builder().roleName("ROLE_ADMIN").build());
        keep(Role.builder().roleName("ROLE_USER").build());
        administrators = keep(Group.builder().name("Administrators").build());
        keep(GroupRole.builder().group(administrators).role(administrator).build());
    }

    @Test
    @DisplayName("the group makes the account an administrator, and nothing is given beside it")
    void byTheGroup() {
        Users created = made(administrators.getId(), true);

        assertThat(created.getRoleNames()).containsExactly("ROLE_ADMIN");
        assertThat(created.getUserRoles()).isEmpty();
        assertThat(created.getUserGroups()).extracting(joined -> joined.getGroup().getId())
                .containsExactly(administrators.getId());
    }

    @Test
    @DisplayName("a group that is switched off stays so, and the account is given the role itself")
    void theGroupIsSwitchedOff() {
        administrators.setEnabled(false);

        Users created = made(administrators.getId(), true);

        assertThat(created.getRoleNames()).containsExactly("ROLE_ADMIN");
        assertThat(created.getUserRoles()).extracting(UserRole::getRole).extracting(Role::getRoleName)
                .containsExactly("ROLE_ADMIN");
        assertThat(created.getUserGroups()).extracting(UserGroup::getGroup).extracting(Group::isEnabled)
                .containsExactly(false);
    }

    @Test
    @DisplayName("so it is when the group has lost the role, and when the group is gone")
    void theGroupGivesNoAdministration() {
        Group emptied = keep(Group.builder().name("Emptied").build());

        assertThat(made(emptied.getId(), true).getRoleNames()).containsExactly("ROLE_ADMIN");
        Users withoutGroup = made(987654L, true);
        assertThat(withoutGroup.getRoleNames()).containsExactly("ROLE_ADMIN");
        assertThat(withoutGroup.getUserGroups()).isEmpty();
    }

    @Test
    @DisplayName("without a role that is switched on and gives ROLE_ADMIN the account is told to be no administrator")
    void noRoleGivesAdministration() {
        administrator.setEnabled(false);

        assertThat(made(administrators.getId(), false).getRoleNames()).isEmpty();
    }

    private Users made(long groupId, boolean anAdministrator) {
        entityManager.flush();
        entityManager.clear();
        long id = accounts.create("rescue-" + groupId, "rescue-" + groupId + "@example.com", "{noop}secret", "Administrator");
        assertThat(accounts.makeAdministrator(id, groupId)).isEqualTo(anAdministrator);
        entityManager.flush();
        entityManager.clear();
        return users.findById(id).orElseThrow();
    }

    private <T> T keep(T entity) {
        entityManager.persist(entity);
        return entity;
    }

    @SpringBootConfiguration
    @EntityScan(basePackageClasses = Users.class)
    @EnableJpaRepositories(basePackageClasses = RoleRepository.class,
            includeFilters = @ComponentScan.Filter(type = FilterType.ASSIGNABLE_TYPE,
                    classes = {RoleRepository.class, GroupRepository.class, UserRepository.class}))
    static class Persistence {
    }
}
