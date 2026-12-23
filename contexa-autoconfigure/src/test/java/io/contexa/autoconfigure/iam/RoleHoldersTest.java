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
package io.contexa.autoconfigure.iam;

import io.contexa.contexacommon.entity.Group;
import io.contexa.contexacommon.entity.GroupRole;
import io.contexa.contexacommon.entity.GroupRolePermission;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.entity.UserGroup;
import io.contexa.contexacommon.entity.UserRole;
import io.contexa.contexacommon.entity.UserRolePermission;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.GroupRepository;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaiam.domain.entity.policy.Policy;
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
import org.springframework.data.domain.PageRequest;
import org.springframework.data.jpa.repository.config.EnableJpaRepositories;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The queries behind the console's words on who holds a role: the groups and accounts that have it, given or from a role
 * above it, and get none of the permissions asked for, by the permissions a sign-in would give them; the permissions a condition
 * names by their authority; and the list of roles with the expression roles in it. A group that is switched off gives its
 * members nothing. What a group chose with a role it has lost is cleared; what stays given when a role loses a permission
 * is told.
 */
@DataJpaTest(properties = {
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "spring.flyway.enabled=false",
        "spring.liquibase.enabled=false"
})
class RoleHoldersTest {

    private static final Set<String> WRITE = Set.of("WRITE");

    @Autowired
    private RoleRepository roles;

    @Autowired
    private PermissionRepository permissions;

    @Autowired
    private GroupRepository groups;

    @Autowired
    private UserRepository users;

    @Autowired
    private EntityManager entityManager;

    private Permission read;
    private Permission write;
    private Role manager;
    private Role staff;

    @BeforeEach
    void aRoleAboveAnother() {
        read = keep(Permission.builder().name("READ").build());
        write = keep(Permission.builder().name("WRITE").build());
        manager = keep(Role.builder().roleName("ROLE_MANAGER").build());
        staff = keep(Role.builder().roleName("ROLE_STAFF").build());
        keep(RolePermission.builder().role(manager).permission(read).build());
        keep(RolePermission.builder().role(manager).permission(write).build());
    }

    @Test
    @DisplayName("a group counts that has the role from above alone and is given none of the permissions by any role")
    void groupsInheritingWithout() {
        Group blocked = group("blocked", manager);
        give(blocked, manager, read);
        give(group("given with the permission", manager), manager, write);
        group("given without a choice, so with all of the role's", manager);
        Group direct = group("given the role itself", manager, staff);
        give(direct, manager, read);
        Role writers = role("ROLE_WRITERS", true, write);
        give(group("given the permission by another role", manager, writers), manager, read);
        Role off = role("ROLE_OFF", false, write);
        Group byARoleSwitchedOff = group("given the permission by a role switched off", manager, off);
        give(byARoleSwitchedOff, manager, read);
        give(byARoleSwitchedOff, off, write);
        clear();

        assertThat(roles.countGroupsInheritingWithout(manager.getId(), staff.getId(), WRITE)).isEqualTo(2);
        assertThat(roles.countGroupsInheritingWithout(manager.getId(), staff.getId(), Set.of("READ", "WRITE"))).isZero();
        assertThat(roles.countGroupsInheritingWithout(staff.getId(), manager.getId(), WRITE)).isZero();
    }

    @Test
    @DisplayName("an account counts that has the role from above alone and is given none of the permissions, by itself or by a group")
    void accountsInheritingWithout() {
        Users blocked = account("blocked", manager);
        give(blocked, manager, read);
        give(account("given with the permission", manager), manager, write);
        account("given without a choice, so with all of the role's", manager);
        give(account("given the role itself", manager, staff), manager, read);
        Role writers = role("ROLE_WRITERS", true, write);
        Role readers = role("ROLE_READERS", true, read);
        Group chosen = group("writers by choice", readers);
        give(chosen, readers, write);
        for (Group group : Set.of(chosen, group("writers without a choice", writers))) {
            Users member = account("member of " + group.getName(), manager);
            give(member, manager, read);
            keep(UserGroup.builder().user(member).group(group).build());
        }
        clear();

        assertThat(roles.countAccountsInheritingWithout(manager.getId(), staff.getId(), WRITE)).isEqualTo(1);
        assertThat(roles.countAccountsInheritingWithout(manager.getId(), staff.getId(), Set.of("READ"))).isEqualTo(1);
    }

    @Test
    @DisplayName("a group or an account given the role counts when no role of it gives the permission")
    void holdersWithout() {
        Role writers = role("ROLE_WRITERS", true, write);
        Role off = role("ROLE_OFF", false, write);
        Group readsAlone = group("chosen without the permission", manager);
        give(readsAlone, manager, read);
        give(group("chosen with the permission", manager), manager, write);
        group("given without a choice, so with all of the role's", manager);
        give(group("given the permission by another role", manager, writers), manager, read);
        group("a role without the permission, given without a choice", staff);
        Users reader = account("reader", manager);
        give(reader, manager, read);
        account("given without a choice", manager);
        give(account("given another role that has it", manager, writers), manager, read);
        Users member = account("member of a group that has it", manager);
        give(member, manager, read);
        keep(UserGroup.builder().user(member).group(group("writers", writers)).build());
        account("given a role switched off", off);
        clear();

        assertThat(roles.countGroupsHoldingWithout(manager.getId(), WRITE)).isEqualTo(1);
        assertThat(roles.countGroupsHoldingWithout(manager.getId(), Set.of("READ", "WRITE"))).isZero();
        assertThat(roles.countGroupsHoldingWithout(staff.getId(), WRITE)).isEqualTo(1);
        assertThat(roles.countAccountsHoldingWithout(manager.getId(), WRITE)).isEqualTo(1);
        assertThat(roles.countAccountsHoldingWithout(manager.getId(), Set.of("READ"))).isZero();
        assertThat(roles.countAccountsHoldingWithout(off.getId(), WRITE)).isEqualTo(1);
    }

    @Test
    @DisplayName("a group that is switched off gives nothing: it is no group without, and helps none of its members")
    void aGroupSwitchedOff() {
        Role writers = role("ROLE_WRITERS", true, write);
        Group off = group("switched off", manager);
        give(off, manager, read);
        off.setEnabled(false);
        Users member = account("member", manager);
        give(member, manager, read);
        Group writing = group("writers switched off", writers);
        writing.setEnabled(false);
        keep(UserGroup.builder().user(member).group(writing).build());
        Users byGroup = account("by the group alone");
        keep(UserGroup.builder().user(byGroup).group(writing).build());
        clear();

        assertThat(roles.countGroupsHoldingWithout(manager.getId(), WRITE)).isZero();
        assertThat(roles.countGroupsInheritingWithout(manager.getId(), staff.getId(), WRITE)).isZero();
        assertThat(roles.countAccountsHoldingWithout(manager.getId(), WRITE)).isEqualTo(1);
        assertThat(roles.countAccountsInheritingWithout(manager.getId(), staff.getId(), WRITE)).isEqualTo(1);

        List<Long> holding = List.of(writers.getId());
        assertThat(users.countEnabledOwnAccountsHoldingAnyRole(0L, holding)).isZero();
        entityManager.find(Group.class, writing.getId()).setEnabled(true);
        clear();
        assertThat(users.countEnabledOwnAccountsHoldingAnyRole(0L, holding)).isEqualTo(2);
        assertThat(roles.countAccountsHoldingWithout(manager.getId(), WRITE)).isZero();
    }

    private long choicesLeft() {
        return entityManager.createQuery("SELECT COUNT(grp) FROM GroupRolePermission grp", Long.class).getSingleResult();
    }

    @Test
    @DisplayName("what a group chose with a role it no longer holds is cleared, by the group, the role or the permission")
    void whatALostRoleLeftIsCleared() {
        for (String by : new String[]{"group", "role", "permission"}) {
            Group group = group("lost a role " + by, staff);
            give(group, staff, read);
            give(group, manager, read);
            Group other = group("holds the role " + by, manager);
            give(other, manager, read);
            clear();
            long before = choicesLeft();

            switch (by) {
                case "group" -> groups.deletePermissionsOfRolesNotHeld(group.getId());
                case "role" -> roles.deleteGroupPermissionsOfRoleNotHeld(manager.getId());
                default -> permissions.deleteGroupAssignmentsOfRolesNotHeld(read.getId());
            }

            assertThat(choicesLeft()).as(by).isEqualTo(before - 1);
        }
        groups.deletePermissionsOfRolesNotHeld(0L);
        roles.deleteGroupPermissionsOfRoleNotHeld(staff.getId());
        permissions.deleteGroupAssignmentsOfRolesNotHeld(write.getId());
        assertThat(choicesLeft()).as("the choices of the roles that are held stay").isEqualTo(6);
    }

    @Test
    @DisplayName("the groups and accounts that chose a permission with a role they hold are told, by their names")
    void whoChoseAPermission() {
        Group sales = group("sales", manager);
        give(sales, manager, read);
        give(sales, manager, write);
        give(group("chose another", manager), manager, read);
        give(group("lost the role", staff), manager, write);
        group("without a choice", manager);
        give(account("kim", manager), manager, write);
        account("lee", manager);
        clear();

        assertThat(roles.findChosenByGroups(manager.getId(), List.of(write.getId())))
                .extracting(chosen -> chosen.getPermissionName() + " " + chosen.getHolderName()).containsExactly("WRITE sales");
        assertThat(roles.findChosenByAccounts(manager.getId(), List.of(write.getId(), read.getId())))
                .extracting(chosen -> chosen.getPermissionName() + " " + chosen.getHolderName()).containsExactly("WRITE kim");
    }

    @Test
    @DisplayName("the search of the accounts finds the user name, the name and the email; the members of a group are its own")
    void theAccountsAndTheMembers() {
        Users kim = account("kim");
        Users lee = account("lee");
        lee.setEmail("someone@elsewhere.org");
        Group group = group("team");
        keep(UserGroup.builder().user(lee).group(group).build());
        keep(UserGroup.builder().user(kim).group(group("another team")).build());
        clear();

        for (String text : new String[]{"LEE", "Elsewhere"}) {
            assertThat(users.findByUsernameContainingIgnoreCaseOrNameContainingIgnoreCaseOrEmailContainingIgnoreCase(
                    text, text, text, PageRequest.of(0, 5))).extracting(Users::getUsername).containsExactly("lee");
        }
        assertThat(users.findMembersOfGroup(group.getId())).extracting(Users::getUsername).containsExactly("lee");
    }

    @Test
    @DisplayName("a permission is found by its name and by the authority it gives, its name in upper case")
    void aPermissionIsFoundByItsAuthority() {
        keep(Permission.builder().name("doc.read").build());
        clear();

        assertThat(permissions.findAllByNameIn(Set.of("DOC.READ", "WRITE"))).extracting(Permission::getName)
                .containsExactlyInAnyOrder("doc.read", "WRITE");
        assertThat(permissions.findAllByNameIn(Set.of("doc.read"))).hasSize(1);
        assertThat(permissions.findAllByNameIn(Set.of("Doc.Read", "write"))).isEmpty();
    }

    @Test
    @DisplayName("the search of the list of roles finds an expression role by its name or its description")
    void theListHasTheExpressionRoles() {
        keep(Role.builder().roleName("ROLE_WRITTEN").roleDesc("By hand").expression(true).build());
        clear();

        for (String text : new String[]{"written", "BY HAND"}) {
            assertThat(roles.findByRoleNameContainingIgnoreCaseOrRoleDescContainingIgnoreCase(text, text,
                    PageRequest.of(0, 5))).extracting(Role::getRoleName).containsExactly("ROLE_WRITTEN");
        }
    }

    private Role role(String name, boolean enabled, Permission permission) {
        Role role = keep(Role.builder().roleName(name).enabled(enabled).build());
        keep(RolePermission.builder().role(role).permission(permission).build());
        return role;
    }

    private Group group(String name, Role... given) {
        Group group = keep(Group.builder().name(name).build());
        for (Role role : given) {
            keep(GroupRole.builder().group(group).role(role).build());
        }
        return group;
    }

    private Users account(String name, Role... given) {
        Users user = keep(Users.builder().username(name).email(name.replace(' ', '.') + "@example.com").name(name)
                .password("-").build());
        for (Role role : given) {
            keep(UserRole.builder().user(user).role(role).build());
        }
        return user;
    }

    private void give(Group group, Role role, Permission permission) {
        GroupRolePermission given = new GroupRolePermission();
        given.setGroup(group);
        given.setRole(role);
        given.setPermission(permission);
        keep(given);
    }

    private void give(Users user, Role role, Permission permission) {
        UserRolePermission given = new UserRolePermission();
        given.setUser(user);
        given.setRole(role);
        given.setPermission(permission);
        keep(given);
    }

    private <T> T keep(T entity) {
        entityManager.persist(entity);
        return entity;
    }

    private void clear() {
        entityManager.flush();
        entityManager.clear();
    }

    @SpringBootConfiguration
    @EntityScan(basePackageClasses = {Users.class, Policy.class})
    @EnableJpaRepositories(basePackageClasses = RoleRepository.class,
            includeFilters = @ComponentScan.Filter(type = FilterType.ASSIGNABLE_TYPE,
                    classes = {RoleRepository.class, PermissionRepository.class, GroupRepository.class,
                            UserRepository.class}))
    static class Persistence {
    }
}
