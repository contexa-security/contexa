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
package io.contexa.contexaiam.admin.web.auth.service.impl;

import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.admin.web.auth.service.LastAdministratorGuard;
import io.contexa.contexaiam.domain.entity.RoleHierarchyEntity;
import io.contexa.contexaiam.repository.RoleHierarchyRepository;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Spy;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import io.contexa.contexacommon.security.authority.ReloadableRoleHierarchy;
import io.contexa.contexacommon.security.authority.RoleAuthority;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.*;

@ExtendWith({MockitoExtension.class, I18nTestSupport.EnglishLocale.class})
@MockitoSettings(strictness = Strictness.LENIENT)
class RoleHierarchyServiceTest {

    @Mock
    private RoleHierarchyRepository roleHierarchyRepository;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private ReloadableRoleHierarchy roleHierarchy;

    @Spy
    private MessageSource messageSource = I18nTestSupport.englishMessageSource();

    @Mock
    private LastAdministratorGuard lastAdministratorGuard;

    @InjectMocks
    private RoleHierarchyService service;

    // ===== Helper methods =====

    private RoleHierarchyEntity buildEntity(Long id, String hierarchyString, String description, boolean active) {
        return RoleHierarchyEntity.builder()
                .id(id)
                .hierarchyString(hierarchyString)
                .description(description)
                .isActive(active)
                .build();
    }

    private Role buildRole(String roleName) {
        return Role.builder().roleName(roleName).enabled(true).build();
    }

    private void stubRolesExist(String... roleNames) {
        List<Role> roles = new ArrayList<>();
        for (String name : roleNames) {
            roles.add(buildRole(name));
        }
        when(roleRepository.findAll()).thenReturn(roles);
    }

    private void stubNoActiveHierarchies() {
        when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(Collections.emptyList());
    }

    private void stubActiveHierarchies(RoleHierarchyEntity... entities) {
        when(roleHierarchyRepository.findAllByIsActiveTrue()).thenReturn(List.of(entities));
    }

    private void stubNoDuplicateHierarchyString() {
        when(roleHierarchyRepository.findByHierarchyString(any())).thenReturn(Optional.empty());
    }

    private void stubSaveReturnsInput() {
        when(roleHierarchyRepository.save(any(RoleHierarchyEntity.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
    }

    // =========================================================================
    // 1. CRUD - Basic operations
    // =========================================================================

    @Nested
    @DisplayName("getAllRoleHierarchies")
    class GetAllRoleHierarchies {

        @Test
        @DisplayName("should return all hierarchies")
        void shouldReturnAll() {
            RoleHierarchyEntity h1 = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true);
            RoleHierarchyEntity h2 = buildEntity(2L, "ROLE_MANAGER > ROLE_USER", "H2", false);
            when(roleHierarchyRepository.findAll()).thenReturn(List.of(h1, h2));

            List<RoleHierarchyEntity> result = service.getAllRoleHierarchies();

            assertThat(result).hasSize(2);
            verify(roleHierarchyRepository).findAll();
        }

        @Test
        @DisplayName("should return empty list when no hierarchies exist")
        void shouldReturnEmptyList() {
            when(roleHierarchyRepository.findAll()).thenReturn(Collections.emptyList());

            List<RoleHierarchyEntity> result = service.getAllRoleHierarchies();

            assertThat(result).isEmpty();
        }
    }

    @Nested
    @DisplayName("getRoleHierarchy")
    class GetRoleHierarchy {

        @Test
        @DisplayName("should return hierarchy by ID")
        void shouldReturnById() {
            RoleHierarchyEntity entity = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Test", true);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(entity));

            Optional<RoleHierarchyEntity> result = service.getRoleHierarchy(1L);

            assertThat(result).isPresent();
            assertThat(result.get().getHierarchyString()).isEqualTo("ROLE_ADMIN > ROLE_USER");
        }

        @Test
        @DisplayName("should return empty when ID not found")
        void shouldReturnEmpty() {
            when(roleHierarchyRepository.findById(999L)).thenReturn(Optional.empty());

            Optional<RoleHierarchyEntity> result = service.getRoleHierarchy(999L);

            assertThat(result).isEmpty();
        }
    }

    @Nested
    @DisplayName("deleteRoleHierarchy")
    class DeleteRoleHierarchy {

        @Test
        @DisplayName("should delete and reload bean")
        void shouldDeleteAndReload() {
            stubNoActiveHierarchies();
            RoleHierarchyEntity target = buildEntity(1L, "ROLE_A > ROLE_B", "H1", false);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(target));

            service.deleteRoleHierarchy(1L);

            verify(roleHierarchyRepository).delete(target);
            verify(roleHierarchy).setHierarchy(any());
        }

        @Test
        @DisplayName("a hierarchy that is not there is refused with its ID, not told as deleted")
        void aHierarchyThatIsNotThere() {
            when(roleHierarchyRepository.findById(999999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.deleteRoleHierarchy(999999L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("999999");
            verify(roleHierarchyRepository, never()).delete(any());
        }
    }

    // =========================================================================
    // 2. getMergedActiveHierarchyString
    // =========================================================================

    @Nested
    @DisplayName("getMergedActiveHierarchyString")
    class MergedActiveString {

        @Test
        @DisplayName("should return empty when no active hierarchies")
        void shouldReturnEmptyWhenNoActive() {
            stubNoActiveHierarchies();

            String result = service.getMergedActiveHierarchyString();

            assertThat(result).isEmpty();
        }

        @Test
        @DisplayName("should return single active hierarchy string")
        void shouldReturnSingle() {
            RoleHierarchyEntity entity = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true);
            stubActiveHierarchies(entity);

            String result = service.getMergedActiveHierarchyString();

            assertThat(result).isEqualTo("ROLE_ADMIN > ROLE_USER");
        }

        @Test
        @DisplayName("should merge multiple active hierarchies with newline separator")
        void shouldMergeMultiple() {
            RoleHierarchyEntity h1 = buildEntity(1L, "ROLE_ADMIN > ROLE_MANAGER", "H1", true);
            RoleHierarchyEntity h2 = buildEntity(2L, "ROLE_MANAGER > ROLE_USER", "H2", true);
            stubActiveHierarchies(h1, h2);

            String result = service.getMergedActiveHierarchyString();

            assertThat(result).isEqualTo("ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER");
        }
    }

    // =========================================================================
    // 3. createRoleHierarchy - Success cases
    // =========================================================================

    @Nested
    @DisplayName("createRoleHierarchy - success")
    class CreateSuccess {

        @Test
        @DisplayName("should create valid hierarchy")
        void shouldCreate() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result.getHierarchyString()).isEqualTo("ROLE_ADMIN > ROLE_USER");
            verify(roleHierarchyRepository).save(entity);
        }

        @Test
        @DisplayName("should reload bean when creating active hierarchy")
        void shouldReloadWhenActive() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "Test", true);
            entity.setIsActive(true);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            service.createRoleHierarchy(entity);

            verify(roleHierarchy).setHierarchy(any());
        }

        @Test
        @DisplayName("should not reload bean when creating inactive hierarchy")
        void shouldNotReloadWhenInactive() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            service.createRoleHierarchy(entity);

            verify(roleHierarchy, never()).setHierarchy(any());
        }

        @Test
        @DisplayName("should create multi-line hierarchy")
        void shouldCreateMultiLine() {
            String hs = "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Multi", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result.getHierarchyString()).isEqualTo(hs);
        }
    }

    // =========================================================================
    // 4. createRoleHierarchy - Duplicate string check
    // =========================================================================

    @Nested
    @DisplayName("createRoleHierarchy - duplicate string")
    class CreateDuplicate {

        @Test
        @DisplayName("should reject identical hierarchy string")
        void shouldRejectDuplicate() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "Dup", false);
            when(roleHierarchyRepository.findByHierarchyString("ROLE_ADMIN > ROLE_USER"))
                    .thenReturn(Optional.of(buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Existing", true)));

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("identical");
        }
    }

    // =========================================================================
    // 5. validateHierarchyString - Role existence (via create)
    // =========================================================================

    @Nested
    @DisplayName("validateHierarchyString - role existence")
    class ValidateRoleExistence {

        @Test
        @DisplayName("should reject non-existent role")
        void shouldRejectNonExistentRole() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_ADMIN > ROLE_GHOST", "Test", false);
            stubRolesExist("ROLE_ADMIN");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("non-existent role");
        }

        @Test
        @DisplayName("should validate role names case-insensitively")
        void shouldValidateCaseInsensitive() {
            RoleHierarchyEntity entity = buildEntity(null, "role_admin > role_user", "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result).isNotNull();
        }
    }

    // =========================================================================
    // 6. validateHierarchyLogic - 12 cases (via create)
    // =========================================================================

    @Nested
    @DisplayName("validateHierarchyLogic - case (b) duplicate relation")
    class ValidateDuplicateRelation {

        @Test
        @DisplayName("should reject duplicate A>B + A>B")
        void shouldRejectDuplicate() {
            String hs = "ROLE_ADMIN > ROLE_USER\nROLE_ADMIN > ROLE_USER";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Duplicate");
        }
    }

    @Nested
    @DisplayName("validateHierarchyLogic - case (c) reverse relation")
    class ValidateReverseRelation {

        @Test
        @DisplayName("should reject A>B + B>A")
        void shouldRejectReverse() {
            String hs = "ROLE_ADMIN > ROLE_USER\nROLE_USER > ROLE_ADMIN";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Reverse");
        }
    }

    @Nested
    @DisplayName("validateHierarchyLogic - case (d) transitive redundancy")
    class ValidateTransitiveRedundancy {

        @Test
        @DisplayName("should reject A>B + B>C + A>C")
        void shouldRejectTransitive() {
            String hs = "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER\nROLE_ADMIN > ROLE_USER";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Redundant");
        }

        @Test
        @DisplayName("should reject deep transitive A>B>C>D + A>D")
        void shouldRejectDeepTransitive() {
            String hs = "ROLE_A > ROLE_B\nROLE_B > ROLE_C\nROLE_C > ROLE_D\nROLE_A > ROLE_D";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C", "ROLE_D");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Redundant");
        }
    }

    @Nested
    @DisplayName("validateHierarchyLogic - case (e) cycle detection")
    class ValidateCycleDetection {

        @Test
        @DisplayName("should reject A>B>C>A cycle")
        void shouldRejectCycle() {
            String hs = "ROLE_A > ROLE_B\nROLE_B > ROLE_C\nROLE_C > ROLE_A";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }

        @Test
        @DisplayName("should reject 4-node cycle A>B>C>D>A")
        void shouldRejectLongCycle() {
            String hs = "ROLE_A > ROLE_B\nROLE_B > ROLE_C\nROLE_C > ROLE_D\nROLE_D > ROLE_A";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Test", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C", "ROLE_D");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }
    }

    @Nested
    @DisplayName("validateHierarchyLogic - valid topologies")
    class ValidTopologies {

        @Test
        @DisplayName("should accept simple chain A>B>C")
        void shouldAcceptChain() {
            String hs = "ROLE_A > ROLE_B\nROLE_B > ROLE_C";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Chain", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result).isNotNull();
        }

        @Test
        @DisplayName("should accept tree topology A>B, A>C")
        void shouldAcceptTree() {
            String hs = "ROLE_A > ROLE_B\nROLE_A > ROLE_C";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Tree", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result).isNotNull();
        }

        @Test
        @DisplayName("should accept diamond without shortcut: A>B, A>C, B>D, C>D")
        void shouldAcceptDiamond() {
            String hs = "ROLE_A > ROLE_B\nROLE_A > ROLE_C\nROLE_B > ROLE_D\nROLE_C > ROLE_D";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Diamond", false);
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C", "ROLE_D");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result).isNotNull();
        }

        @Test
        @DisplayName("should accept single relation")
        void shouldAcceptSingle() {
            String hs = "ROLE_ADMIN > ROLE_USER";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Single", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);

            assertThat(result).isNotNull();
        }
    }

    // =========================================================================
    // 7. createRoleHierarchy - Merged validation (cross with existing active)
    // =========================================================================

    @Nested
    @DisplayName("createRoleHierarchy - merged validation cases (f,g,h,i)")
    class CreateMergedValidation {

        @Test
        @DisplayName("case (f): should reject reverse against existing active hierarchy")
        void shouldRejectReverseAgainstExisting() {
            // Existing active: ROLE_ADMIN > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_USER > ROLE_ADMIN (reverse)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_USER > ROLE_ADMIN", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(newEntity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Reverse");
        }

        @Test
        @DisplayName("case (g): should reject duplicate against existing active hierarchy")
        void shouldRejectDuplicateAgainstExisting() {
            // Existing active: ROLE_ADMIN > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_ADMIN > ROLE_USER (same)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            // This will be caught by findByHierarchyString check first
            when(roleHierarchyRepository.findByHierarchyString("ROLE_ADMIN > ROLE_USER"))
                    .thenReturn(Optional.of(existing));

            assertThatThrownBy(() -> service.createRoleHierarchy(newEntity))
                    .isInstanceOf(IllegalArgumentException.class);
        }

        @Test
        @DisplayName("case (h): should reject merged cycle - existing A>B>C + new C>A")
        void shouldRejectMergedCycle() {
            // Existing active: ROLE_ADMIN > ROLE_MANAGER, ROLE_MANAGER > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L,
                    "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_USER > ROLE_ADMIN (creates cycle via merge)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_USER > ROLE_ADMIN", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(newEntity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }

        @Test
        @DisplayName("case (h): should reject merged cycle via intermediate - existing A>B>C + new C>D, D>A")
        void shouldRejectMergedCycleViaIntermediate() {
            // Existing: ROLE_ADMIN > ROLE_MANAGER > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L,
                    "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_USER > ROLE_DEV, ROLE_DEV > ROLE_ADMIN (merged cycle)
            String newHs = "ROLE_USER > ROLE_DEV\nROLE_DEV > ROLE_ADMIN";
            RoleHierarchyEntity newEntity = buildEntity(null, newHs, "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER", "ROLE_DEV");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(newEntity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }

        @Test
        @DisplayName("case (i): should reject merged transitive - existing A>B>C + new A>C")
        void shouldRejectMergedTransitive() {
            // Existing: ROLE_ADMIN > ROLE_MANAGER > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L,
                    "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_ADMIN > ROLE_USER (transitive via merge)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_ADMIN > ROLE_USER", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoDuplicateHierarchyString();

            assertThatThrownBy(() -> service.createRoleHierarchy(newEntity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Redundant");
        }

        @Test
        @DisplayName("should accept valid non-conflicting new hierarchy against existing")
        void shouldAcceptValidMerge() {
            // Existing: ROLE_ADMIN > ROLE_MANAGER
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_MANAGER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_MANAGER > ROLE_USER (extends chain, no conflict)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_MANAGER > ROLE_USER", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(newEntity);

            assertThat(result).isNotNull();
        }

        @Test
        @DisplayName("should accept independent new hierarchy against existing")
        void shouldAcceptIndependentHierarchy() {
            // Existing: ROLE_ADMIN > ROLE_USER
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Existing", true);
            stubActiveHierarchies(existing);

            // New: ROLE_MANAGER > ROLE_DEV (completely independent)
            RoleHierarchyEntity newEntity = buildEntity(null, "ROLE_MANAGER > ROLE_DEV", "New", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER", "ROLE_MANAGER", "ROLE_DEV");
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(newEntity);

            assertThat(result).isNotNull();
        }
    }

    // =========================================================================
    // 8. updateRoleHierarchy
    // =========================================================================

    @Nested
    @DisplayName("updateRoleHierarchy")
    class UpdateRoleHierarchy {

        @Test
        @DisplayName("should update hierarchy successfully")
        void shouldUpdate() {
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Old", true);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(existing));
            stubRolesExist("ROLE_ADMIN", "ROLE_MANAGER", "ROLE_USER");
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity updateInput = buildEntity(1L, "ROLE_ADMIN > ROLE_MANAGER", "Updated", true);
            RoleHierarchyEntity result = service.updateRoleHierarchy(updateInput);

            assertThat(result.getHierarchyString()).isEqualTo("ROLE_ADMIN > ROLE_MANAGER");
            assertThat(result.getDescription()).isEqualTo("Updated");
        }

        @Test
        @DisplayName("should throw when hierarchy not found")
        void shouldThrowWhenNotFound() {
            when(roleHierarchyRepository.findById(999L)).thenReturn(Optional.empty());

            RoleHierarchyEntity updateInput = buildEntity(999L, "ROLE_A > ROLE_B", "X", false);

            assertThatThrownBy(() -> service.updateRoleHierarchy(updateInput))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("not found");
        }

        @Test
        @DisplayName("should reject update with invalid hierarchy logic")
        void shouldRejectInvalidUpdate() {
            RoleHierarchyEntity existing = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "Old", true);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(existing));
            stubRolesExist("ROLE_A", "ROLE_B", "ROLE_C");

            // Cycle in the new value
            RoleHierarchyEntity updateInput = buildEntity(1L,
                    "ROLE_A > ROLE_B\nROLE_B > ROLE_C\nROLE_C > ROLE_A", "Cycle", true);

            assertThatThrownBy(() -> service.updateRoleHierarchy(updateInput))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }
    }

    // =========================================================================
    // 9. activateRoleHierarchy
    // =========================================================================

    @Nested
    @DisplayName("activateRoleHierarchy")
    class ActivateRoleHierarchy {

        @Test
        @DisplayName("should activate inactive hierarchy")
        void shouldActivate() {
            RoleHierarchyEntity target = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", false);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(target));
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            boolean result = service.activateRoleHierarchy(1L);

            assertThat(result).isTrue();
            assertThat(target.getIsActive()).isTrue();
            verify(roleHierarchyRepository).save(target);
        }

        @Test
        @DisplayName("should deactivate active hierarchy")
        void shouldDeactivate() {
            RoleHierarchyEntity target = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true);
            when(roleHierarchyRepository.findById(1L)).thenReturn(Optional.of(target));
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            boolean result = service.activateRoleHierarchy(1L);

            assertThat(result).isFalse();
            assertThat(target.getIsActive()).isFalse();
        }

        @Test
        @DisplayName("should reject activation that causes merged cycle")
        void shouldRejectConflictingActivation() {
            // Already active: ROLE_ADMIN > ROLE_MANAGER > ROLE_USER
            RoleHierarchyEntity active = buildEntity(1L,
                    "ROLE_ADMIN > ROLE_MANAGER\nROLE_MANAGER > ROLE_USER", "Active", true);
            stubActiveHierarchies(active);

            // Target to activate: ROLE_USER > ROLE_ADMIN (would create cycle)
            RoleHierarchyEntity target = buildEntity(2L, "ROLE_USER > ROLE_ADMIN", "Conflict", false);
            when(roleHierarchyRepository.findById(2L)).thenReturn(Optional.of(target));

            assertThatThrownBy(() -> service.activateRoleHierarchy(2L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }

        @Test
        @DisplayName("should throw when hierarchy not found")
        void shouldThrowNotFound() {
            when(roleHierarchyRepository.findById(999L)).thenReturn(Optional.empty());

            assertThatThrownBy(() -> service.activateRoleHierarchy(999L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("not found");
        }
    }

    // =========================================================================
    // 10. validateMergedHierarchy
    // =========================================================================

    @Nested
    @DisplayName("validateMergedHierarchy")
    class ValidateMergedHierarchy {

        @Test
        @DisplayName("should pass for null or empty string")
        void shouldPassForEmpty() {
            service.validateMergedHierarchy(null);
            service.validateMergedHierarchy("");
            service.validateMergedHierarchy("  ");
            // No exception
        }

        @Test
        @DisplayName("should normalize escaped newlines before validation")
        void shouldNormalizeEscapedNewlines() {
            // "\\n" literal in string should be replaced with actual newline
            String merged = "ROLE_A > ROLE_B\\nROLE_B > ROLE_C";
            // After normalization: valid chain, should pass
            service.validateMergedHierarchy(merged);
        }

        @Test
        @DisplayName("should detect cycle in merged string")
        void shouldDetectCycle() {
            String merged = "ROLE_A > ROLE_B\nROLE_B > ROLE_C\nROLE_C > ROLE_A";

            assertThatThrownBy(() -> service.validateMergedHierarchy(merged))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Circular");
        }
    }

    // =========================================================================
    // 11. reloadRoleHierarchyBean
    // =========================================================================

    @Nested
    @DisplayName("reloadRoleHierarchyBean")
    class ReloadBean {

        @Test
        @DisplayName("should set hierarchy string on bean")
        void shouldSetHierarchyString() {
            RoleHierarchyEntity entity = buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true);
            stubActiveHierarchies(entity);

            service.reloadRoleHierarchyBean();

            verify(roleHierarchy).setHierarchy("ROLE_ADMIN > ROLE_USER");
        }

        @Test
        @DisplayName("should set empty string when no active hierarchies")
        void shouldSetEmptyString() {
            stubNoActiveHierarchies();

            service.reloadRoleHierarchyBean();

            verify(roleHierarchy).setHierarchy("");
        }

        @Test
        @DisplayName("should normalize escaped newlines")
        void shouldNormalizeEscapedNewlines() {
            RoleHierarchyEntity entity = buildEntity(1L, "ROLE_A > ROLE_B\\nROLE_B > ROLE_C", "H1", true);
            stubActiveHierarchies(entity);

            service.reloadRoleHierarchyBean();

            verify(roleHierarchy).setHierarchy("ROLE_A > ROLE_B\nROLE_B > ROLE_C");
        }

        @Test
        @DisplayName("the console runs on the authorities the roles give, whatever a role is called and however the line is written")
        void theHierarchyInForceNamesTheAuthorities() {
            ReloadableRoleHierarchy running = new ReloadableRoleHierarchy();
            RoleHierarchyService runningService = new RoleHierarchyService(roleHierarchyRepository, roleRepository, running,
                    messageSource, lastAdministratorGuard);
            stubActiveHierarchies(buildEntity(1L, "manager > Staff\\nStaff>ROLE_GUEST", "Plain names", true),
                    buildEntity(2L, "\n ROLE_ADMIN > manager \r\n", "Mixed", true));

            runningService.reloadRoleHierarchyBean();

            assertThat(running.getReachableGrantedAuthorities(List.of(new RoleAuthority(
                    Role.builder().id(1L).roleName("manager").build()))))
                    .extracting(GrantedAuthority::getAuthority)
                    .containsExactlyInAnyOrder("ROLE_MANAGER", "ROLE_STAFF", "ROLE_GUEST");
            assertThat(running.getReachableGrantedAuthorities(List.of(new SimpleGrantedAuthority("ROLE_ADMIN"))))
                    .extracting(GrantedAuthority::getAuthority).contains("ROLE_MANAGER", "ROLE_STAFF", "ROLE_GUEST");
        }

        @Test
        @DisplayName("should not throw on bean reload failure")
        void shouldNotThrowOnFailure() {
            stubNoActiveHierarchies();
            doThrow(new RuntimeException("Bean error")).when(roleHierarchy).setHierarchy(any());

            // Should not throw - error is logged
            service.reloadRoleHierarchyBean();
        }
    }

    @Nested
    @DisplayName("renameRole")
    class RenameRole {

        @Test
        @DisplayName("the new name takes the place of the old one in every hierarchy, only where the whole name is the old one")
        void theNewNameTakesThePlaceOfTheOldOne() {
            RoleHierarchyEntity active = buildEntity(1L,
                    "ROLE_ADMIN > ROLE_OLD\\nROLE_OLD > ROLE_OLDER\nROLE_OLDER  >  ROLE_USER", "Active", true);
            RoleHierarchyEntity inactive = buildEntity(2L, "ROLE_OLD>ROLE_USER\r\nMY_ROLE_OLD > ROLE_OLD", "Inactive", false);
            RoleHierarchyEntity other = buildEntity(3L, "ROLE_A > ROLE_B", "Other", true);
            when(roleHierarchyRepository.findAll()).thenReturn(List.of(active, inactive, other));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole("ROLE_NEW"), buildRole("ROLE_OLDER")));
            stubActiveHierarchies(active, other);
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();

            service.renameRole("ROLE_OLD", "ROLE_NEW");

            assertThat(active.getHierarchyString())
                    .isEqualTo("ROLE_ADMIN > ROLE_NEW\\nROLE_NEW > ROLE_OLDER\nROLE_OLDER  >  ROLE_USER");
            assertThat(inactive.getHierarchyString()).isEqualTo("ROLE_NEW>ROLE_USER\r\nMY_ROLE_OLD > ROLE_NEW");
            assertThat(other.getHierarchyString()).isEqualTo("ROLE_A > ROLE_B");
            verify(roleHierarchyRepository).save(active);
            verify(roleHierarchyRepository).save(inactive);
            verify(roleHierarchyRepository, never()).save(other);
            verify(roleHierarchy).setHierarchy("ROLE_ADMIN > ROLE_NEW\nROLE_NEW > ROLE_OLDER\nROLE_OLDER > ROLE_USER\n"
                    + "ROLE_A > ROLE_B");
        }

        @Test
        @DisplayName("the console runs on the renamed hierarchy only once the rename has committed")
        void theHierarchyInForceFollowsTheCommit() {
            RoleHierarchyEntity active = buildEntity(1L, "ROLE_ADMIN > ROLE_OLD", "Active", true);
            when(roleHierarchyRepository.findAll()).thenReturn(List.of(active));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole("ROLE_NEW")));
            stubActiveHierarchies(active);
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();
            TransactionSynchronizationManager.initSynchronization();
            try {
                service.renameRole("ROLE_OLD", "ROLE_NEW");

                verify(roleHierarchy, never()).setHierarchy(any());
                TransactionSynchronizationManager.getSynchronizations().forEach(TransactionSynchronization::afterCommit);
                verify(roleHierarchy).setHierarchy("ROLE_ADMIN > ROLE_NEW");
            } finally {
                TransactionSynchronizationManager.clearSynchronization();
            }
        }

        @Test
        @DisplayName("a name written in another case is renamed too, unless it is the name of another role")
        void aNameInAnotherCase() {
            RoleHierarchyEntity inactive = buildEntity(1L, "ROLE_A > STAFF\nROLE_A > Staff", "Case", false);
            when(roleHierarchyRepository.findAll()).thenReturn(List.of(inactive));
            stubNoActiveHierarchies();
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();

            when(roleRepository.findAll()).thenReturn(List.of(buildRole("members"), buildRole("STAFF")));
            service.renameRole("Staff", "members");
            assertThat(inactive.getHierarchyString()).isEqualTo("ROLE_A > STAFF\nROLE_A > members");

            inactive.setHierarchyString("ROLE_A > STAFF");
            when(roleRepository.findAll()).thenReturn(List.of(buildRole("members")));
            service.renameRole("Staff", "members");
            assertThat(inactive.getHierarchyString()).isEqualTo("ROLE_A > members");
            verify(roleHierarchy, never()).setHierarchy(any());
        }

        @Test
        @DisplayName("a rename that would make two hierarchies the same is refused with both of them named")
        void twoHierarchiesOfTheSameRelations() {
            RoleHierarchyEntity renamed = buildEntity(1L, "ROLE_ADMIN > ROLE_OLD", "Main", true);
            RoleHierarchyEntity stale = buildEntity(2L, "ROLE_ADMIN > ROLE_NEW", "Left over", false);
            when(roleHierarchyRepository.findAll()).thenReturn(List.of(renamed, stale));
            when(roleHierarchyRepository.findByHierarchyString("ROLE_ADMIN > ROLE_NEW")).thenReturn(Optional.of(stale));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole("ROLE_NEW")));

            assertThatThrownBy(() -> service.renameRole("ROLE_OLD", "ROLE_NEW"))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Main").hasMessageContaining("Left over");
            verify(roleHierarchyRepository, never()).save(any());
        }
    }

    // =========================================================================
    // 12. Edge cases and boundary tests
    // =========================================================================

    @Nested
    @DisplayName("The other nodes")
    class TheOtherNodes {

        private final Runnable announcement = mock(Runnable.class);

        private void committed(Runnable change) {
            TransactionSynchronizationManager.initSynchronization();
            try {
                change.run();
                verify(announcement, never()).run();
                TransactionSynchronizationManager.getSynchronizations().forEach(TransactionSynchronization::afterCommit);
            } finally {
                TransactionSynchronizationManager.clearSynchronization();
            }
        }

        @Test
        @DisplayName("each change of the hierarchy in force is announced once, when it is committed")
        void eachChangeIsAnnouncedOnceCommitted() {
            service.onHierarchyChanged(announcement);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoActiveHierarchies();
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();
            when(roleHierarchyRepository.findById(1L)).thenAnswer(inv ->
                    Optional.of(buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true)));
            when(roleHierarchyRepository.findAll()).thenReturn(
                    List.of(buildEntity(1L, "ROLE_ADMIN > ROLE_OLD", "H1", true)));

            List<Runnable> changes = List.of(
                    () -> service.createRoleHierarchy(buildEntity(null, "ROLE_ADMIN > ROLE_USER", "H1", true)),
                    () -> service.updateRoleHierarchy(buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H2", false)),
                    () -> service.activateRoleHierarchy(1L),
                    () -> service.deleteRoleHierarchy(1L),
                    () -> service.renameRole("ROLE_OLD", "ROLE_USER"));
            for (Runnable change : changes) {
                clearInvocations(announcement);
                committed(change);
                verify(announcement).run();
            }
        }

        @Test
        @DisplayName("a hierarchy made switched off, and one read again for another node's change, are not announced")
        void whatChangesNothingInForceIsNotAnnounced() {
            service.onHierarchyChanged(announcement);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoActiveHierarchies();
            stubNoDuplicateHierarchyString();
            stubSaveReturnsInput();

            service.createRoleHierarchy(buildEntity(null, "ROLE_ADMIN > ROLE_USER", "H1", false));
            service.reloadRoleHierarchyBean();

            verify(announcement, never()).run();
        }

        @Test
        @DisplayName("a failed announcement does not fail the change")
        void aFailedAnnouncement() {
            service.onHierarchyChanged(announcement);
            doThrow(new IllegalStateException("down")).when(announcement).run();
            when(roleHierarchyRepository.findById(1L)).thenReturn(
                    Optional.of(buildEntity(1L, "ROLE_ADMIN > ROLE_USER", "H1", true)));
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            assertThat(service.activateRoleHierarchy(1L)).isFalse();
            verify(announcement).run();
        }
    }

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("a hierarchy without a relation is refused with its reason, nothing saved")
        void shouldRefuseEmptyString() {
            for (String hierarchy : new String[]{null, "", "   ", "ROLE_A"}) {
                RoleHierarchyEntity entity = buildEntity(null, hierarchy, "Empty", false);

                assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                        .isInstanceOf(IllegalArgumentException.class)
                        .hasMessageContaining("at least one relation");
            }
            verify(roleHierarchyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a hierarchy without a description, or one longer than its column, is refused")
        void shouldRefuseTheDescription() {
            assertThatThrownBy(() -> service.createRoleHierarchy(buildEntity(null, "ROLE_A > ROLE_B", "  ", false)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("Hierarchy description is required");
            assertThatThrownBy(() -> service.createRoleHierarchy(
                    buildEntity(null, "ROLE_A > ROLE_B", "d".repeat(256), false)))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("at most 255 characters");
            verify(roleHierarchyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a hierarchy is checked for a role above ROLE_ADMIN before it is saved, even switched off")
        void shouldAskTheGuardBeforeSaving() {
            RoleHierarchyEntity entity = buildEntity(null, "ROLE_USER > ROLE_ADMIN", "Up", false);
            stubNoDuplicateHierarchyString();
            when(roleRepository.findAll()).thenReturn(List.of(buildRole("ROLE_USER"), buildRole("ROLE_ADMIN")));
            doThrow(new IllegalArgumentException("No role can be placed above ROLE_ADMIN"))
                    .when(lastAdministratorGuard).refuseRolesAboveAdministrator("ROLE_USER > ROLE_ADMIN");

            assertThatThrownBy(() -> service.createRoleHierarchy(entity))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("above ROLE_ADMIN");
            verify(roleHierarchyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a relation above ROLE_ADMIN kept from before is left out of the hierarchy the console runs on")
        void shouldLeaveOutARelationAboveTheAdministrator() {
            assertThat(RoleHierarchyService.withoutRolesAboveAdministrator(
                    "ROLE_ADMIN > ROLE_DEV\nROLE_USER > ROLE_ADMIN\nROLE_DEV > ROLE_USER\nROLE_X > admin"))
                    .isEqualTo("ROLE_ADMIN > ROLE_DEV\nROLE_DEV > ROLE_USER");
            assertThat(RoleHierarchyService.withoutRolesAboveAdministrator("")).isEmpty();
        }

        @Test
        @DisplayName("should handle hierarchy with extra whitespace around roles")
        void shouldTrimRoleNames() {
            String hs = "  ROLE_ADMIN  >  ROLE_USER  ";
            RoleHierarchyEntity entity = buildEntity(null, hs, "Spaces", false);
            stubRolesExist("ROLE_ADMIN", "ROLE_USER");
            stubNoDuplicateHierarchyString();
            stubNoActiveHierarchies();
            stubSaveReturnsInput();

            RoleHierarchyEntity result = service.createRoleHierarchy(entity);
            assertThat(result).isNotNull();
        }

        @Test
        @DisplayName("should accept activation of hierarchy with multiple existing actives - no conflict")
        void shouldAcceptMultipleActiveNoConflict() {
            RoleHierarchyEntity active1 = buildEntity(1L, "ROLE_ADMIN > ROLE_MANAGER", "H1", true);
            stubActiveHierarchies(active1);

            // Target: ROLE_DEV > ROLE_INTERN (independent)
            RoleHierarchyEntity target = buildEntity(2L, "ROLE_DEV > ROLE_INTERN", "H2", false);
            when(roleHierarchyRepository.findById(2L)).thenReturn(Optional.of(target));
            stubSaveReturnsInput();

            boolean result = service.activateRoleHierarchy(2L);

            assertThat(result).isTrue();
        }
    }
}
