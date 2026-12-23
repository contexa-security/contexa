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
package io.contexa.contexaiam.admin.web.auth.controller;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPoliciesResponse;
import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPolicyResponse;
import io.contexa.contexaiam.admin.web.auth.service.PermissionService;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.i18n.SeedTexts;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.domain.dto.RoleDto;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.modelmapper.ModelMapper;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.http.ResponseEntity;
import org.springframework.ui.ConcurrentModel;
import org.springframework.ui.Model;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import tools.jackson.core.type.TypeReference;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@DisplayName("RoleController")
class RoleControllerTest {

    @Mock
    private RoleService roleService;

    @Mock
    private PermissionService permissionService;

    @Mock
    private ModelMapper modelMapper;

    @Mock
    private MessageSource messageSource;

    @InjectMocks
    private RoleController controller;

    @BeforeEach
    void setUpMessageSource() {
        when(messageSource.getMessage(anyString(), any(), any(Locale.class)))
                .thenAnswer(inv -> {
                    String key = inv.getArgument(0);
                    Object[] args = inv.getArgument(1);
                    if (args != null && args.length > 0) {
                        return key + " " + Arrays.stream(args)
                                .map(String::valueOf).collect(Collectors.joining(" "));
                    }
                    return key;
                });
    }

    @Nested
    @DisplayName("getRoles")
    class GetRoles {

        @Test
        @DisplayName("should return roles view with mapped role list")
        void success() {
            Model model = new ConcurrentModel();
            Pageable pageable = PageRequest.of(0, 15);
            Role role = new Role();
            role.setRolePermissions(Set.of(new RolePermission()));

            RoleDto dto = RoleDto.builder().roleName("ADMIN").build();
            when(roleService.searchAllRoles(null, pageable)).thenReturn(new PageImpl<>(List.of(role)));
            when(modelMapper.map(role, RoleDto.class)).thenReturn(dto);

            String view = controller.getRoles(null, pageable, model);

            assertThat(view).isEqualTo("contexa/admin/roles");
            assertThat(model.getAttribute("roles")).isNotNull();
        }

        @Test
        @DisplayName("should handle roles with null permissions")
        void nullPermissions() {
            Model model = new ConcurrentModel();
            Pageable pageable = PageRequest.of(0, 15);
            Role role = new Role();
            role.setRolePermissions(null);

            RoleDto dto = RoleDto.builder().build();
            when(roleService.searchAllRoles(null, pageable)).thenReturn(new PageImpl<>(List.of(role)));
            when(modelMapper.map(role, RoleDto.class)).thenReturn(dto);

            String view = controller.getRoles(null, pageable, model);

            assertThat(view).isEqualTo("contexa/admin/roles");
            assertThat(dto.getPermissionCount()).isZero();
        }
    }

    @Nested
    @DisplayName("registerRoleForm")
    class RegisterRoleForm {

        @Test
        @DisplayName("should return role form with empty role and permissions")
        void success() {
            Model model = new ConcurrentModel();
            List<Permission> permissions = List.of(new Permission());
            when(permissionService.getAllPermissions()).thenReturn(permissions);

            String view = controller.registerRoleForm(model);

            assertThat(view).isEqualTo("contexa/admin/rolesdetails");
            assertThat(model.getAttribute("role")).isInstanceOf(RoleDto.class);
            assertThat(model.getAttribute("permissionList")).isEqualTo(permissions);
            assertThat(model.getAttribute("selectedPermissionIds")).isInstanceOf(ArrayList.class);
        }
    }

    @Nested
    @DisplayName("createRole")
    class CreateRole {

        @Test
        @DisplayName("should redirect with success message on creation")
        void success() {
            RedirectAttributes ra = new RedirectAttributesModelMap();
            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").permissionIds(List.of(1L)).build();
            Role role = new Role();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(role);

            String view = controller.createRole(roleDto, ra);

            assertThat(view).isEqualTo("redirect:/contexa/admin/roles");
            assertThat(ra.getFlashAttributes().get("message")).asString().contains("msg.role.created");
            verify(roleService).createRole(role, List.of(1L));
        }
    }

    @Nested
    @DisplayName("getRoleDetails")
    class GetRoleDetails {

        @Test
        @DisplayName("should return role details with permissions")
        void success() {
            Model model = new ConcurrentModel();
            Permission perm = new Permission();
            perm.setId(5L);
            RolePermission rp = new RolePermission();
            rp.setPermission(perm);
            Role role = new Role();
            role.setRolePermissions(Set.of(rp));

            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").build();
            PermissionDto permDto = PermissionDto.builder().id(5L).build();

            when(roleService.findRole(1L)).thenReturn(Optional.of(role));
            when(modelMapper.map(role, RoleDto.class)).thenReturn(roleDto);
            when(permissionService.getAllPermissions()).thenReturn(List.of(perm));
            when(modelMapper.map(perm, PermissionDto.class)).thenReturn(permDto);

            String view = controller.getRoleDetails(1L, model, new RedirectAttributesModelMap());

            assertThat(view).isEqualTo("contexa/admin/rolesdetails");
            assertThat(model.getAttribute("role")).isEqualTo(roleDto);
            assertThat(model.getAttribute("permissionList")).isNotNull();
            assertThat(model.getAttribute("selectedPermissionIds")).isNotNull();
        }
    }

    @Nested
    @DisplayName("updateRole")
    class UpdateRole {

        @Test
        @DisplayName("should redirect with success message on update")
        void success() {
            RedirectAttributes ra = new RedirectAttributesModelMap();
            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").permissionIds(List.of(2L)).build();
            Role role = new Role();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(role);

            String view = controller.updateRole(1L, roleDto, ra);

            assertThat(view).isEqualTo("redirect:/contexa/admin/roles");
            assertThat(ra.getFlashAttributes().get("message")).asString().contains("msg.role.updated");
            assertThat(roleDto.getId()).isEqualTo(1L);
            verify(roleService).updateRole(role, List.of(2L));
        }

        @Test
        @DisplayName("an edit that does not say the permissions passes none on, and asks for nothing it opens")
        void withoutPermissions() {
            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").build();
            Role role = new Role();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(role);

            controller.updateRole(1L, roleDto, new RedirectAttributesModelMap());

            verify(roleService).updateRole(role, null);
            verify(roleService, never()).targetsOpenedBy(anyLong(), any());
        }

        @Test
        @DisplayName("what the change leaves without a policy is told, or why the automatic policy was not written")
        void whatTheChangeOpensIsTold() {
            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").permissionIds(List.of(2L)).build();
            Role role = new Role();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(role);
            when(roleService.targetsOpenedBy(1L, List.of(2L))).thenReturn(IntStream.rangeClosed(1, 12)
                    .mapToObj(number -> "/a" + number).toList());

            RedirectAttributes opened = new RedirectAttributesModelMap();
            controller.updateRole(1L, roleDto, opened);
            assertThat(opened.getFlashAttributes().get("warningMessage")).asString()
                    .contains("msg.role.opened.targets /a1, /a2,").endsWith("/a10 +2");

            when(roleService.refusalOfAutomaticPolicy(1L)).thenReturn(Optional.of("The condition is too long."));
            RedirectAttributes refused = new RedirectAttributesModelMap();
            controller.updateRole(1L, roleDto, refused);
            assertThat(refused.getFlashAttributes().get("warningMessage"))
                    .isEqualTo("msg.role.auto.policy.refused The condition is too long.");
        }

        @Test
        @DisplayName("who keeps a permission the role loses is asked before the change and told after it")
        void whoKeepsAPermissionIsTold() {
            RoleDto roleDto = RoleDto.builder().roleName("ADMIN").permissionIds(List.of(2L)).build();
            Role role = new Role();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(role);
            when(roleService.grantsKeptWithout(1L, List.of(2L))).thenReturn(List.of(
                    new RoleService.KeptGrant("DELETE", List.of("개발본부"), List.of("alice")),
                    new RoleService.KeptGrant("WRITE", List.of(), List.of("bob"))));
            SeedTexts seedTexts = mock(SeedTexts.class);
            when(seedTexts.translate("개발본부", Locale.ENGLISH)).thenReturn("Development division");
            controller.setSeedTexts(seedTexts);
            LocaleContextHolder.setLocale(Locale.ENGLISH);
            RedirectAttributes ra = new RedirectAttributesModelMap();
            try {
                controller.updateRole(1L, roleDto, ra);
            } finally {
                LocaleContextHolder.resetLocaleContext();
            }

            assertThat(ra.getFlashAttributes().get("warningMessage"))
                    .isEqualTo("msg.role.grants.kept DELETE (Development division, alice), WRITE (bob)");
            InOrder order = inOrder(roleService);
            order.verify(roleService).grantsKeptWithout(1L, List.of(2L));
            order.verify(roleService).updateRole(role, List.of(2L));
        }
    }

    @Nested
    @DisplayName("renaming a role")
    class RenamingARole {

        private Object warningOf(String previousName, String newName) {
            RoleDto roleDto = RoleDto.builder().roleName(newName).build();
            when(modelMapper.map(roleDto, Role.class)).thenReturn(new Role());
            when(roleService.nameOf(1L)).thenReturn(Optional.of(previousName), Optional.of(newName));
            when(roleService.writtenPoliciesNaming(previousName)).thenReturn(List.of("Orders"));
            RedirectAttributes ra = new RedirectAttributesModelMap();
            controller.updateRole(1L, roleDto, ra);
            return ra.getFlashAttributes().get("warningMessage");
        }

        @Test
        @DisplayName("the policies on the old name are told when the role gives another authority under the new one")
        void anotherAuthority() {
            assertThat(warningOf("ROLE_SALES", "ROLE_TRADE")).isEqualTo("msg.policy.names.old ROLE_SALES Orders");
        }

        @Test
        @DisplayName("nothing is told when the authority stays the same: the conditions go on as before")
        void theSameAuthority() {
            assertThat(warningOf("sales", "ROLE_SALES")).isNull();
            assertThat(warningOf("ROLE_SALES", "Sales")).isNull();
        }
    }

    @Nested
    @DisplayName("deleteRole")
    class DeleteRole {

        @Test
        @DisplayName("should redirect with success message on delete")
        void success() {
            RedirectAttributes ra = new RedirectAttributesModelMap();

            String view = controller.deleteRole(1L, ra);

            assertThat(view).isEqualTo("redirect:/contexa/admin/roles");
            assertThat(ra.getFlashAttributes().get("message")).asString().contains("msg.role.deleted");
            verify(roleService).deleteRole(1L);
        }

        @Test
        @DisplayName("what the deletion leaves without a policy is asked before it and told after it, not of a refused one")
        void whatTheDeletionOpensIsTold() {
            when(roleService.targetsOpenedBy(1L, List.of())).thenReturn(List.of("GET /orders"));

            RedirectAttributes deleted = new RedirectAttributesModelMap();
            controller.deleteRole(1L, deleted);
            assertThat(deleted.getFlashAttributes().get("warningMessage")).isEqualTo("msg.role.opened.targets GET /orders");

            doThrow(new IllegalStateException("held")).when(roleService).deleteRole(1L);
            RedirectAttributes refused = new RedirectAttributesModelMap();
            controller.deleteRole(1L, refused);
            assertThat(refused.getFlashAttributes()).containsKey("errorMessage").doesNotContainKey("warningMessage");
        }
    }

    @Nested
    @DisplayName("affected policies API")
    class AffectedPoliciesApi {

        @Test
        @DisplayName("public signature does not expose Map")
        void publicSignatureDoesNotExposeMap() throws Exception {
            Method method = RoleController.class.getDeclaredMethod("getAffectedPolicies", Long.class);

            assertThat(method.getGenericReturnType().getTypeName())
                    .doesNotContain("java.util.Map");
        }

        @Test
        @DisplayName("should preserve existing response fields")
        void success() {
                        AffectedPoliciesResponse affected = AffectedPoliciesResponse.forRole(
                    "ADMIN",
                    List.of(new AffectedPolicyResponse(20L, "AdminPolicy", "DENY", true)));
            when(roleService.getAffectedPolicies(10L)).thenReturn(Optional.of(affected));

            ResponseEntity<AffectedPoliciesResponse> response = controller.getAffectedPolicies(10L);

            assertThat(response.getStatusCode().value()).isEqualTo(200);
            Map<String, Object> body = toMap(response.getBody());
            assertThat(body).containsEntry("entityName", "ADMIN");
            assertThat(body).containsEntry("policyCount", 1);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> policies = (List<Map<String, Object>>) body.get("policies");
            assertThat(policies).hasSize(1);
            assertThat(((Number) policies.get(0).get("id")).longValue()).isEqualTo(20L);
            assertThat(policies.get(0)).containsEntry("name", "AdminPolicy");
            assertThat(policies.get(0)).containsEntry("effect", "DENY");
            assertThat(policies.get(0)).containsEntry("active", true);
        }

        @Test
        @DisplayName("should handle legacy policies without effect")
        void legacyPolicyWithoutEffect() {
                        AffectedPoliciesResponse affected = AffectedPoliciesResponse.forRole(
                    "ADMIN",
                    List.of(new AffectedPolicyResponse(20L, "LegacyPolicy", null, true)));
            when(roleService.getAffectedPolicies(10L)).thenReturn(Optional.of(affected));

            ResponseEntity<AffectedPoliciesResponse> response = controller.getAffectedPolicies(10L);

            assertThat(response.getStatusCode().value()).isEqualTo(200);
            Map<String, Object> body = toMap(response.getBody());
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> policies = (List<Map<String, Object>>) body.get("policies");
            assertThat(policies).hasSize(1);
            assertThat(policies.get(0)).containsEntry("name", "LegacyPolicy");
            assertThat(policies.get(0)).containsEntry("effect", null);
        }

        private Map<String, Object> toMap(Object body) {
            return ContexaJsonMappers.mapper().convertValue(body, new TypeReference<>() {
            });
        }
    }
}
