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

import io.contexa.contexaiam.domain.dto.GroupDto;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.domain.dto.RoleDto;
import io.contexa.contexaiam.domain.dto.RoleHierarchyDto;
import io.contexa.contexaiam.domain.dto.RoleMetadataDto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.stereotype.Controller;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.spring6.view.ThymeleafViewResolver;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The drawn forms of a role, a group and a permission: a refused change tells its reason in the page's script, saving a
 * role does not carry its permissions, and a value of a permission that is none of the choices stays chosen.
 */
class RoleAndPermissionFormsTest {

    private static final String REASON = "The name \"it's\" </script> is taken.";

    @Test
    @DisplayName("the role form's script says why a change was refused, with the characters of a script kept apart")
    void theRoleFormTellsTheReason() throws Exception {
        String page = page("contexa/admin/rolesdetails", Map.of("role", RoleDto.builder().id(3L).roleName("ROLE_A").build(),
                "permissionList", List.of(), "selectedPermissionIds", List.of(), "errorMessage", REASON));

        assertThat(script(page)).contains("var errorMessage = \"The name \\\"it's\\\" \\u003C\\/script\\u003E is taken.\";")
                .contains("var message = null;")
                .contains("toast.className = 'toast-message toast-' + type;");
    }

    @Test
    @DisplayName("the group form's script says why a change was refused")
    void theGroupFormTellsTheReason() throws Exception {
        String page = page("contexa/admin/groupdetails", Map.of("group", GroupDto.builder().id(3L).name("Sales").build(),
                "roleList", List.of(), "selectedRoleIds", List.of(), "errorMessage", REASON));

        assertThat(script(page)).contains("var errorMessage = \"The name \\\"it's\\\" \\u003C\\/script\\u003E is taken.\";")
                .contains("var message = null;");
    }

    @Test
    @DisplayName("an edit of a role does not send its permissions; a new role is registered with the ones chosen")
    void anEditDoesNotSendThePermissions() throws Exception {
        List<PermissionDto> permissions = List.of(PermissionDto.builder().id(7L).name("READ_ORDERS").build());

        String edit = page("contexa/admin/rolesdetails", Map.of("role", RoleDto.builder().id(3L).roleName("ROLE_A").build(),
                "permissionList", permissions, "selectedPermissionIds", List.of(7L)));
        String registration = page("contexa/admin/rolesdetails", Map.of("role", RoleDto.builder().roleName("ROLE_A").build(),
                "permissionList", permissions, "selectedPermissionIds", List.of(7L)));

        assertThat(edit).contains("READ_ORDERS").doesNotContain("name=\"permissionIds\"");
        assertThat(registration).containsPattern("name=\"permissionIds\"\\s+value=\"7\"");
    }

    @Test
    @DisplayName("a target type and an action type that are none of the choices are chosen as they are")
    void theValuesOfAPermissionStayChosen() throws Exception {
        String other = page("contexa/admin/permissiondetails", Map.of("permission", PermissionDto.builder().id(3L)
                .name("DOC_APPROVE").targetType("DOCUMENT").actionType("APPROVE").build()));
        String known = page("contexa/admin/permissiondetails", Map.of("permission", PermissionDto.builder().id(3L)
                .name("URL_READ").targetType("URL").actionType("READ").build()));

        assertThat(other).containsPattern("<option value=\"DOCUMENT\"\\s+selected=\"selected\">DOCUMENT</option>")
                .containsPattern("<option value=\"APPROVE\"\\s+selected=\"selected\">APPROVE</option>");
        assertThat(known).containsOnlyOnce("<option value=\"URL\"").containsOnlyOnce("<option value=\"READ\"")
                .containsPattern("<option value=\"URL\"\\s+selected=\"selected\">URL</option>");
    }

    @Test
    @DisplayName("the form of a hierarchy has every role of its relations chosen, one switched off or gone marked as such")
    void theRelationsOfAHierarchyStayChosen() throws Exception {
        RoleHierarchyDto hierarchy = new RoleHierarchyDto();
        hierarchy.setId(1L);
        hierarchy.setHierarchyString("ROLE_ADMIN > ROLE_OFF\nROLE_OFF > ROLE_GONE");
        String page = page("contexa/admin/role-hierarchy-details", Map.of("hierarchy", hierarchy,
                "hierarchyPairs", List.of(new RoleHierarchyDto.HierarchyPair("ROLE_ADMIN", "ROLE_OFF"),
                        new RoleHierarchyDto.HierarchyPair("ROLE_OFF", "ROLE_GONE")),
                "allRoles", List.of(new RoleMetadataDto(1L, "ROLE_ADMIN", "Admin", true),
                        new RoleMetadataDto(2L, "ROLE_OFF", "Closed", false),
                        new RoleMetadataDto(null, "ROLE_GONE", null, false)),
                "groupsWithRoles", List.of(), "ungroupedRoles", List.of(), "activeHierarchies", List.of()));

        Matcher chosen = Pattern.compile("<option value=\"(\\w+)\"[^>]*selected=\"selected\"[^>]*>([^<]*)</option>").matcher(page);
        assertThat(chosen.results().map(option -> option.group(1) + "|" + option.group(2)))
                .containsExactly("ROLE_ADMIN|ROLE_ADMIN", "ROLE_OFF|ROLE_OFF (비활성)",
                        "ROLE_OFF|ROLE_OFF (비활성)", "ROLE_GONE|ROLE_GONE (없는 역할)");
        assertThat(page).contains("data-role-missing=\"없는 역할\"").contains("data-role-inactive=\"비활성\"");
    }

    // ----- the drawn page -----

    private static String script(String page) {
        return page.substring(page.lastIndexOf("<script"));
    }

    private static String page(String view, Map<String, Object> attributes) throws Exception {
        ThymeleafViewResolver views = new ThymeleafViewResolver();
        views.setTemplateEngine(engine());
        views.setCharacterEncoding("UTF-8");
        MockMvc mvc = MockMvcBuilders.standaloneSetup(new Screen(view, attributes)).setViewResolvers(views).build();
        return mvc.perform(get("/screen").locale(Locale.KOREAN)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    @Controller
    private record Screen(String view, Map<String, Object> attributes) {

        @GetMapping("/screen")
        String draw(Model model) {
            model.addAllAttributes(attributes);
            return view;
        }
    }

    private static SpringTemplateEngine engine() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        ClassLoaderTemplateResolver fragments = resolver("test-templates/", 1);
        fragments.setResolvablePatterns(Set.of("contexa/fragments/*"));
        SpringTemplateEngine engine = new SpringTemplateEngine();
        engine.setTemplateResolvers(Set.of(fragments, resolver("templates/", 2)));
        engine.setTemplateEngineMessageSource(messages);
        return engine;
    }

    private static ClassLoaderTemplateResolver resolver(String prefix, int order) {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setPrefix(prefix);
        resolver.setSuffix(".html");
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setCharacterEncoding("UTF-8");
        resolver.setCheckExistence(true);
        resolver.setOrder(order);
        return resolver;
    }
}
