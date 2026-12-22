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

import io.contexa.contexaiam.admin.web.auth.dto.AffectedPolicyDtos.AffectedPoliciesResponse;
import io.contexa.contexaiam.admin.web.auth.service.PermissionService;
import io.contexa.contexaiam.common.ConsoleFault;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.domain.entity.FunctionCatalog;
import io.contexa.contexaiam.admin.web.metadata.service.FunctionCatalogService;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;
import org.springframework.security.access.prepost.PreAuthorize;

import java.util.List;
import org.springframework.beans.factory.annotation.Qualifier;

@Controller
@RequestMapping("/contexa/admin/permissions")
@Slf4j
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
public class PermissionController {

    private final PermissionService permissionService;
    private final ModelMapper modelMapper;
    private final FunctionCatalogService functionCatalogService;
    private final MessageSource messageSource;


    public PermissionController(PermissionService permissionService, @Qualifier("contexaModelMapper") ModelMapper modelMapper, FunctionCatalogService functionCatalogService, MessageSource messageSource) {
        this.permissionService = permissionService;
        this.modelMapper = modelMapper;
        this.functionCatalogService = functionCatalogService;
        this.messageSource = messageSource;
    }

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    @GetMapping
    public String getPermissions(@RequestParam(required = false) String keyword,
                                 @PageableDefault(size = 15, sort = "id", direction = Sort.Direction.DESC) Pageable pageable,
                                 Model model) {
        Page<Permission> permissionPage = permissionService.searchPermissions(keyword, pageable);
        Page<PermissionDto> dtoPage = permissionPage.map(this::convertToDto);
        model.addAttribute("permissions", dtoPage.getContent());
        model.addAttribute("page", dtoPage);
        model.addAttribute("keyword", keyword);
        return "contexa/admin/permissions";
    }

    @GetMapping("/register")
    public String registerPermissionForm(Model model) {
        // A refused registration comes back here with what was typed.
        if (!(model.getAttribute("permission") instanceof PermissionDto)) {
            model.addAttribute("permission", new PermissionDto());
        }

        return "contexa/admin/permissiondetails";
    }

    @PostMapping
    public String createPermission(@ModelAttribute("permission") PermissionDto permissionDto, RedirectAttributes ra) {
        try {
            Permission permission = modelMapper.map(permissionDto, Permission.class);
            permissionService.createPermission(permission);
            ra.addFlashAttribute("message", msg("msg.permission.created", permission.getName()));
            return "redirect:/contexa/admin/permissions";
        } catch (Exception e) {
            ra.addFlashAttribute("errorMessage", textOf(e, "create permission " + permissionDto.getName()));
            ra.addFlashAttribute("permission", permissionDto);
            return "redirect:/contexa/admin/permissions/register";
        }
    }

    @GetMapping("/{id}")
    public String permissionDetails(@PathVariable Long id, Model model, RedirectAttributes ra) {
        Permission permission = permissionService.getPermission(id).orElse(null);
        if (permission == null) {
            log.warn("[PermissionManagement] No permission with ID {}", id);
            ra.addFlashAttribute("errorMessage", msg("msg.permission.not.found.id", String.valueOf(id)));
            return "redirect:/contexa/admin/permissions";
        }

        PermissionDto permissionDto = convertToDto(permission);
        model.addAttribute("permission", permissionDto);

        return "contexa/admin/permissiondetails";
    }

    @PostMapping("/{id}/edit")
    public String updatePermission(@PathVariable Long id, @ModelAttribute("permission") PermissionDto permissionDto,
                                   RedirectAttributes ra) {
        try {
            String previousName = permissionService.nameOf(id).orElse(null);
            Permission permission = permissionService.updatePermission(id, permissionDto);
            ra.addFlashAttribute("message", msg("msg.permission.updated", permission.getName()));
            // A condition asks for the authority the permission gives, which another case of the same name does not change.
            if (previousName != null && !PermissionAuthority.authorityOf(previousName)
                    .equals(PermissionAuthority.authorityOf(permission.getName()))) {
                warnOfPoliciesNaming(previousName, ra);
            }
            return "redirect:/contexa/admin/permissions";
        } catch (Exception e) {
            ra.addFlashAttribute("errorMessage", textOf(e, "update permission " + id));
            return "redirect:/contexa/admin/permissions/" + id;
        }
    }

    /**
     * The policies an administrator wrote with the name the permission had before go on asking for that name, which
     * nobody holds any more. The permission is saved: a failure to find them is logged and changes nothing of the answer.
     */
    private void warnOfPoliciesNaming(String previousName, RedirectAttributes ra) {
        try {
            List<String> naming = permissionService.writtenPoliciesNaming(previousName);
            if (!naming.isEmpty()) {
                ra.addFlashAttribute("warningMessage",
                        msg("msg.policy.names.old", previousName, String.join(", ", naming)));
            }
        } catch (Exception e) {
            log.error("[PermissionManagement] Could not look for the policies that name {}", previousName, e);
        }
    }

    /** What the administrator is told of a failed change: a refusal is logged as one, a fault with its stack. */
    private String textOf(Exception failure, String doing) {
        if (ConsoleFault.isRefusal(failure)) {
            log.warn("[PermissionManagement] Could not {}: {}", doing, failure.getMessage());
        }
        return ConsoleFault.textOf(failure, log, doing);
    }

    private void addCommonAttributesToModel(Model model) {
        List<FunctionCatalog> allActiveFunctions = functionCatalogService.findAllActiveFunctions();
        model.addAttribute("allFunctions", allActiveFunctions);
    }

    @GetMapping("/api/{id}/affected-policies")
    @ResponseBody
    public ResponseEntity<AffectedPoliciesResponse> getAffectedPolicies(@PathVariable Long id) {
        return permissionService.getAffectedPolicies(id)
                .map(ResponseEntity::ok)
                .orElseGet(() -> ResponseEntity.notFound().build());
    }

    @PostMapping("/delete/{id}")
    public String deletePermission(@PathVariable Long id, RedirectAttributes ra) {
        try {
            permissionService.deletePermission(id);
            ra.addFlashAttribute("message", msg("msg.permission.deleted", String.valueOf(id)));
        } catch (Exception e) {
            ra.addFlashAttribute("errorMessage", msg("msg.permission.delete.error",
                    textOf(e, "delete permission " + id)));
        }
        return "redirect:/contexa/admin/permissions";
    }

    private PermissionDto convertToDto(Permission permission) {
        PermissionDto dto = modelMapper.map(permission, PermissionDto.class);
        if (permission.getManagedResource() != null) {
            dto.setLinkedResourceId(permission.getManagedResource().getId());
            dto.setLinkedResourceIdentifier(permission.getManagedResource().getResourceIdentifier());
        }
        return dto;
    }
}
