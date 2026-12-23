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
package io.contexa.contexaiam.admin.web.metadata.service;

import java.util.Locale;
import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexaiam.domain.dto.PermissionDto;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.repository.PermissionRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.annotation.Transactional;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
public class PermissionCatalogServiceImpl implements PermissionCatalogService, ApplicationEventPublisherAware {

    private final PermissionRepository permissionRepository;
    private final ModelMapper modelMapper;
    private final PolicyService policyService;
    private final MessageSource messageSource;

    /** Has the automatic policies of the roles written again; without it they are at the next change of the role. */
    private ApplicationEventPublisher eventPublisher;

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher eventPublisher) {
        this.eventPublisher = eventPublisher;
    }

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public Permission synchronizePermissionFor(ManagedResource resource) {
        if (resource.getStatus() == ManagedResource.Status.NEEDS_DEFINITION) {
            throw new IllegalStateException(msg("msg.permission.create.needs.definition", resource.getId()));
        }

        // The per-resource permission (for resource-policy linking and status management). The one the resource has stays
        // its permission, whatever it has been renamed to: a resource has one permission.
        Permission linked = resource.getPermission();
        Permission permission = linked != null ? linked : permissionOfItsOwn(resource);

        permission.setFriendlyName(resource.getFriendlyName());
        permission.setDescription(resource.getDescription());
        permission.setTargetType(resource.getResourceType().name());

        String actionType = "EXECUTE";
        if (resource.getResourceType() == ManagedResource.ResourceType.URL && resource.getHttpMethod() != null) {
            actionType = resource.getHttpMethod().name();
        }
        permission.setActionType(actionType);
        permission.setManagedResource(resource);
        boolean adopted = linked == null && permission.getId() != null;
        if (linked == null && !adopted) {
            permission.setAutoCreated(true);
        }

        Permission saved = permissionRepository.save(permission);
        if (adopted) {
            guardedByRolesHolding(saved);
        }
        return saved;
    }

    /**
     * A permission that was there before the resource, made by an administrator or left by a resource that is gone, may be
     * held by roles already: their automatic policies guard the resource from now on. The listener runs after the commit.
     */
    private void guardedByRolesHolding(Permission permission) {
        if (eventPublisher != null) {
            permissionRepository.findRoleIdsHolding(permission.getId())
                    .forEach(roleId -> eventPublisher.publishEvent(new RolePermissionsChangedEvent(roleId)));
        }
    }

    /**
     * The permission named after the resource. Two addresses may give one name ({@code /a-b} and {@code /a/b}): a
     * permission of that name that already guards another resource stays that resource's, and this one gets a name with
     * its own id, instead of taking the permission, and everyone who holds it, over to another resource.
     */
    private Permission permissionOfItsOwn(ManagedResource resource) {
        String name = generatePermissionName(resource);
        Permission named = permissionRepository.findByName(name).orElse(null);
        if (named == null || !guardsAnother(named, resource)) {
            return named != null ? named : Permission.builder().name(name).build();
        }
        String distinct = name + "_" + resource.getId();
        return permissionRepository.findByName(distinct)
                .orElseGet(() -> Permission.builder().name(distinct).build());
    }

    private static boolean guardsAnother(Permission permission, ManagedResource resource) {
        ManagedResource guarded = permission.getManagedResource();
        return guarded != null && !Objects.equals(guarded.getId(), resource.getId());
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<PermissionDto> getAvailablePermissions() {
        return permissionRepository.findDefinedPermissionsWithDetails().stream()
                .map(p -> modelMapper.map(p, PermissionDto.class))
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<PermissionDto> searchAvailablePermissions(String keyword, Collection<Long> excludeIds, Pageable pageable) {
        Collection<Long> safeExcludeIds = (excludeIds == null || excludeIds.isEmpty())
                ? Collections.singleton(-1L) : excludeIds;
        String pattern = (keyword != null && !keyword.isBlank()) ? "%" + keyword.toLowerCase(Locale.ROOT) + "%" : null;
        return permissionRepository.searchAvailablePermissions(pattern, safeExcludeIds, pageable)
                .map(p -> modelMapper.map(p, PermissionDto.class));
    }

    private String generatePermissionName(ManagedResource resource) {
        String typePrefix = resource.getResourceType().name();
        String identifierPart;

        if (resource.getResourceType() == ManagedResource.ResourceType.METHOD) {
            identifierPart = simplifyMethodIdentifier(resource.getResourceIdentifier());
        } else if (resource.getResourceType() == ManagedResource.ResourceType.URL) {
            identifierPart = simplifyUrlIdentifier(resource.getResourceIdentifier());
        } else {
            identifierPart = resource.getResourceIdentifier().replaceAll("[^a-zA-Z0-9]", "_").toUpperCase(Locale.ROOT);
        }

        return String.format("%s_%s", typePrefix, identifierPart).replaceAll("_+", "_");
    }

    private String simplifyMethodIdentifier(String methodIdentifier) {
        String[] parts = methodIdentifier.split("\\.");
        String className = parts[parts.length - 2]; 
        String methodPart = parts[parts.length - 1].split("\\(")[0]; 
        return String.format("%s_%s", className, methodPart).toUpperCase(Locale.ROOT);
    }

    private String simplifyUrlIdentifier(String urlIdentifier) {
        
        return urlIdentifier.replaceAll("[{}]", "")
                .replaceAll("[^a-zA-Z0-9]", "_")
                .replaceAll("_+", "_")
                .replaceAll("^_|_$", "")
                .toUpperCase(Locale.ROOT);
    }
}