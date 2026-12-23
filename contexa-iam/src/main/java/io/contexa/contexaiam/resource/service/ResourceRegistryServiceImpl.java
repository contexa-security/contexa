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
package io.contexa.contexaiam.resource.service;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexaiam.admin.web.metadata.service.PermissionCatalogService;
import io.contexa.contexaiam.domain.dto.ResourceManagementDto;
import io.contexa.contexaiam.domain.dto.ResourceMetadataDto;
import io.contexa.contexaiam.domain.dto.ResourceSearchCriteria;
import io.contexa.contexaiam.properties.IamAdminProperties;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.resource.scanner.ResourceScanner;
import io.contexa.contexaiam.resource.util.ResourceNamesInCode;
import io.contexa.contexaiam.resource.util.ResourceTargetKey;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.CollectionUtils;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;

@Slf4j
public class ResourceRegistryServiceImpl implements ResourceRegistryService {

    /** What earlier versions wrote for a resource the model could not name. */
    private static final String NAMING_FAILED = "AI suggestion unavailable";
    private static final String FALLBACK_NAME_SUFFIX = " Feature";

    /** No policy has it: the policies that target a resource are counted with none left out. */
    private static final long NO_POLICY = -1L;

    private final List<ResourceScanner> scanners;
    private final ManagedResourceRepository managedResourceRepository;
    private final PermissionCatalogService permissionCatalogService;
    private final AutoConditionTemplateService autoConditionTemplateService;
    private final PolicyRepository policyRepository;
    private final IamAdminProperties iamAdminProperties;
    private final MessageSource messageSource;
    private final ProtectableMethodCatalog protectableMethodCatalog;
    /** What the last refresh on this server found in the code; null until the first, as nothing is scanned unasked. */
    private volatile Set<String> foundInCode;

    public ResourceRegistryServiceImpl(List<ResourceScanner> scanners,
                                       ManagedResourceRepository managedResourceRepository,
                                       PermissionCatalogService permissionCatalogService,
                                       AutoConditionTemplateService autoConditionTemplateService,
                                       PolicyRepository policyRepository,
                                       IamAdminProperties iamAdminProperties,
                                       MessageSource messageSource,
                                       ProtectableMethodCatalog protectableMethodCatalog) {
        this.scanners = scanners;
        this.managedResourceRepository = managedResourceRepository;
        this.permissionCatalogService = permissionCatalogService;
        this.autoConditionTemplateService = autoConditionTemplateService;
        this.policyRepository = policyRepository;
        this.iamAdminProperties = iamAdminProperties;
        this.messageSource = messageSource;
        this.protectableMethodCatalog = protectableMethodCatalog;
    }

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void refreshAndSynchronizeResources() {

        List<ManagedResource> discoveredResources = scanners.stream()
                .flatMap(scanner -> scanner.scan().stream())
                .filter(Objects::nonNull)
                .toList();

        // One row per address: handlers of the same address for different HTTP methods make one resource of any method,
        // so that a policy on it guards every one of them and not only the first found.
        Map<String, ManagedResource> discoveredResourcesMap = new LinkedHashMap<>();
        discoveredResources.forEach(discovered -> discoveredResourcesMap.merge(discovered.getResourceIdentifier(),
                discovered, ResourceRegistryServiceImpl::asOneResource));
        discoveredResourcesMap.values().forEach(ResourceRegistryServiceImpl::nameFromCode);
        foundInCode = Set.copyOf(discoveredResourcesMap.keySet());

        Map<String, ManagedResource> existingResourcesMap = managedResourceRepository.findAllWithPermission().stream()
                .collect(Collectors.toMap(ManagedResource::getResourceIdentifier, Function.identity()));

        existingResourcesMap.values().forEach(existing ->
                followHttpMethod(existing, discoveredResourcesMap.get(existing.getResourceIdentifier())));
        existingResourcesMap.values().forEach(existing ->
                clearFailedNaming(existing, discoveredResourcesMap.get(existing.getResourceIdentifier())));

        List<ManagedResource> newResources = discoveredResourcesMap.values().stream()
                .filter(discovered -> !existingResourcesMap.containsKey(discovered.getResourceIdentifier()))
                .toList();

        List<ManagedResource> removedResources = existingResourcesMap.values().stream()
                .filter(existing -> !discoveredResourcesMap.containsKey(existing.getResourceIdentifier()))
                .toList();

        if (!removedResources.isEmpty()) {
            log.info("{} resources not found in current code (e.g. {})", removedResources.size(), removedResources.get(0).getResourceIdentifier());
        }

        if (!newResources.isEmpty()) {
            managedResourceRepository.saveAll(newResources);
        }
        if (iamAdminProperties.getConditionTemplates().isEnabled()) {
            autoConditionTemplateService.generateConditionTemplates();
        }
        synchronizeResourcePolicyStatus();
    }


    /** The first resource found at an address, of any HTTP method when another handler answers the address to another. */
    private static ManagedResource asOneResource(ManagedResource first, ManagedResource other) {
        if (first.getResourceType() == ManagedResource.ResourceType.URL && methodOf(first) != methodOf(other)
                && methodOf(first) != ManagedResource.HttpMethod.ANY) {
            if (first.getDescription() != null) {
                first.setDescription(first.getDescription().replace("[" + first.getHttpMethod() + "]", "[ANY]"));
            }
            first.setHttpMethod(ManagedResource.HttpMethod.ANY);
        }
        return first;
    }

    private static ManagedResource.HttpMethod methodOf(ManagedResource resource) {
        return resource.getHttpMethod() != null ? resource.getHttpMethod() : ManagedResource.HttpMethod.ANY;
    }

    /**
     * A registered address takes the HTTP method its handlers have now. One a policy targets keeps the method the policy
     * was made for, and is named in the log: changing it here would change whom a policy in force lets through.
     */
    private void followHttpMethod(ManagedResource existing, ManagedResource discovered) {
        if (discovered == null || existing.getResourceType() != ManagedResource.ResourceType.URL
                || methodOf(existing) == methodOf(discovered)) {
            return;
        }
        if (isTargeted(existing)) {
            log.warn("Resource '{}' answers HTTP method {} but its policy was made for {}. Make its policy again to guard "
                    + "every method.", existing.getResourceIdentifier(), methodOf(discovered), methodOf(existing));
            return;
        }
        existing.setHttpMethod(methodOf(discovered));
        if (existing.getPermission() != null && existing.getPermission().isAutoCreated()) {
            existing.getPermission().setActionType(methodOf(discovered).name());
        }
        managedResourceRepository.save(existing);
    }

    /**
     * A resource an earlier version could not name takes the words of the code instead of the note it was left with. Its name is
     * replaced only while nobody has defined the resource, so a name an administrator gave stays.
     */
    private void clearFailedNaming(ManagedResource existing, ManagedResource discovered) {
        if (!NAMING_FAILED.equals(existing.getDescription())) {
            return;
        }
        String description = discovered != null ? discovered.getDescription() : null;
        existing.setDescription(description);
        Permission permission = existing.getPermission();
        if (permission != null && permission.isAutoCreated() && NAMING_FAILED.equals(permission.getDescription())) {
            permission.setDescription(description);
        }
        if (existing.getStatus() == ManagedResource.Status.NEEDS_DEFINITION && existing.getFriendlyName() != null
                && existing.getFriendlyName().endsWith(FALLBACK_NAME_SUFFIX)) {
            existing.setFriendlyName(discovered != null ? discovered.getFriendlyName() : ResourceNamesInCode.nameOf(existing));
        }
        managedResourceRepository.save(existing);
    }

    /**
     * A method the {@code @Protectable} advisor no longer intercepts, and an address the last refresh on this server did not find.
     * Before a refresh nothing is said of an address: only a scan tells, and none runs unasked.
     */
    @Override
    public List<ManagedResource> notInCode(Collection<ManagedResource> resources) {
        Set<String> found = foundInCode;
        return resources.stream()
                .filter(resource -> found == null || !found.contains(resource.getResourceIdentifier()))
                .filter(resource -> resource.getResourceType() == ManagedResource.ResourceType.METHOD
                        ? protectableMethodCatalog.isReady()
                                && !protectableMethodCatalog.isIntercepted(resource.getResourceIdentifier())
                        : found != null)
                .toList();
    }

    private boolean isTargeted(ManagedResource resource) {
        return resource.getResourceType() != null && policyRepository.countOtherPoliciesForTarget(
                resource.getResourceType().name(), resource.getResourceIdentifier(), NO_POLICY) > 0;
    }

    private void synchronizeResourcePolicyStatus() {
        List<ManagedResource> connectedResources = managedResourceRepository
                .findByStatusInWithPermission(List.of(ManagedResource.Status.POLICY_CONNECTED));
        if (connectedResources.isEmpty()) return;

        Set<String> allPolicyTargets = policyRepository.findAllWithDetails().stream()
                .flatMap(p -> p.getTargets().stream())
                .map(ResourceTargetKey::ofPolicyTarget)
                .collect(Collectors.toSet());

        for (ManagedResource resource : connectedResources) {
            String key = ResourceTargetKey.ofResource(resource);
            if (!allPolicyTargets.contains(key)) {
                resource.setStatus(ManagedResource.Status.PERMISSION_CREATED);
                managedResourceRepository.save(resource);
                log.info("Resource status reverted to PERMISSION_CREATED (no matching policy): {}", resource.getResourceIdentifier());
            }
        }
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public Permission defineResourceAsPermission(Long resourceId, ResourceMetadataDto metadataDto) {
        ManagedResource resource = managedResourceRepository.findById(resourceId)
                .orElseThrow(() -> new IllegalArgumentException("Resource not found with ID: " + resourceId));

        // A name or a description that was not given leaves the one the resource has.
        if (metadataDto.getFriendlyName() != null && !metadataDto.getFriendlyName().isBlank()) {
            resource.setFriendlyName(metadataDto.getFriendlyName());
        }
        if (metadataDto.getDescription() != null) {
            resource.setDescription(metadataDto.getDescription());
        }
        // A resource a policy already targets is connected to it from the start.
        resource.setStatus(isTargeted(resource)
                ? ManagedResource.Status.POLICY_CONNECTED : ManagedResource.Status.PERMISSION_CREATED);

        ManagedResource savedResource = managedResourceRepository.save(resource);

        return permissionCatalogService.synchronizePermissionFor(savedResource);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void updateResourceManagementStatus(Long resourceId, ResourceManagementDto managedDto) {
        ManagedResource resource = managedResourceRepository.findById(resourceId)
                .orElseThrow(() -> new IllegalArgumentException("Resource not found with ID: " + resourceId));
        resource.setStatus(resolveStatus(resource, managedDto.getStatus()));
        managedResourceRepository.save(resource);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<ManagedResource> findResources(ResourceSearchCriteria criteria, Pageable pageable) {
        return managedResourceRepository.findByCriteria(criteria, pageable);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void excludeResourceFromManagement(Long resourceId) {
        ManagedResource resource = managedResourceRepository.findById(resourceId)
                .orElseThrow(() -> new IllegalArgumentException(msg("msg.resource.not.found.id", String.valueOf(resourceId))));
        if (resource.getStatus() != ManagedResource.Status.NEEDS_DEFINITION) {
            throw new IllegalStateException(msg("msg.resource.exclude.invalid.status", resource.getStatus()));
        }
        resource.setStatus(ManagedResource.Status.EXCLUDED);
        managedResourceRepository.save(resource);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Set<String> getAllServiceOwners() {
        return managedResourceRepository.findAllServiceOwners();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void batchUpdateStatus(List<Long> ids, ManagedResource.Status status) {
        if (CollectionUtils.isEmpty(ids)) {
            return;
        }
        List<ManagedResource> resourcesToUpdate = managedResourceRepository.findAllById(ids);
        if (resourcesToUpdate.isEmpty()) {
            return;
        }
        for (ManagedResource resource : resourcesToUpdate) {
            resource.setStatus(resolveStatus(resource, status));
        }

        managedResourceRepository.saveAll(resourcesToUpdate);
    }

    private ManagedResource.Status resolveStatus(ManagedResource resource, ManagedResource.Status requestedStatus) {
        // Exclude is only allowed from NEEDS_DEFINITION, so restore always returns to NEEDS_DEFINITION
        return requestedStatus;
    }

    /** A scanner that names nothing leaves the name of the method, or the address. */
    private static void nameFromCode(ManagedResource resource) {
        if (resource.getFriendlyName() == null || resource.getFriendlyName().isBlank()) {
            resource.setFriendlyName(ResourceNamesInCode.nameOf(resource));
        }
    }
}
