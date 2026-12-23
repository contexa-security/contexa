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
package io.contexa.contexaiam.admin.web.center.service;

import io.contexa.contexaiam.common.ConsoleFault;
import io.contexa.contexaiam.common.ConsoleInput;
import java.util.Locale;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexaiam.admin.web.auth.service.AdminChangeAudit;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.center.dto.BatchCreateRequest;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyActionResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyMissingResource;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceRefreshResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyBatchCreateResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyBatchItemResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyCleanupResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyMigrationResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyQuickCreateResponse;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyRollbackRequest;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterPolicyRequest;
import io.contexa.contexaiam.admin.web.center.dto.QuickPolicyRequest;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexaiam.domain.entity.SecuritySpel;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.SecuritySpelRepository;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import io.contexa.contexaiam.resource.util.ResourceTargetKey;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyTargetCheck;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyValidationService;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.DefaultPolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyEnrichmentService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyReloadAfterCommit;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyVersionService;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import java.util.function.Supplier;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.NoTransactionException;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import org.springframework.transaction.interceptor.TransactionAspectSupport;
import org.springframework.transaction.support.TransactionOperations;
import org.springframework.transaction.support.TransactionSynchronizationManager;

@RequiredArgsConstructor
@Slf4j
@Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
public class PolicyCenterCommandService {

    private static final Pattern AUTHORITY = Pattern.compile("hasAuthority\\(" + SpelLiteral.PATTERN + "\\)");
    private static final String AUTO_POLICY_PREFIX = Policy.AUTOMATIC_NAME_PREFIX;
    private static final int BATCH_NAME_MAX = 200;

    private final ResourceRegistryService resourceRegistryService;
    /** Tells the other nodes to reload in the distributed mode; null on a single node. */
    @Setter
    private PolicyReloadBroadcaster policyReloadBroadcaster;
    /**
     * Where one item of a batch is written, in a transaction of its own, so that an item that fails takes no other item
     * with it; without it the item is written as the caller's transaction, if there is one, has it.
     */
    @Setter
    private TransactionOperations itemTransactions;
    /** Where the expression of a batch's policies is read; without it a batch of an expression is refused. */
    @Setter
    private SecuritySpelRepository securitySpelRepository;
    private final PolicyService policyService;
    private final PolicyRepository policyRepository;
    private final RoleService roleService;
    private final BusinessPolicyService businessPolicyService;
    private final ManagedResourceRepository managedResourceRepository;
    private final PermissionRepository permissionRepository;
    private final PolicyValidationService policyValidationService;
    private final PolicyEnrichmentService policyEnrichmentService;
    private final PolicyVersionService policyVersionService;
    private final CustomDynamicAuthorizationManager authorizationManager;
    private final CentralAuditFacade centralAuditFacade;
    private final MessageSource messageSource;

    @Transactional(transactionManager = "contexaTransactionManager")
    public PolicyResourceRefreshResponse refreshResources() {
        long before = managedResourceRepository.count();
        resourceRegistryService.refreshAndSynchronizeResources();
        long added = managedResourceRepository.count() - before;

        List<Policy> policiesToUpdate = policyRepository.findByFriendlyDescriptionIsNull();
        if (!policiesToUpdate.isEmpty()) {
            for (Policy policy : policiesToUpdate) {
                policyEnrichmentService.enrichPolicyWithFriendlyDescription(policy);
                policyRepository.save(policy);
            }
        }

        synchronizeResourcePolicyStatus();

        // One left out of management needs no attention; one a policy targets needs it first
        List<PolicyMissingResource> missing = resourceRegistryService.notInCode(managedResourceRepository.findAll()).stream()
                .filter(resource -> resource.getStatus() != ManagedResource.Status.EXCLUDED)
                .map(resource -> new PolicyMissingResource(resource.getId(), resource.getResourceType().name(),
                        resource.getResourceIdentifier(), resource.getFriendlyName(),
                        resource.getStatus() == ManagedResource.Status.POLICY_CONNECTED))
                .sorted(Comparator.comparing(PolicyMissingResource::policyConnected).reversed())
                .toList();
        return new PolicyResourceRefreshResponse(true, msg("msg.policy.resources.refreshed.found", added, missing.size()),
                added, missing.size(), missing);
    }

    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public PolicyActionResponse createPolicyFromCenter(PolicyCenterPolicyRequest request) {
        try {
            policyService.createPolicy(request.toPolicyDto());
            return new PolicyActionResponse(true, msg("msg.policy.created"), null);
        } catch (DataIntegrityViolationException e) {
            log.warn("Policy creation refused, the name is taken: {}", e.getMessage());
            return new PolicyActionResponse(false, msg("msg.policy.name.duplicate"), null);
        } catch (Exception e) {
            ConsoleFault.report(e, log, "create a policy");
            return new PolicyActionResponse(false, msg("msg.policy.create.error", ConsoleFault.textOf(e)), null);
        }
    }

    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public PolicyQuickCreateResponse quickCreatePolicy(QuickPolicyRequest request) {
        try {
            BusinessPolicyDto dto = request.toBusinessPolicyDto();

            List<Role> roles = new ArrayList<>();
            if (request.getRoleIds() != null) {
                for (Long roleId : request.getRoleIds()) {
                    try {
                        roles.add(roleService.getRole(roleId));
                    } catch (Exception ignored) {
                    }
                }
            }
            String warning = automaticPolicyWarning(roles);

            Policy saved = businessPolicyService.createPolicyFromBusinessRule(dto);
            return new PolicyQuickCreateResponse(true, saved.getId(), msg("msg.policy.created"), warning);
        } catch (DataIntegrityViolationException e) {
            log.warn("Policy creation refused, the name is taken: {}", e.getMessage());
            return new PolicyQuickCreateResponse(false, null, msg("msg.policy.name.duplicate"), null);
        } catch (Exception e) {
            ConsoleFault.report(e, log, "create a quick policy");
            return new PolicyQuickCreateResponse(false, null, msg("msg.policy.create.error", ConsoleFault.textOf(e)), null);
        }
    }

    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public PolicyActionResponse resetPolicyStatus(List<Long> resourceIds) {
        if (resourceIds == null || resourceIds.isEmpty()) {
            return new PolicyActionResponse(false, msg("msg.policy.validation.target.required"), null);
        }
        int updated = 0;
        List<String> failures = new ArrayList<>();
        for (Long id : resourceIds) {
            try {
                boolean changed = inItsOwnTransaction(() -> {
                    AtomicBoolean reset = new AtomicBoolean(false);
                    managedResourceRepository.findById(id).ifPresent(resource -> {
                        if (resource.getStatus() != ManagedResource.Status.PERMISSION_CREATED) {
                            return;
                        }
                        Permission perm = resource.getPermission();
                        refuseWhenGranted(perm);
                        // The reset takes the resource back to its definition and its permission with it
                        Map<String, Object> details = new LinkedHashMap<>();
                        details.put("resourceId", id);
                        details.put("statusBefore", resource.getStatus().name());
                        details.put("status", ManagedResource.Status.NEEDS_DEFINITION.name());
                        if (perm != null) {
                            details.put("permissionId", perm.getId());
                            details.put("permissionName", perm.getName());
                        }
                        AdminChangeAudit.of(centralAuditFacade).record(AuditEventCategory.RESOURCE_MANAGEMENT_CHANGED,
                                "RESOURCE_STATUS_RESET", resource.getResourceIdentifier(), details);
                        if (perm != null) {
                            resource.setPermission(null);
                            managedResourceRepository.save(resource);
                            managedResourceRepository.flush();
                            permissionRepository.deleteById(perm.getId());
                            permissionRepository.flush();
                        }
                        resource.setStatus(ManagedResource.Status.NEEDS_DEFINITION);
                        managedResourceRepository.save(resource);
                        reset.set(true);
                    });
                    return reset.get();
                });
                if (changed) {
                    updated++;
                }
            } catch (Exception e) {
                ConsoleFault.report(e, log, "reset the status of resource " + id);
                failures.add(ConsoleFault.textOf(e));
            }
        }
        if (!failures.isEmpty()) {
            return new PolicyActionResponse(false,
                    msg("msg.policy.reset.failed", updated, failures.size(), String.join(" ", failures)), updated);
        }
        return new PolicyActionResponse(true, null, updated);
    }

    /**
     * The permission goes with the reset. One that is still used is refused here with where it is: one a role holds would
     * be gone from the role without a word, one a policy names would leave a condition nobody meets, and one that a role
     * was given to an account or a group with the database does not let go, by a constraint nobody can read.
     */
    private void refuseWhenGranted(Permission permission) {
        if (permission == null) {
            return;
        }
        long roles = permissionRepository.countRoleAssignments(permission.getId());
        if (roles > 0) {
            throw new IllegalStateException(msg("msg.permission.delete.assigned", permission.getName(), roles));
        }
        permissionRepository.deleteGroupAssignmentsOfRolesNotHeld(permission.getId());
        long groups = permissionRepository.countGroupAssignments(permission.getId());
        long accounts = permissionRepository.countAccountAssignments(permission.getId());
        if (groups > 0 || accounts > 0) {
            throw new IllegalStateException(
                    msg("msg.permission.delete.used", permission.getName(), groups, accounts));
        }
        List<String> naming = policyRepository.findPoliciesReferencing(
                        List.of(PermissionAuthority.authorityOf(permission.getName()), permission.getName())).stream()
                .map(Policy::getName)
                .toList();
        if (!naming.isEmpty()) {
            throw new IllegalStateException(
                    msg("msg.permission.delete.named", permission.getName(), String.join(", ", naming)));
        }
    }

    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public PolicyBatchCreateResponse batchCreatePolicies(BatchCreateRequest request) {
        try {
            if (request.getItems() == null || request.getItems().isEmpty()) {
                return new PolicyBatchCreateResponse(false, null, null, null,
                        msg("msg.policy.validation.target.required"), null);
            }
            Set<Long> roleIds = request.getRoleIds();
            List<Role> roles = new ArrayList<>();
            Set<Long> goneRoles = new TreeSet<>();
            if (roleIds != null) {
                for (Long rid : roleIds) {
                    try {
                        roles.add(roleService.getRole(rid));
                    } catch (IllegalArgumentException noSuchRole) {
                        goneRoles.add(rid);
                    }
                }
            }
            if (!goneRoles.isEmpty()) {
                // Left out silently, the policies would let in other people than the ones chosen
                return new PolicyBatchCreateResponse(false, null, null, null, msg("msg.policy.validation.role.gone",
                        goneRoles.stream().map(String::valueOf).collect(Collectors.joining(", "))), null);
            }
            SecuritySpel spel = expressionOf(request.getSpelId());
            if (roles.isEmpty() && spel == null) {
                return new PolicyBatchCreateResponse(false, null, null, null,
                        msg("msg.policy.batch.role.required"), null);
            }

            String roleCondition = roles.stream()
                    .map(r -> SpelLiteral.hasRoleAuthority(r.getRoleName()))
                    .collect(Collectors.joining(" or "));
            String allRoleNames = spel != null ? spel.getName() : roles.stream()
                    .map(Role::getRoleName)
                    .collect(Collectors.joining("_"));
            String typedName = ConsoleInput.optional(messageSource, "policy.field.name", request.getPolicyName(),
                    DefaultPolicyService.TEXT_MAX);
            String typedDescription = ConsoleInput.optional(messageSource, "policy.field.description",
                    request.getDescription(), DefaultPolicyService.TEXT_MAX);

            // An expression takes the place of the roles
            String warning = spel != null ? null : automaticPolicyWarning(roles);
            List<Policy> allExisting = policyRepository.findAllWithDetails();
            List<Policy> batchCreated = new ArrayList<>();
            List<PolicyBatchItemResponse> results = new ArrayList<>();

            for (BatchCreateRequest.BatchItem item : request.getItems()) {
                try {
                    if (spel == null && (item.getCrudPermissions() == null || item.getCrudPermissions().isEmpty())) {
                        results.add(new PolicyBatchItemResponse(
                                resourceIdentifierOrUnknown(item),
                                "SKIPPED",
                                msg("msg.policy.batch.no.crud"),
                                null,
                                null));
                        continue;
                    }

                    // The resource is the target and the description of the policy: refused beyond its column.
                    ConsoleInput.required(messageSource, "policy.field.target.identifier", item.getResourceIdentifier(),
                            DefaultPolicyService.TEXT_MAX);
                    PolicyTargetCheck.require(messageSource, targetTypeOf(item), item.getResourceIdentifier(),
                            item.getHttpMethod());
                    if (item.getPermissionId() != null
                            && permissionRepository.findById(item.getPermissionId()).isEmpty()) {
                        throw new IllegalArgumentException(msg("msg.policy.validation.permission.gone",
                                String.valueOf(item.getPermissionId())));
                    }
                    Set<String> cruds = item.getCrudPermissions() == null ? Set.of() : item.getCrudPermissions().stream()
                            .map(PermissionAuthority::authorityOf)
                            .collect(Collectors.toCollection(TreeSet::new));
                    String crudCondition = cruds.stream()
                            .map(SpelLiteral::hasAuthority)
                            .collect(Collectors.joining(" or "));
                    String spelExpr = spel != null ? spel.getExpression()
                            : "(" + roleCondition + ") and (" + crudCondition + ")";
                    PolicyExpressionValidator.validateNew(spelExpr);

                    String policyName = batchPolicyName(request, item, typedName, allRoleNames,
                            spel != null ? "" : String.join("_", cruds));

                    Policy candidate = Policy.builder()
                            .name(policyName)
                            .description(typedDescription != null ? typedDescription : item.getResourceIdentifier())
                            .effect(request.getEffect())
                            .priority(100)
                            .source(Policy.PolicySource.MANUAL)
                            .approvalStatus(Policy.ApprovalStatus.NOT_REQUIRED)
                            .isActive(true)
                            .build();

                    PolicyTarget target = PolicyTarget.builder()
                            .targetType(targetTypeOf(item))
                            .targetIdentifier(item.getResourceIdentifier())
                            .httpMethod(PolicyTargetCheck.httpMethod(item.getHttpMethod()) != null
                                    ? PolicyTargetCheck.httpMethod(item.getHttpMethod()) : "ANY")
                            .sourceType("RESOURCE")
                            .build();
                    candidate.addTarget(target);

                    PolicyRule rule = PolicyRule.builder().build();
                    PolicyCondition condition = PolicyCondition.builder()
                            .expression(spelExpr)
                            .build();
                    rule.addCondition(condition);
                    candidate.addRule(rule);

                    List<Policy> checkAgainst = new ArrayList<>(allExisting);
                    checkAgainst.addAll(batchCreated);
                    var validationReport = policyValidationService.validate(candidate, checkAgainst);
                    if (!validationReport.canCreate()) {
                        results.add(new PolicyBatchItemResponse(
                                item.getResourceIdentifier(),
                                "SKIPPED",
                                validationReport.blockedReason() != null
                                        ? validationReport.blockedReason()
                                        : msg("msg.policy.validation.blocked.critical"),
                                null,
                                null));
                        continue;
                    }

                    Policy saved = inItsOwnTransaction(() -> {
                        policyEnrichmentService.enrichPolicyWithFriendlyDescription(candidate);
                        Policy written = policyRepository.save(candidate);
                        policyVersionService.createVersion(written, PolicyVersion.ChangeType.CREATED, null);

                        if (item.getPermissionId() != null) {
                            permissionRepository.findById(item.getPermissionId()).ifPresent(perm -> {
                                ManagedResource resource = perm.getManagedResource();
                                if (resource != null
                                        && resource.getStatus() == ManagedResource.Status.PERMISSION_CREATED) {
                                    resource.setStatus(ManagedResource.Status.POLICY_CONNECTED);
                                    managedResourceRepository.save(resource);
                                }
                            });
                        }
                        return written;
                    });

                    batchCreated.add(saved);
                    results.add(new PolicyBatchItemResponse(
                            item.getResourceIdentifier(),
                            "CREATED",
                            null,
                            saved.getId(),
                            saved.getName()));
                } catch (DataIntegrityViolationException e) {
                    results.add(new PolicyBatchItemResponse(
                            resourceIdentifierOrUnknown(item),
                            "ERROR",
                            msg("msg.policy.name.duplicate"),
                            null,
                            null));
                } catch (Exception e) {
                    ConsoleFault.report(e, log, "create the batch policy of " + item.getResourceIdentifier());
                    results.add(new PolicyBatchItemResponse(
                            resourceIdentifierOrUnknown(item),
                            "ERROR",
                            msg("msg.policy.create.error", ConsoleFault.textOf(e)),
                            null,
                            null));
                }
            }

            if (!batchCreated.isEmpty()) {
                authorizationManager.reload();
                if (policyReloadBroadcaster != null) {
                    policyReloadBroadcaster.broadcastReload();
                }
                auditBatchCreation(batchCreated.size(), request.getItems().size(), allRoleNames);
            }

            return new PolicyBatchCreateResponse(true, results, batchCreated.size(), request.getItems().size(), null,
                    batchCreated.isEmpty() ? null : warning);
        } catch (Exception e) {
            log.error("Batch policy creation failed", e);
            return new PolicyBatchCreateResponse(false, null, null, null,
                    msg("msg.policy.create.error", ConsoleFault.textOf(e)), null);
        }
    }

    /** What is said of a new policy for roles that have an automatic policy already, null when none of them has. */
    private String automaticPolicyWarning(List<Role> roles) {
        String names = roles.stream()
                .map(Role::getRoleName)
                .filter(name -> policyRepository.findByName(AUTO_POLICY_PREFIX + name).isPresent())
                .collect(Collectors.joining(", "));
        return names.isEmpty() ? null : msg("msg.policy.auto.duplicate.warning", names);
    }

    private static String targetTypeOf(BatchCreateRequest.BatchItem item) {
        return item.getResourceType() != null ? item.getResourceType() : "URL";
    }

    private SecuritySpel expressionOf(Long spelId) {
        if (spelId == null) {
            return null;
        }
        return (securitySpelRepository == null ? Optional.<SecuritySpel>empty() : securitySpelRepository.findById(spelId))
                .orElseThrow(() -> new IllegalArgumentException(msg("msg.policy.spel.not.found", spelId)));
    }

    /**
     * The name of one policy of a batch: the name typed in, followed by the resource when the batch has several, or a
     * name of the rule and the resource when none was typed.
     */
    private static String batchPolicyName(BatchCreateRequest request, BatchCreateRequest.BatchItem item,
                                          String typedName, String allRoleNames, String crud) {
        if (typedName != null && request.getItems().size() == 1) {
            return typedName;
        }
        String resPath = item.getResourceIdentifier().replaceAll("[/{}]", "_")
                .replaceAll("^_+|_+$", "")
                .toUpperCase(Locale.ROOT);
        String name = typedName != null ? typedName + "_" + resPath
                : (request.getEffect().name() + "_" + allRoleNames + "_" + crud + "_" + resPath).replaceAll("_+", "_");
        if (name.length() <= BATCH_NAME_MAX) {
            return name;
        }
        // Cut off, the names of two resources could be one: the resource's id tells them apart.
        String suffix = item.getResourceId() != null ? "_" + item.getResourceId() : "";
        return name.substring(0, BATCH_NAME_MAX - suffix.length()) + suffix;
    }

    /**
     * Rewrites the URL_/METHOD_ authorities of policy conditions as CRUD permissions, when an administrator asks for it.
     * It no longer runs at every start: the resource definition and the access center write URL_/METHOD_
     * authorities today, and a rewrite nobody asked for changed what saved policies mean. An authority no permission
     * has is kept as it is, each policy changed gets a version to roll back to, the automatic policies of the roles
     * are left to the synchronization that writes them, and the policies are reloaded once the change has committed.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public PolicyMigrationResponse migratePolicyExpressionsToCrud() {
        try {
            int migrated = executePolicyMigration();
            if (migrated > 0) {
                log.info("Policy expressions migrated from URL_/METHOD_ to CRUD on request. policies={}", migrated);
                reloadAfterCommit();
            }
            return new PolicyMigrationResponse(true, migrated, null);
        } catch (Exception e) {
            ConsoleFault.report(e, log, "migrate the policy expressions");
            rollBackWhatFailed();
            return new PolicyMigrationResponse(false, null, ConsoleFault.textOf(e));
        }
    }

    /**
     * Deletes the automatic URL_/METHOD_ permissions nothing uses any more. The resource definition makes
     * permissions of the same shape today, so the shape alone does not tell an old one: a permission is deleted only
     * when no resource is linked to it, no role, group role or account role carries it, and no policy condition names
     * it. A permission still in use is kept and named in the answer, and no grant is ever removed with it.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public PolicyCleanupResponse cleanupOldAutoCreatedPermissions() {
        try {
            List<Permission> oldPerms = permissionRepository.findAll().stream()
                    .filter(p -> p.isAutoCreated()
                            && p.getName() != null
                            && (p.getName().startsWith("URL_") || p.getName().startsWith("METHOD_")))
                    .toList();
            Set<String> namedInPolicies = oldPerms.isEmpty() ? Set.of() : authoritiesNamedInPolicies();

            List<Long> deletedIds = new ArrayList<>();
            List<String> keptNames = new ArrayList<>();
            for (Permission perm : oldPerms) {
                if (isInUse(perm, namedInPolicies)) {
                    keptNames.add(perm.getName());
                } else {
                    deletedIds.add(perm.getId());
                }
            }

            if (!deletedIds.isEmpty()) {
                permissionRepository.deleteAllByIds(deletedIds);
                permissionRepository.flush();
                // Each permission the cleanup deleted, as the permission screen records a deletion
                for (Permission perm : oldPerms) {
                    if (deletedIds.contains(perm.getId())) {
                        Map<String, Object> details = new LinkedHashMap<>();
                        details.put("permissionId", perm.getId());
                        details.put("permissionName", perm.getName());
                        details.put("reason", "CLEANUP_OF_OLD_AUTOMATIC_PERMISSIONS");
                        AdminChangeAudit.of(centralAuditFacade).record(AuditEventCategory.PERMISSION_DELETED,
                                AuditEventCategory.PERMISSION_DELETED.name(), perm.getName(), details);
                    }
                }
            }
            log.info("Cleanup of old automatic permissions. deleted={}, keptInUse={}", deletedIds.size(), keptNames);

            String kept = keptNames.isEmpty()
                    ? null : msg("msg.policy.cleanup.kept", keptNames.size(), String.join(", ", keptNames));
            return new PolicyCleanupResponse(true, deletedIds.size(), kept);
        } catch (Exception e) {
            ConsoleFault.report(e, log, "clean up the old automatic permissions");
            rollBackWhatFailed();
            return new PolicyCleanupResponse(false, null, ConsoleFault.textOf(e));
        }
    }

    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.NOT_SUPPORTED)
    public PolicyActionResponse rollbackPolicy(
            Long policyId,
            int versionNumber,
            PolicyRollbackRequest request) {
        try {
            String reason = request != null ? request.reason() : null;
            policyService.rollbackPolicy(policyId, versionNumber, reason);
            return new PolicyActionResponse(true, msg("msg.policy.rollback.success"), null);
        } catch (Exception e) {
            ConsoleFault.report(e, log, "roll policy " + policyId + " back to version " + versionNumber);
            return new PolicyActionResponse(false, ConsoleFault.textOf(e), null);
        }
    }

    private void synchronizeResourcePolicyStatus() {
        try {
            Set<String> allPolicyTargets = policyService.getAllPolicies().stream()
                    .flatMap(p -> p.getTargets().stream())
                    .map(ResourceTargetKey::ofPolicyTarget)
                    .collect(Collectors.toSet());

            managedResourceRepository.findByStatusInWithPermission(
                    List.of(ManagedResource.Status.POLICY_CONNECTED)
            ).forEach(resource -> {
                String key = ResourceTargetKey.ofResource(resource);
                if (!allPolicyTargets.contains(key)) {
                    resource.setStatus(ManagedResource.Status.PERMISSION_CREATED);
                    managedResourceRepository.save(resource);
                }
            });

            managedResourceRepository.findByStatusInWithPermission(
                    List.of(ManagedResource.Status.PERMISSION_CREATED)
            ).forEach(resource -> {
                String key = ResourceTargetKey.ofResource(resource);
                if (allPolicyTargets.contains(key)) {
                    resource.setStatus(ManagedResource.Status.POLICY_CONNECTED);
                    managedResourceRepository.save(resource);
                }
            });
        } catch (Exception e) {
            log.error("Failed to synchronize resource policy status", e);
        }
    }

    /**
     * How many permissions nothing uses, by the rule of the cleanup ({@link #isInUse}): no resource links it, no
     * role, group role or account role carries it, and no policy condition names it.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public long countUnusedPermissions() {
        List<String> candidates = permissionRepository.findNamesWithoutResourceOrAssignment();
        if (candidates.isEmpty()) {
            return 0;
        }
        Set<String> namedInPolicies = authoritiesNamedInPolicies();
        return candidates.stream()
                .filter(name -> name == null || !namedInPolicies.contains(PermissionAuthority.authorityOf(name))).count();
    }

    /** Whether a permission is still linked, granted or named by a policy, and so not an old one to delete. */
    private boolean isInUse(Permission perm, Set<String> namedInPolicies) {
        return perm.getManagedResource() != null
                || namedInPolicies.contains(PermissionAuthority.authorityOf(perm.getName()))
                || permissionRepository.countRoleAssignments(perm.getId()) > 0
                || permissionRepository.countGroupAssignments(perm.getId()) > 0
                || permissionRepository.countAccountAssignments(perm.getId()) > 0;
    }

    /** In capitals: a policy may name a permission as it was written or as a sign-in grants it. */
    private Set<String> authoritiesNamedInPolicies() {
        Set<String> names = new HashSet<>();
        for (Policy policy : policyRepository.findAllWithDetails()) {
            policy.getRules().stream()
                    .flatMap(rule -> rule.getConditions().stream())
                    .map(PolicyCondition::getExpression)
                    .filter(Objects::nonNull)
                    .forEach(expression -> {
                        Matcher matcher = AUTHORITY.matcher(expression);
                        while (matcher.find()) {
                            names.add(SpelLiteral.unquote(matcher.group(1)).toUpperCase(Locale.ROOT));
                        }
                    });
        }
        return names;
    }

    private void reloadAfterCommit() {
        PolicyReloadAfterCommit.schedule(() -> {
            authorizationManager.reload();
            if (policyReloadBroadcaster != null) {
                policyReloadBroadcaster.broadcastReload();
            }
        });
    }

    private int executePolicyMigration() {
        int migrated = 0;
        List<Policy> allPolicies = policyRepository.findAllWithDetails();
        for (Policy policy : allPolicies) {
            if (policy.getName() != null && policy.getName().startsWith(AUTO_POLICY_PREFIX)) {
                // Written from the permissions of a role by the synchronization, which writes it back the same way.
                continue;
            }
            Map<PolicyCondition, String> rewritten = new LinkedHashMap<>();
            for (PolicyRule rule : policy.getRules()) {
                for (PolicyCondition condition : rule.getConditions()) {
                    String expr = condition.getExpression();
                    if (expr == null) {
                        continue;
                    }
                    String newExpr = migrateExpressionToCrud(expr);
                    if (!expr.equals(newExpr)) {
                        rewritten.put(condition, newExpr);
                    }
                }
            }
            boolean changed = !rewritten.isEmpty();
            if (changed) {
                // The version keeps the policy as it was, as an edit of the policy form does, to roll back to.
                policyVersionService.createVersion(policy, PolicyVersion.ChangeType.UPDATED,
                        msg("msg.policy.migration.version.reason"));
                rewritten.forEach(PolicyCondition::setExpression);
                // An edit opened before the migration is told by the time of the policy, which its conditions do not move
                policy.setUpdatedAt(LocalDateTime.now());
                policyEnrichmentService.enrichPolicyWithFriendlyDescription(policy);
                policyRepository.save(policy);
                migrated++;
                // A policy the migration rewrote is a policy changed, as an edit of the policy form records it
                Map<String, Object> details = new LinkedHashMap<>();
                details.put("policyId", policy.getId());
                details.put("policyName", policy.getName());
                details.put("conditions", rewritten.size());
                AdminChangeAudit.of(centralAuditFacade).record(AuditEventCategory.POLICY_UPDATED, "POLICY_MIGRATED_TO_CRUD",
                        policy.getName(), details);
            }
        }
        return migrated;
    }

    private String migrateExpressionToCrud(String expression) {
        Matcher matcher = AUTHORITY.matcher(expression);
        StringBuilder sb = new StringBuilder();
        while (matcher.find()) {
            String authority = SpelLiteral.unquote(matcher.group(1));
            // An authority no permission has is kept: it is not known what it stood for.
            String replacement = authority.startsWith("URL_") || authority.startsWith("METHOD_")
                    ? resolvePermissionToCrud(authority).map(SpelLiteral::hasAuthority).orElse(matcher.group())
                    : matcher.group();
            // A $ or \ of a name is text, not a group reference or an escape.
            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);
        return sb.toString();
    }

    private Optional<String> resolvePermissionToCrud(String permissionName) {
        return permissionRepository.findByName(permissionName)
                .map(perm -> {
                    ManagedResource resource = perm.getManagedResource();
                    if (resource != null && resource.getHttpMethod() != null) {
                        return switch (resource.getHttpMethod().name()) {
                            case "GET" -> "READ";
                            case "POST" -> "WRITE";
                            case "PUT", "PATCH" -> "UPDATE";
                            case "DELETE" -> "DELETE";
                            default -> "READ";
                        };
                    }
                    String upper = permissionName.toUpperCase(Locale.ROOT);
                    if (upper.contains("DELETE") || upper.contains("REMOVE")) {
                        return "DELETE";
                    }
                    if (upper.contains("CREATE") || upper.contains("SAVE")
                            || upper.contains("ADD") || upper.contains("POST")) {
                        return "WRITE";
                    }
                    if (upper.contains("UPDATE") || upper.contains("EDIT")
                            || upper.contains("MODIFY") || upper.contains("PUT")) {
                        return "UPDATE";
                    }
                    return "READ";
                });
    }

    private void auditBatchCreation(int created, int total, String allRoleNames) {
        try {
            String principal = "SYSTEM";
            var auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.getName() != null) {
                principal = auth.getName();
            }
            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(AuditEventCategory.POLICY_CREATED)
                    .principalName(principal)
                    .resourceIdentifier("batch-create")
                    .eventSource("IAM")
                    .action("BATCH_POLICY_CREATED")
                    .decision("SUCCESS")
                    .outcome("SUCCESS")
                    .details(Map.of(
                            "created", created,
                            "total", total,
                            "roles", allRoleNames,
                            "source", "MANUAL"))
                    .build());
        } catch (Exception ae) {
            log.error("Failed to audit batch policy creation", ae);
        }
    }

    /** Runs one item of a batch in a transaction of its own, when the service has the means; otherwise as it stands. */
    private <T> T inItsOwnTransaction(Supplier<T> work) {
        return itemTransactions != null ? itemTransactions.execute(status -> work.get()) : work.get();
    }

    /**
     * Ends the transaction of a method that answers a failure with a rollback. A callee that joined the transaction
     * and failed has marked it for rollback before the method caught what it threw, and a commit of such a
     * transaction ends in an exception the caller never expected; marked by the method itself, the transaction is rolled
     * back and the answer reaches the caller.
     */
    private static void rollBackWhatFailed() {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            try {
                TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
            } catch (NoTransactionException notManagedHere) {
                // The transaction is not one of a method of this service: whoever opened it ends it.
            }
        }
    }

    private String resourceIdentifierOrUnknown(BatchCreateRequest.BatchItem item) {
        return item.getResourceIdentifier() != null ? item.getResourceIdentifier() : "unknown";
    }

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }
}
