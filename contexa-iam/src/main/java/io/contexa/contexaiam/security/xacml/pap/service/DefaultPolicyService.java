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
package io.contexa.contexaiam.security.xacml.pap.service;

import java.util.Locale;
import java.util.Optional;
import io.contexa.contexacommon.security.UserAuthoritiesChangedEvent;
import io.contexa.contexaiam.admin.web.auth.service.AdminChangeAudit;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexaiam.common.event.dto.PolicyChangedEvent;
import io.contexa.contexaiam.common.event.service.IntegrationEventBus;
import io.contexa.contexaiam.domain.dto.ConditionDto;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.dto.RuleDto;
import io.contexa.contexaiam.domain.dto.TargetDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.AIPolicyValidator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictException;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyImpactAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicySimulator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyTargetCheck;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyValidationService;
import io.contexa.contexaiam.security.xacml.pap.analysis.UnprotectedTargetFinder;
import io.contexa.contexaiam.security.xacml.pap.dto.AIPolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyDeletionImpact;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyDeletionImpact.NamedPermission;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationTestCase;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionParsers;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.UnsafePolicyExpressionException;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import io.contexa.contexaiam.security.xacml.prp.PolicyRetrievalPoint;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import lombok.RequiredArgsConstructor;
import lombok.Setter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
@Transactional(transactionManager = "contexaTransactionManager")
public class DefaultPolicyService implements PolicyService, ApplicationEventPublisherAware {

    private final PolicyRepository policyRepository;
    private final PolicyRetrievalPoint policyRetrievalPoint;
    private final CustomDynamicAuthorizationManager authorizationManager;
    private final PolicyEnrichmentService policyEnrichmentService;
    private final IntegrationEventBus eventBus;
    private final PermissionRepository permissionRepository;
    private final ManagedResourceRepository managedResourceRepository;
    private final CentralAuditFacade centralAuditFacade;
    private final PolicyConflictAnalyzer policyConflictAnalyzer;
    private final PolicyValidationService policyValidationService;
    private final PolicyVersionService policyVersionService;
    private final PolicyImpactAnalyzer policyImpactAnalyzer;
    private final PolicySimulator policySimulator;
    private final MessageSource messageSource;
    private final AIPolicyValidator aiPolicyValidator;

    @Setter
    private PolicyReloadBroadcaster policyReloadBroadcaster;

    /** Tells which addresses a deletion leaves open to every signed-in user; without it the deletion names none. */
    @Setter
    private UnprotectedTargetFinder unprotectedTargetFinder;

    /** Tells the open sessions of permissions deleted with a policy; without it they learn of it at the next sign-in. */
    private ApplicationEventPublisher applicationEventPublisher;

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.applicationEventPublisher = applicationEventPublisher;
    }

    private static final Pattern AUTHORITY_PATTERN = Pattern.compile("hasAuthority\\(" + SpelLiteral.PATTERN + "\\)");

    /** The columns of a policy's name, description, target and rule description (ctxa_policy, ctxa_policy_target). */
    public static final int TEXT_MAX = 255;
    /** ctxa_policy_condition.condition_expression */
    public static final int CONDITION_MAX = PolicyExpressionParsers.CONDITION_MAX;
    /** ctxa_policy_version.change_reason */
    public static final int CHANGE_REASON_MAX = 1024;
    /** The audit action of a policy's approval, recorded under POLICY_UPDATED. */
    public static final String APPROVED = "APPROVED";
    /** The audit action of a policy's rejection, recorded under POLICY_UPDATED. */
    public static final String REJECTED = "REJECTED";

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<Policy> getAllPolicies() {
        return policyRepository.findAllWithDetails();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<Policy> searchPolicies(String keyword, Pageable pageable) {
        String pattern = (keyword != null && !keyword.isBlank()) ? "%" + keyword.toLowerCase(Locale.ROOT) + "%" : null;
        return policyRepository.searchByKeyword(pattern, pageable);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<Policy> searchPolicies(String keyword, Policy.ApprovalStatus approvalStatus, Boolean activeFilter, Pageable pageable) {
        String pattern = (keyword != null && !keyword.isBlank()) ? "%" + keyword.toLowerCase(Locale.ROOT) + "%" : null;
        return policyRepository.searchByFilters(pattern, approvalStatus, activeFilter, pageable);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Page<Policy> searchPolicies(String keyword, Policy.ApprovalStatus approvalStatus, Boolean activeFilter,
                                       Collection<Long> onlyIds, Pageable pageable) {
        String pattern = (keyword != null && !keyword.isBlank()) ? "%" + keyword.toLowerCase(Locale.ROOT) + "%" : null;
        return policyRepository.searchByFiltersAmong(pattern, approvalStatus, activeFilter, onlyIds, pageable);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Policy findById(Long id) {
        return policyRepository.findByIdWithDetails(id)
                .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.not.found", id)));
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<Policy> findPolicy(Long id) {
        return id == null ? Optional.empty() : policyRepository.findByIdWithDetails(id);
    }

    @Override
    public Policy createPolicy(PolicyDto policyDto) {
        validateInput(policyDto);
        Policy policy = convertDtoToEntity(policyDto);
        validateConflicts(policy);
        policyEnrichmentService.enrichPolicyWithFriendlyDescription(policy);
        Policy savedPolicy = policyRepository.save(policy);
        connectResources(savedPolicy);

        policyVersionService.createVersion(savedPolicy,
                PolicyVersion.ChangeType.CREATED, policyDto.getChangeReason());

        publishPolicyChangedEvent(savedPolicy);
        auditPolicyChange(AuditEventCategory.POLICY_CREATED, savedPolicy);

        reloadAuthorizationSystem();
        return savedPolicy;
    }

    @Override
    public void updatePolicy(PolicyDto policyDto) {
        Policy existingPolicy = findById(policyDto.getId());
        requireEffectAndTarget(policyDto);
        checkFormValues(policyDto);
        validateConditionExpressions(policyDto);
        refuseEditOfAnOlderState(existingPolicy, policyDto.getUpdatedAt());
        refuseSeedChange(policyDto.getId(), policyDto);
        policyVersionService.createVersion(existingPolicy,
                PolicyVersion.ChangeType.UPDATED, policyDto.getChangeReason());

        Set<TargetKey> targetedBefore = targetKeys(existingPolicy);
        updateEntityFromDto(existingPolicy, policyDto);
        existingPolicy.setUpdatedAt(LocalDateTime.now());
        validateConflicts(existingPolicy);
        policyEnrichmentService.enrichPolicyWithFriendlyDescription(existingPolicy);
        Policy updatedPolicy = policyRepository.save(existingPolicy);
        targetedBefore.removeAll(targetKeys(existingPolicy));
        releaseResources(targetedBefore, policyDto.getId());
        connectResources(updatedPolicy);

        publishPolicyChangedEvent(updatedPolicy);
        auditPolicyChange(AuditEventCategory.POLICY_UPDATED, updatedPolicy);

        reloadAuthorizationSystem();
    }

    @Override
    public void deleteAutomaticPolicy(Long id, String changeReason) {
        Policy policy = policyRepository.findByIdWithDetails(id)
                .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.not.found", id)));
        refuseSeedRemoval(policy);
        Set<TargetKey> targeted = targetKeys(policy);

        auditPolicyDeletion(policy, changeReason);
        policyVersionService.deleteByPolicyId(id);
        policyRepository.deleteById(id);
        releaseResources(targeted, id);

        eventBus.publish(new PolicyChangedEvent(id, new HashSet<>()));
        reloadAuthorizationSystem();
    }

    /**
     * A resource that the policy no longer targets and no other policy targets is no longer connected to a
     * policy; its permission and the link to it stay, so it goes back to PERMISSION_CREATED.
     */
    private void releaseResources(Set<TargetKey> released, Long policyId) {
        for (TargetKey target : released) {
            if (policyRepository.countOtherPoliciesForTarget(target.type(), target.identifier(), policyId) > 0) {
                continue;
            }
            managedResourceRepository.findByResourceIdentifier(target.identifier())
                    .filter(resource -> resource.getStatus() == ManagedResource.Status.POLICY_CONNECTED)
                    .filter(resource -> resource.getResourceType() != null
                            && resource.getResourceType().name().equals(target.type()))
                    .ifPresent(resource -> {
                        resource.setStatus(ManagedResource.Status.PERMISSION_CREATED);
                        managedResourceRepository.save(resource);
                        log.info("Resource no policy targets any more is back to PERMISSION_CREATED. resource={}",
                                resource.getResourceIdentifier());
                    });
        }
    }

    /** The defined resources the policy targets are connected to a policy, however the policy was made. */
    private void connectResources(Policy policy) {
        for (TargetKey target : targetKeys(policy)) {
            managedResourceRepository.findByResourceIdentifier(target.identifier())
                    .filter(resource -> resource.getStatus() == ManagedResource.Status.PERMISSION_CREATED)
                    .filter(resource -> resource.getResourceType() != null
                            && resource.getResourceType().name().equals(target.type()))
                    .ifPresent(resource -> {
                        resource.setStatus(ManagedResource.Status.POLICY_CONNECTED);
                        managedResourceRepository.save(resource);
                    });
        }
    }

    private static Set<TargetKey> targetKeys(Policy policy) {
        Set<TargetKey> keys = new HashSet<>();
        for (PolicyTarget target : policy.getTargets()) {
            keys.add(new TargetKey(target.getTargetType(), target.getTargetIdentifier()));
        }
        return keys;
    }

    private record TargetKey(String type, String identifier) {
    }

    private void publishPolicyChangedEvent(Policy policy) {
        Set<String> permissionNames = new HashSet<>();
        policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .map(PolicyCondition::getExpression)
                .forEach(spel -> {
                    Matcher matcher = AUTHORITY_PATTERN.matcher(spel);
                    while (matcher.find()) {
                        permissionNames.add(SpelLiteral.unquote(matcher.group(1)));
                    }
                });

        if (!permissionNames.isEmpty()) {
            Set<Long> permissionIds = permissionRepository.findAllByNameIn(permissionNames).stream()
                    .map(Permission::getId)
                    .collect(Collectors.toSet());
            eventBus.publish(new PolicyChangedEvent(policy.getId(), permissionIds));
        }
    }

    @Override
    public void synchronizePolicyForPermission(Permission permission) {
        ManagedResource resource = permission.getManagedResource();
        if (resource == null) {
            log.error("Permission '{}' has no linked resource. Cannot sync policy.", permission.getName());
            return;
        }

        String policyName = "AUTO_POLICY_FOR_PERM_" + permission.getName();
        String expression = SpelLiteral.hasPermissionAuthority(permission.getName());

        PolicyDto policyDto = PolicyDto.builder()
                .name(policyName)
                // The permission name, not its friendly name, which may be in another language than the sentence.
                .description(String.format("Auto-generated policy for permission '%s'", permission.getName()))
                .effect(Policy.Effect.ALLOW)
                .priority(500) 
                .targets(List.of(TargetDto.builder()
                        .targetType(resource.getResourceType().name())
                        .targetIdentifier(resource.getResourceIdentifier())
                        .httpMethod(resource.getHttpMethod() != null ? resource.getHttpMethod().name() : "ANY")
                        .build()))
                .rules(List.of(new RuleDto(
                        "Auto-generated rule for " + permission.getName(),
                        List.of(new ConditionDto(expression, PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE))
                )))
                .build();

        policyRepository.findByName(policyName).ifPresent(p -> policyDto.setId(p.getId()));

        try {
            if (policyDto.getId() != null) {
                this.updatePolicy(policyDto);
            } else {
                this.createPolicy(policyDto);
            }
        } catch (PolicyConflictException e) {
            log.error("Auto-policy sync blocked by conflict for permission '{}': {}",
                    permission.getName(), e.getMessage());
            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(AuditEventCategory.POLICY_CREATED)
                    .principalName("SYSTEM")
                    .resourceIdentifier(policyName)
                    .eventSource("IAM")
                    .action("AUTO_POLICY_SYNC_BLOCKED")
                    .decision("BLOCKED")
                    .outcome("CONFLICT")
                    .reason(e.getMessage())
                    .build());
        }
    }

    @Override
    public void deletePolicy(Long id) {
        deletePolicy(id, null);
    }

    @Override
    public void deletePolicy(Long id, String changeReason) {
        Policy policy = policyRepository.findByIdWithDetails(id)
                .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.not.found", id)));
        refuseSeedRemoval(policy);

        // Cleanup: revert resources and delete auto-created permissions
        cleanupResourcesForPolicy(policy, id);

        // Audit before delete: the versions go with the policy, so the reason is kept nowhere else
        auditPolicyDeletion(policy, changeReason);

        // Delete policy versions
        policyVersionService.deleteByPolicyId(id);

        // Delete policy (cascade: targets, rules, conditions)
        policyRepository.deleteById(id);

        eventBus.publish(new PolicyChangedEvent(id, new HashSet<>()));
        reloadAuthorizationSystem();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public PolicyDeletionImpact deletionImpact(Long id) {
        Policy policy = findById(id);
        Cleanup cleanup = cleanupOf(policy, id);
        return new PolicyDeletionImpact(policy.getName(), namesOf(cleanup.permissionsToDelete()),
                namesOf(cleanup.permissionsToKeep()), cleanup.permissionsNamed(), unprotectedTargetFinder == null ? List.of()
                : unprotectedTargetFinder.leftWithoutPolicy(policy.getTargets(), Set.of(id)));
    }

    private static List<String> namesOf(List<Permission> permissions) {
        return permissions.stream().map(Permission::getName).sorted().toList();
    }

    /** What the deletion of a policy does to the resources no other policy targets, and to their permissions. */
    private record Cleanup(List<Permission> permissionsToDelete, List<Permission> permissionsToKeep,
                           List<NamedPermission> permissionsNamed, List<ManagedResource> resourcesToReset, List<ManagedResource> resourcesToRelease) {
    }

    /**
     * A permission made for a resource goes with the last policy of the resource, out of the roles that hold it too. One
     * that a role was given to an account or a group with stays: the database does not let it go, and the grant is
     * the administrator's to take back. One that another policy names stays too: without it nobody would meet the condition
     * of that policy any more. Its resource keeps it and is defined, without a policy.
     */
    private Cleanup cleanupOf(Policy policy, Long policyId) {
        List<Permission> permsToDelete = new ArrayList<>();
        List<Permission> permsToKeep = new ArrayList<>();
        List<NamedPermission> permsNamed = new ArrayList<>();
        List<ManagedResource> resourcesToReset = new ArrayList<>();
        List<ManagedResource> resourcesToRelease = new ArrayList<>();
        for (ManagedResource resource : resourcesLeftWithout(policy, policyId)) {
            Permission perm = resource.getPermission();
            if (perm == null) {
                resourcesToReset.add(resource);
            } else if (!perm.isAutoCreated()) {
                resourcesToRelease.add(resource);
            } else if (permissionRepository.countGroupAssignments(perm.getId()) > 0
                    || permissionRepository.countAccountAssignments(perm.getId()) > 0) {
                permsToKeep.add(perm);
                resourcesToRelease.add(resource);
            } else {
                List<String> naming = otherPoliciesNaming(perm, policyId);
                if (naming.isEmpty()) {
                    permsToDelete.add(perm);
                    resourcesToReset.add(resource);
                } else {
                    permsNamed.add(new NamedPermission(perm.getName(), naming));
                    resourcesToRelease.add(resource);
                }
            }
        }
        return new Cleanup(permsToDelete, permsToKeep, permsNamed, resourcesToReset, resourcesToRelease);
    }

    /** The names of the policies other than this one, active or not, with a condition that names the permission. */
    private List<String> otherPoliciesNaming(Permission permission, Long policyId) {
        return policyRepository.findPoliciesReferencing(
                        List.of(PermissionAuthority.authorityOf(permission.getName()), permission.getName())).stream()
                .filter(other -> !Objects.equals(other.getId(), policyId))
                .map(Policy::getName)
                .toList();
    }

    /** The managed resources of the policy's targets and conditions that no other policy targets. */
    private List<ManagedResource> resourcesLeftWithout(Policy policy, Long policyId) {
        List<ManagedResource> resources = new ArrayList<>();

        // Collect from policy targets
        policy.getTargets().stream()
                .map(PolicyTarget::getTargetIdentifier)
                .distinct()
                .forEach(identifier -> managedResourceRepository.findByResourceIdentifier(identifier).ifPresent(resource -> {
                    long otherCount = policyRepository.countOtherPoliciesForTarget(
                            resource.getResourceType().name(), resource.getResourceIdentifier(), policyId);
                    // An excluded resource was taken out of management by an administrator and stays out of it.
                    if (otherCount == 0 && resource.getStatus() != ManagedResource.Status.EXCLUDED) {
                        resources.add(resource);
                    }
                }));

        // Collect from condition expressions
        Set<String> permNames = new HashSet<>();
        policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .map(PolicyCondition::getExpression)
                .forEach(spel -> {
                    Matcher matcher = AUTHORITY_PATTERN.matcher(spel);
                    while (matcher.find()) permNames.add(SpelLiteral.unquote(matcher.group(1)));
                });
        if (!permNames.isEmpty()) {
            permissionRepository.findAllByNameIn(permNames).forEach(perm -> {
                ManagedResource resource = perm.getManagedResource();
                if (resource != null && resource.getStatus() == ManagedResource.Status.POLICY_CONNECTED
                        && !resources.contains(resource)) {
                    long otherCount = policyRepository.countOtherPoliciesForTarget(
                            resource.getResourceType().name(), resource.getResourceIdentifier(), policyId);
                    if (otherCount == 0) {
                        resources.add(resource);
                    }
                }
            });
        }
        return resources;
    }

    private void cleanupResourcesForPolicy(Policy policy, Long policyId) {
        Cleanup cleanup = cleanupOf(policy, policyId);
        List<Permission> permsToDelete = cleanup.permissionsToDelete();
        List<ManagedResource> resourcesToReset = cleanup.resourcesToReset();

        // Step 1: Unlink permissions from resources
        if (!permsToDelete.isEmpty()) {
            List<Long> permIds = permsToDelete.stream().map(Permission::getId).toList();
            for (Permission perm : permsToDelete) {
                perm.setManagedResource(null);
            }
            permissionRepository.saveAll(permsToDelete);
            permissionRepository.flush();
            // Step 2: JPQL delete (bypasses Hibernate cascade re-insert)
            permissionRepository.deleteAllByIds(permIds);
            permissionRepository.flush();
            for (int i = 0; i < permsToDelete.size(); i++) {
                auditPermissionDeletedWith(policy, permsToDelete.get(i), permIds.get(i));
            }
            if (applicationEventPublisher != null) {
                applicationEventPublisher.publishEvent(new UserAuthoritiesChangedEvent());
            }
        }

        // Step 3: Reset resource status
        for (ManagedResource resource : resourcesToReset) {
            resource.setPermission(null);
            resource.setStatus(ManagedResource.Status.NEEDS_DEFINITION);
        }
        if (!resourcesToReset.isEmpty()) {
            managedResourceRepository.saveAll(resourcesToReset);
        }

        // Step 4: A resource whose permission stays is defined, without a policy
        for (ManagedResource resource : cleanup.resourcesToRelease()) {
            resource.setStatus(ManagedResource.Status.PERMISSION_CREATED);
            managedResourceRepository.save(resource);
        }
    }

    /** A permission deleted with a policy is recorded as the permission screen records a deletion. */
    private void auditPermissionDeletedWith(Policy policy, Permission permission, Long permissionId) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("permissionId", permissionId);
        details.put("permissionName", permission.getName());
        details.put("reason", "DELETED_WITH_POLICY");
        details.put("policyId", policy.getId());
        details.put("policyName", policy.getName());
        AdminChangeAudit.of(centralAuditFacade).record(AuditEventCategory.PERMISSION_DELETED,
                AuditEventCategory.PERMISSION_DELETED.name(), permission.getName(), details);
    }

    @Override
    public void approvePolicy(Long id, String approver) {
        Policy policy = findById(id);
        if (policy.getApprovalStatus() == Policy.ApprovalStatus.APPROVED) {
            throw new IllegalStateException(i18n("msg.policy.already.approved"));
        }
        validateConditionExpressions(policy);

        if (policy.isAIGenerated()) {
            AIPolicyValidationReport validationReport = aiPolicyValidator.validate(policy);
            if (!validationReport.canApprove()) {
                throw new IllegalStateException(
                        i18n("msg.policy.ai.validation.failed", validationReport.blockedReason()));
            }
        }

        policy.approve(approver);
        policyRepository.save(policy);
        // An approval is a change of the policy, recorded as what it was
        auditPolicyChange(AuditEventCategory.POLICY_UPDATED, policy, APPROVED);
        reloadAuthorizationSystem();
    }

    @Override
    public void rejectPolicy(Long id, String rejector) {
        Policy policy = findById(id);
        refuseSeedRemoval(policy);
        if (policy.getApprovalStatus() == Policy.ApprovalStatus.REJECTED) {
            throw new IllegalStateException(i18n("msg.policy.already.rejected"));
        }
        policy.reject(rejector);
        policyRepository.save(policy);
        // A rejection is a change of the policy, recorded as what it was
        auditPolicyChange(AuditEventCategory.POLICY_UPDATED, policy, REJECTED);
        reloadAuthorizationSystem();
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<PolicyConflictDto> detectConflicts(PolicyDto policyDto) {
        Policy policy = convertDtoToEntity(policyDto);
        if (policyDto.getId() != null) {
            policy.setId(policyDto.getId());
        }
        return policyConflictAnalyzer.analyze(policy);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<PolicyVersion> getVersions(Long policyId) {
        return policyVersionService.getVersions(policyId);
    }

    @Override
    public Policy rollbackPolicy(Long policyId, int versionNumber, String reason) {
        PolicyVersion version = policyVersionService.getVersion(policyId, versionNumber)
                .orElseThrow(() -> new IllegalArgumentException(
                        i18n("msg.policy.version.not.found", versionNumber, policyId)));

        PolicyDto snapshotDto = policyVersionService.deserializeSnapshot(version)
                .orElseThrow(() -> new IllegalStateException(
                        i18n("msg.policy.version.deserialize.failed", versionNumber)));
        validateConditionExpressions(snapshotDto);
        checkTargets(snapshotDto);
        refuseSeedChange(policyId, snapshotDto);

        String rollbackReason = i18n("msg.policy.version.rollback.reason",
                versionNumber, reason != null ? ": " + reason : "");
        if (reason != null && rollbackReason.length() > CHANGE_REASON_MAX) {
            // The reason typed, refused by the room the version's text leaves it in the column.
            ConsoleInput.unchanged(messageSource, "policy.field.change.reason", reason,
                    CHANGE_REASON_MAX - (rollbackReason.length() - reason.length()));
        }

        Policy existingPolicy = findById(policyId);
        // The state the rollback replaces is kept as a version of its own, so that the rollback can be undone.
        policyVersionService.createVersion(existingPolicy, PolicyVersion.ChangeType.UPDATED,
                i18n("msg.policy.version.before.rollback", versionNumber));
        Set<TargetKey> targetedBefore = targetKeys(existingPolicy);
        updateEntityFromDto(existingPolicy, snapshotDto);
        existingPolicy.setUpdatedAt(LocalDateTime.now());
        validateConflicts(existingPolicy);
        policyEnrichmentService.enrichPolicyWithFriendlyDescription(existingPolicy);
        Policy savedPolicy = policyRepository.save(existingPolicy);
        targetedBefore.removeAll(targetKeys(existingPolicy));
        releaseResources(targetedBefore, policyId);
        connectResources(savedPolicy);

        policyVersionService.createVersion(savedPolicy,
                PolicyVersion.ChangeType.ROLLBACK, rollbackReason);

        publishPolicyChangedEvent(savedPolicy);
        auditPolicyChange(AuditEventCategory.POLICY_UPDATED, savedPolicy);
        reloadAuthorizationSystem();

        return savedPolicy;
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public PolicyValidationReport validateBeforeCreate(PolicyDto policyDto) {
        Policy policy = convertDtoToEntity(policyDto);
        if (policyDto.getId() != null) {
            policy.setId(policyDto.getId());
        }
        return policyValidationService.validate(policy);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public PolicyImpactReport analyzeImpact(PolicyDto policyDto) {
        Policy policy = convertDtoToEntity(policyDto);
        if (policyDto.getId() != null) {
            policy.setId(policyDto.getId());
        }
        return policyImpactAnalyzer.analyze(policy);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public AIPolicyValidationReport validateAIPolicy(Long policyId) {
        Policy policy = findById(policyId);
        return aiPolicyValidator.validate(policy);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public SimulationReport simulate(PolicyDto candidatePolicy, List<SimulationTestCase> testCases) {
        Policy candidate = null;
        if (candidatePolicy != null) {
            candidate = convertDtoToEntity(candidatePolicy);
            if (candidatePolicy.getId() != null) {
                candidate.setId(candidatePolicy.getId());
            }
        }
        return policySimulator.simulate(candidate, testCases);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<String> refusalOf(PolicyDto policyDto) {
        try {
            validateInput(policyDto);
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.of(e.getMessage());
        }
    }

    private void validateInput(PolicyDto dto) {
        if (dto.getName() == null || dto.getName().isBlank()) {
            throw new IllegalArgumentException(i18n("msg.policy.validation.name.required"));
        }
        requireEffectAndTarget(dto);
        checkFormValues(dto);
        validateConditionExpressions(dto);
    }

    /** A policy without a target is never evaluated: what it guarded would fall to the default decision. */
    private void requireEffectAndTarget(PolicyDto dto) {
        if (dto.getEffect() == null) {
            throw new IllegalArgumentException(i18n("msg.policy.validation.effect.required"));
        }
        if (dto.getTargets() == null || dto.getTargets().isEmpty()) {
            throw new IllegalArgumentException(i18n("msg.policy.validation.target.required"));
        }
    }

    /**
     * The values of a policy form against the columns they are kept in, refused with the field and its limit
     * instead of the database's constraint. Names, descriptions and targets are kept without the blanks around them.
     */
    private void checkFormValues(PolicyDto dto) {
        dto.setName(ConsoleInput.required(messageSource, "policy.field.name", dto.getName(), TEXT_MAX));
        dto.setDescription(ConsoleInput.optional(messageSource, "policy.field.description", dto.getDescription(),
                TEXT_MAX));
        dto.setChangeReason(ConsoleInput.optional(messageSource, "policy.field.change.reason", dto.getChangeReason(),
                CHANGE_REASON_MAX));
        if (dto.getTargets() != null) {
            for (TargetDto target : dto.getTargets()) {
                if (target != null) {
                    target.setTargetIdentifier(ConsoleInput.required(messageSource, "policy.field.target.identifier",
                            target.getTargetIdentifier(), TEXT_MAX));
                }
            }
        }
        checkTargets(dto);
        if (dto.getRules() == null) {
            return;
        }
        for (RuleDto rule : dto.getRules()) {
            if (rule == null) {
                continue;
            }
            rule.setDescription(ConsoleInput.optional(messageSource, "policy.field.rule.description",
                    rule.getDescription(), TEXT_MAX));
            if (rule.getConditions() != null) {
                for (ConditionDto condition : rule.getConditions()) {
                    if (condition != null) {
                        ConsoleInput.unchanged(messageSource, "policy.field.condition", condition.getExpression(),
                                CONDITION_MAX);
                    }
                }
            }
        }
    }

    /** A target the enforcement point could not compile, or could never match, is refused before it is saved. */
    private void checkTargets(PolicyDto dto) {
        if (dto.getTargets() == null) {
            return;
        }
        for (TargetDto target : dto.getTargets()) {
            if (target != null) {
                PolicyTargetCheck.require(messageSource, target.getTargetType(), target.getTargetIdentifier(),
                        target.getHttpMethod());
            }
        }
    }

    /** The HTTP method a target keeps, null for every method. */
    private static String httpMethodOf(TargetDto target) {
        String method = PolicyTargetCheck.httpMethod(target.getHttpMethod());
        return "ALL".equals(method) ? null : method;
    }

    private void validateConditionExpressions(PolicyDto dto) {
        if (dto.getRules() == null) {
            return;
        }
        for (RuleDto rule : dto.getRules()) {
            if (rule == null || rule.getConditions() == null) {
                continue;
            }
            for (ConditionDto condition : rule.getConditions()) {
                if (condition != null) {
                    validateConditionExpression(condition.getExpression());
                }
            }
        }
    }

    private void validateConditionExpressions(Policy policy) {
        policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .forEach(condition -> validateConditionExpression(condition.getExpression()));
    }

    private void validateConditionExpression(String expression) {
        try {
            PolicyExpressionValidator.validateNew(expression);
        } catch (UnsafePolicyExpressionException e) {
            throw new IllegalArgumentException(i18n(e.getMessageKey(), e.getReason()), e);
        }
    }

    /** The seed policy that opens the sign-in page and the one that keeps the admin area stay in force. */
    private void refuseSeedRemoval(Policy policy) {
        SeedPolicyGuard.refuseRemoval(policy.getId()).ifPresent(key -> {
            log.warn("Removal of seed policy refused. policyId={}, name={}", policy.getId(), policy.getName());
            throw new IllegalStateException(i18n(key, policy.getId(), policy.getName()));
        });
    }

    /**
     * An edit of the policy as it was before another administrator saved it is refused instead of undoing that save. The
     * form says which state it was opened with by the time of the last change, or of the creation when there was none; a
     * caller that says nothing is taken as before. Two readings of one time may differ by the rounding of the database,
     * which keeps microseconds.
     */
    private static void refuseEditOfAnOlderState(Policy policy, LocalDateTime opened) {
        LocalDateTime current = policy.getUpdatedAt() != null ? policy.getUpdatedAt() : policy.getCreatedAt();
        if (opened == null || current == null
                || Duration.between(opened, current).abs().compareTo(Duration.of(1, ChronoUnit.MICROS)) < 0) {
            return;
        }
        throw new OptimisticLockingFailureException("Policy " + policy.getId() + " was changed at " + current
                + ", after the edit was opened (" + opened + ")");
    }

    /** An edit that would widen what a seed policy lets through, or close the sign-in page, is refused. */
    private void refuseSeedChange(Long policyId, PolicyDto dto) {
        Optional<String> refusal = SeedPolicyGuard.refuseChange(policyId, dto)
                .or(() -> SeedPolicyGuard.refusePriority(policyId, dto.getPriority(), policyRepository::findById));
        refusal.ifPresent(key -> {
            log.warn("Edit of seed policy refused. policyId={}", policyId);
            throw new IllegalStateException(i18n(key, policyId));
        });
    }

    private void validateConflicts(Policy policy) {
        List<PolicyConflictDto> conflicts = policyConflictAnalyzer.analyze(policy);
        List<PolicyConflictDto> blockingConflicts = conflicts.stream()
                .filter(c -> c.severity() == PolicyConflictDto.Severity.CRITICAL
                        || c.severity() == PolicyConflictDto.Severity.HIGH)
                .toList();
        if (!blockingConflicts.isEmpty()) {
            String details = blockingConflicts.stream()
                    .map(c -> String.format("[%s/%s] %s", c.severity(), c.existingPolicyName(), c.conflictDescription()))
                    .collect(Collectors.joining("; "));
            throw new PolicyConflictException(
                    i18n("msg.policy.validation.conflicts.detected", details), conflicts);
        }
    }

    private String i18n(String code, Object... args) {
        return messageSource.getMessage(code, args, LocaleContextHolder.getLocale());
    }

    private void auditPolicyChange(AuditEventCategory category, Policy policy) {
        auditPolicyChange(category, policy, category.name());
    }

    /** The deletion of the policy in the audit log, with the reason given for it. */
    private void auditPolicyDeletion(Policy policy, String reason) {
        auditPolicyChange(AuditEventCategory.POLICY_DELETED, policy, AuditEventCategory.POLICY_DELETED.name(),
                reason == null || reason.isBlank() ? null : reason.trim());
    }

    /** A change of the policy in the audit log, its action the change made (an approval, a rejection, the category). */
    private void auditPolicyChange(AuditEventCategory category, Policy policy, String action) {
        auditPolicyChange(category, policy, action, null);
    }

    private void auditPolicyChange(AuditEventCategory category, Policy policy, String action, String reason) {
        try {
            String principal = "SYSTEM";
            var auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.getName() != null) principal = auth.getName();

            Map<String, Object> details = new LinkedHashMap<>();
            details.put("policyId", policy.getId() != null ? policy.getId() : 0L);
            details.put("policyName", policy.getName() != null ? policy.getName() : "");
            details.put("effect", policy.getEffect() != null ? policy.getEffect().name() : "");
            details.put("source", policy.getSource() != null ? policy.getSource().name() : "");
            if (reason != null) {
                details.put("reason", reason);
            }
            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(category)
                    .principalName(principal)
                    .resourceIdentifier(policy.getName() != null ? policy.getName() : "")
                    .eventSource("IAM")
                    .action(action)
                    .decision("SUCCESS")
                    .outcome("SUCCESS")
                    .reason(reason)
                    .details(details)
                    .build());
        } catch (Exception e) {
            log.error("Failed to audit policy change: {}", policy.getName(), e);
        }
    }

    /** Reloads the policies of this node and of the others once the change has committed. */
    private void reloadAuthorizationSystem() {
        PolicyReloadAfterCommit.schedule(() -> {
            policyRetrievalPoint.clearUrlPoliciesCache();
            policyRetrievalPoint.clearMethodPoliciesCache();
            authorizationManager.reload();
            if (policyReloadBroadcaster != null) {
                policyReloadBroadcaster.broadcastReload();
            }
        });
    }

    private Policy convertDtoToEntity(PolicyDto dto) {
        // The rule of the business rule path: an AI-written policy waits for an administrator's approval, any
        // other policy (manual, imported, kept in sync with a permission) takes effect without one. The source given
        // is kept; a policy that names none is a manual one.
        Policy.PolicySource source = dto.getSource() != null ? dto.getSource() : Policy.PolicySource.MANUAL;
        Policy policy = Policy.builder()
                .name(dto.getName())
                .description(dto.getDescription())
                .effect(dto.getEffect())
                .priority(dto.getPriority())
                .source(source)
                .approvalStatus(source == Policy.PolicySource.AI_GENERATED || source == Policy.PolicySource.AI_EVOLVED
                        ? Policy.ApprovalStatus.PENDING : Policy.ApprovalStatus.NOT_REQUIRED)
                .isActive(true)
                .build();

        if (dto.getTargets() != null) {
            Set<PolicyTarget> targets = dto.getTargets().stream().map(targetDto ->
                    PolicyTarget.builder()
                            .policy(policy)
                            .targetType(targetDto.getTargetType())
                            .targetIdentifier(targetDto.getTargetIdentifier())
                            .httpMethod(httpMethodOf(targetDto))
                            .targetOrder(targetDto.getTargetOrder())
                            .sourceType(targetDto.getSourceType() != null ? targetDto.getSourceType() : "RESOURCE")
                            .build()
            ).collect(Collectors.toSet());
            policy.setTargets(targets);
        }

        if (dto.getRules() != null) {
            Set<PolicyRule> policyRules = dto.getRules().stream().map(ruleDto -> {
                PolicyRule rule = PolicyRule.builder().policy(policy).description(ruleDto.getDescription()).build();

                Set<PolicyCondition> conditions = ruleDto.getConditions().stream()
                        .map(condDto -> PolicyCondition.builder()
                                .rule(rule)
                                .expression(condDto.getExpression())
                                .authorizationPhase(condDto.getAuthorizationPhase()) 
                                .build())
                        .collect(Collectors.toSet());

                rule.setConditions(conditions);
                return rule;
            }).collect(Collectors.toSet());
            policy.setRules(policyRules);
        }

        return policy;
    }

    private void updateEntityFromDto(Policy policy, PolicyDto dto) {
        policy.setName(dto.getName());
        policy.setDescription(dto.getDescription());
        policy.setEffect(dto.getEffect());
        policy.setPriority(dto.getPriority());

        policy.getTargets().clear();
        policy.getRules().clear();

        if (dto.getTargets() != null) {
            dto.getTargets().forEach(targetDto -> {
                policy.getTargets().add(PolicyTarget.builder()
                        .policy(policy)
                        .targetType(targetDto.getTargetType())
                        .targetIdentifier(targetDto.getTargetIdentifier())
                        .httpMethod(httpMethodOf(targetDto))
                        .targetOrder(targetDto.getTargetOrder())
                        .sourceType(targetDto.getSourceType() != null ? targetDto.getSourceType() : "RESOURCE")
                        .build());
            });
        }

        if (dto.getRules() != null) {
            dto.getRules().forEach(ruleDto -> {
                PolicyRule rule = PolicyRule.builder()
                        .policy(policy)
                        .description(ruleDto.getDescription())
                        .build();

                Set<PolicyCondition> conditions = ruleDto.getConditions().stream()
                        .map(condition -> PolicyCondition.builder().rule(rule).expression(condition.getExpression()).authorizationPhase(condition.getAuthorizationPhase()).build())
                        .collect(Collectors.toSet());

                rule.setConditions(conditions);
                policy.getRules().add(rule);
            });
        }
    }
}
