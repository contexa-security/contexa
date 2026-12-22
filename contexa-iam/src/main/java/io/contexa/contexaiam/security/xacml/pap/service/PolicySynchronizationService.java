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

import java.util.Objects;

import io.contexa.contexaiam.common.event.dto.RolePermissionsChangedEvent;
import io.contexa.contexaiam.domain.dto.ConditionDto;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.dto.RuleDto;
import io.contexa.contexaiam.domain.dto.TargetDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictException;
import io.contexa.contexaiam.security.xacml.pap.analysis.UnprotectedTargetFinder;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.lang.Nullable;
import org.springframework.scheduling.annotation.Async;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.transaction.interceptor.TransactionAspectSupport;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.util.StringUtils;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Slf4j
@RequiredArgsConstructor
public class PolicySynchronizationService {

    private final PolicyRepository policyRepository;
    private final RoleRepository roleRepository;
    private final PolicyService policyService;
    /** The resources whose state follows the automatic policies; without it their state is left as it is. */
    @Nullable
    private ManagedResourceRepository managedResourceRepository;

    /** Tells what a smaller automatic policy leaves without one; without it nothing is told. */
    @Nullable
    private UnprotectedTargetFinder unprotectedTargetFinder;

    public void setUnprotectedTargetFinder(@Nullable UnprotectedTargetFinder unprotectedTargetFinder) {
        this.unprotectedTargetFinder = unprotectedTargetFinder;
    }

    /** Records an automatic policy that was not written, and why; without it that is only logged. */
    @Nullable
    private CentralAuditFacade centralAuditFacade;

    public void setCentralAuditFacade(@Nullable CentralAuditFacade centralAuditFacade) {
        this.centralAuditFacade = centralAuditFacade;
    }

    public void setManagedResourceRepository(@Nullable ManagedResourceRepository managedResourceRepository) {
        this.managedResourceRepository = managedResourceRepository;
    }

    /**
     * Earlier versions left an automatic policy with no target when its role kept no permission that guards a resource:
     * active, with a condition that is always false. It says nothing and is deleted once at the start; the role,
     * its permissions and their resources stay.
     */
    @EventListener(ApplicationReadyEvent.class)
    @Transactional(transactionManager = "contexaTransactionManager")
    public void removeAutomaticPoliciesWithoutTargets() {
        for (Policy policy : policyRepository.findAllWithDetails()) {
            if (policy.getName() != null && policy.getName().startsWith(AUTO_POLICY_PREFIX)
                    && (policy.getTargets() == null || policy.getTargets().isEmpty())) {
                log.info("An automatic policy with no target is deleted. policyId={}, name={}", policy.getId(),
                        policy.getName());
                policyService.deleteAutomaticPolicy(policy.getId(),
                        "Auto-cleanup: automatic policy without a target - " + policy.getName());
            }
        }
    }

    private static final String AUTO_POLICY_PREFIX = "AUTO_POLICY_FOR_";
    /** The audit action of an automatic policy that was not written, as for the automatic policy of a permission. */
    static final String SYNC_BLOCKED = "AUTO_POLICY_SYNC_BLOCKED";

    /** Whether the name is one of an automatic policy. */
    public static boolean isAutomatic(String policyName) {
        return policyName != null && policyName.startsWith(AUTO_POLICY_PREFIX);
    }

    /**
     * Runs once the transaction that changed the role has committed: run earlier, on another thread, it would not see
     * a new role at all ("Role not found") and would read the old permissions of a changed one. A rolled-back change
     * makes no policy. Its own work runs in a transaction of its own. Whatever keeps the policy from being written is
     * recorded with its reason: the thread this runs on has nobody to tell.
     */
    @Async("contexaTaskExecutor")
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
    @Transactional(transactionManager = "contexaTransactionManager", propagation = Propagation.REQUIRES_NEW)
    public void handleRolePermissionsChange(RolePermissionsChangedEvent event) {

        String roleName = String.valueOf(event.getRoleId());
        try {
            Role role = roleRepository.findByIdWithPermissionsAndResources(event.getRoleId())
                    .orElseThrow(() -> new IllegalArgumentException(
                            "Role not found for synchronization: " + event.getRoleId()));
            roleName = role.getRoleName();
            synchronizePolicyForRole(role, event.getPreviousRoleName());
            // What the database refuses is met here, where it is recorded, and not at the commit.
            policyRepository.flush();
        } catch (PolicyConflictException e) {
            log.error("The automatic policy of role '{}' was not written, it conflicts with a policy: {}",
                    roleName, e.getMessage());
            notWritten(roleName, "CONFLICT", e);
        } catch (RuntimeException e) {
            log.error("The automatic policy of role '{}' was not written", roleName, e);
            notWritten(roleName, "FAILED", e);
        }
    }

    /** Nothing of the synchronization is kept; the change of the role itself has committed before. */
    private void notWritten(String roleName, String outcome, RuntimeException failure) {
        if (TransactionSynchronizationManager.isActualTransactionActive()) {
            TransactionAspectSupport.currentTransactionStatus().setRollbackOnly();
        }
        if (centralAuditFacade == null) {
            return;
        }
        centralAuditFacade.recordAsync(AuditRecord.builder()
                .eventCategory(AuditEventCategory.POLICY_CREATED)
                .principalName("SYSTEM")
                .resourceIdentifier(AUTO_POLICY_PREFIX + roleName)
                .eventSource("IAM")
                .action(SYNC_BLOCKED)
                .decision("BLOCKED")
                .outcome(outcome)
                .reason(failure.getMessage() != null ? failure.getMessage() : failure.getClass().getSimpleName())
                .build());
    }

    /**
     * Why the automatic policy of the role cannot be written as the role stands now, apart from a conflict
     * ({@link #policiesConflictingWith}): its condition is too long, for one. Empty when it can be written, or when there
     * is none to write.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<String> refusalOf(long roleId) {
        return roleRepository.findByIdWithPermissionsAndResources(roleId)
                .flatMap(this::automaticPolicyOf)
                .flatMap(policyService::refusalOf);
    }

    /**
     * What the automatic policy of the role guards now and no policy guards any more once the role holds only the
     * permissions given: an address as {@code GET /orders}, or a method.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<String> targetsLeftOpen(String roleName, Collection<Permission> permissionsLeft) {
        if (unprotectedTargetFinder == null) {
            return List.of();
        }
        List<PolicyTarget> targetsKept = targetsOf(permissionsLeft.stream()).stream()
                .map(target -> PolicyTarget.builder()
                        .targetType(target.getTargetType())
                        .targetIdentifier(target.getTargetIdentifier())
                        .httpMethod(target.getHttpMethod())
                        .build())
                .toList();
        return policyRepository.findByName(AUTO_POLICY_PREFIX + roleName)
                .map(policy -> unprotectedTargetFinder.leftWithoutPolicy(policy.getTargets(), Set.of(policy.getId()),
                        targetsKept))
                .orElseGet(List::of);
    }

    /**
     * The names of the policies the automatic policy of the role conflicts with as they stand now, in the severity that
     * keeps a policy from being saved. Empty when the automatic policy can be written, or when there is none to write.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<String> policiesConflictingWith(long roleId) {
        Role role = roleRepository.findByIdWithPermissionsAndResources(roleId).orElse(null);
        PolicyDto policyDto = role == null ? null : automaticPolicyOf(role).orElse(null);
        if (policyDto == null) {
            return List.of();
        }
        policyRepository.findByName(policyDto.getName()).ifPresent(own -> policyDto.setId(own.getId()));
        return policyService.detectConflicts(policyDto).stream()
                .filter(conflict -> conflict.severity() == PolicyConflictDto.Severity.CRITICAL
                        || conflict.severity() == PolicyConflictDto.Severity.HIGH)
                .map(PolicyConflictDto::existingPolicyName)
                .filter(Objects::nonNull)
                .distinct()
                .toList();
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public void cleanupAutoPolicy(String roleName) {
        String policyName = "AUTO_POLICY_FOR_" + roleName;
        policyRepository.findByName(policyName).ifPresent(policy -> {
            policyService.deletePolicy(policy.getId(), "Auto-cleanup: role deleted - " + roleName);
        });
    }

    /**
     * The automatic policy of the role: the one of its name, or the one of the name it had before a rename, which goes
     * on under the new name. One found under both names leaves the one of the new name alone.
     */
    private Optional<Policy> existingPolicyOf(Role role, @Nullable String previousRoleName) {
        Optional<Policy> current = policyRepository.findByName(AUTO_POLICY_PREFIX + role.getRoleName());
        if (previousRoleName == null || previousRoleName.equals(role.getRoleName())
                // Another role has taken the name since: the policy of that name is the other role's.
                || roleRepository.findByRoleName(previousRoleName).isPresent()) {
            return current;
        }
        Optional<Policy> former = policyRepository.findByName(AUTO_POLICY_PREFIX + previousRoleName);
        if (current.isPresent()) {
            former.ifPresent(policy -> policyService.deleteAutomaticPolicy(policy.getId(),
                    "Auto-cleanup: role renamed - " + previousRoleName + " to " + role.getRoleName()));
            return current;
        }
        return former;
    }

    private void synchronizePolicyForRole(Role role, @Nullable String previousRoleName) {
        Optional<Policy> existingPolicy = existingPolicyOf(role, previousRoleName);
        PolicyDto policyDto = automaticPolicyOf(role).orElse(null);
        if (policyDto == null) {
            // A policy needs a target, and the target is the resource a permission guards: with none, there is nothing
            // for an automatic policy to say. One made before is deleted, as when the role is deleted, instead of being
            // left active with no target and a condition that is always false; the permissions and
            // their links to the resources stay.
            existingPolicy.ifPresentOrElse(
                    policy -> {
                        log.info("Role '{}' holds no permission that guards a resource any more, so its automatic "
                                + "policy is deleted. policyId={}", role.getRoleName(), policy.getId());
                        policyService.deleteAutomaticPolicy(policy.getId(),
                                "Auto-cleanup: role holds no permission that guards a resource - " + role.getRoleName());
                    },
                    () -> log.info("Role '{}' holds no permission that guards a resource, so it has no automatic "
                            + "policy to make", role.getRoleName()));
            return;
        }
        existingPolicy.ifPresentOrElse(
                existing -> {
                    policyDto.setId(existing.getId());
                    policyService.updatePolicy(policyDto);
                },
                () -> policyService.createPolicy(policyDto)
        );
        connectResources(role);
    }

    /** The automatic policy the role has as it stands, empty when no permission of it guards a resource. */
    private Optional<PolicyDto> automaticPolicyOf(Role role) {
        List<TargetDto> targetDtos = targetsOf(role.getRolePermissions().stream().map(RolePermission::getPermission));

        if (targetDtos.isEmpty()) {
            return Optional.empty();
        }

        String permissionsExpression = role.getRolePermissions().stream()
                .map(rp -> rp.getPermission().getName())
                .map(SpelLiteral::hasPermissionAuthority)
                .collect(Collectors.joining(" or "));

        String finalCondition = SpelLiteral.hasRoleAuthority(role.getRoleName())
                + " and (" + (StringUtils.hasText(permissionsExpression) ? permissionsExpression : "false") + ")";

        ConditionDto conditionDto = ConditionDto.builder()
                .expression(finalCondition)
                .authorizationPhase(PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE).build();
        RuleDto ruleDto = RuleDto.builder()
                .description("Auto-sync rule for " + role.getRoleName()).conditions(List.of(conditionDto)).build();

        return Optional.of(PolicyDto.builder()
                .name(AUTO_POLICY_PREFIX + role.getRoleName())
                // The role name, not its description: a description in another language would mix with the sentence.
                .description(String.format("Auto-synchronized policy for role '%s'", role.getRoleName()))
                .effect(Policy.Effect.ALLOW)
                .priority(500) 
                .targets(targetDtos)
                .rules(List.of(ruleDto))
                .build());
    }

    /** The resources the permissions guard, as the targets of an automatic policy. */
    private static List<TargetDto> targetsOf(Stream<Permission> permissions) {
        return permissions
                .map(Permission::getManagedResource)
                .filter(Objects::nonNull)
                .map(mr -> TargetDto.builder()
                        .targetType(mr.getResourceType().name())
                        .targetIdentifier(mr.getResourceIdentifier())
                        .httpMethod(mr.getHttpMethod() != null ? mr.getHttpMethod().name() : "ANY")
                        .build())
                .distinct()
                .toList();
    }

    /**
     * The resources the automatic policy now targets are connected to a policy, as when the policy center makes one
     * (they used to stay PERMISSION_CREATED). A resource the policy no longer targets is released by the update itself.
     */
    private void connectResources(Role role) {
        if (managedResourceRepository == null) {
            return;
        }
        role.getRolePermissions().stream()
                .map(rp -> rp.getPermission().getManagedResource())
                .filter(Objects::nonNull)
                .filter(resource -> resource.getStatus() == ManagedResource.Status.PERMISSION_CREATED)
                .distinct()
                .forEach(resource -> {
                    resource.setStatus(ManagedResource.Status.POLICY_CONNECTED);
                    managedResourceRepository.save(resource);
                });
    }
}