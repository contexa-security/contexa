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

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.common.ConsoleInput;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.domain.entity.SecuritySpel;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.SecuritySpelRepository;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictException;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyTargetCheck;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.UnsafePolicyExpressionException;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.CollectionUtils;
import org.springframework.util.StringUtils;

import java.time.LocalDateTime;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

@Slf4j
@Transactional(transactionManager = "contexaTransactionManager")
public class BusinessPolicyServiceImpl implements BusinessPolicyService {

    private static final Pattern HAS_AUTHORITY = Pattern.compile("hasAuthority\\(" + SpelLiteral.PATTERN + "\\)");
    private static final Pattern AI_HAS_ACTION = Pattern.compile("#ai\\.hasAction\\(" + SpelLiteral.PATTERN + "\\)");
    private static final Pattern LITERAL = Pattern.compile(SpelLiteral.PATTERN);
    /** A place a condition template takes a value at, %s or %1$s; the first group is the number of the value it names. */
    private static final Pattern TEMPLATE_SLOT = Pattern.compile("%(?:%|(?:(\\d+)\\$)?[-#+ 0,(]*\\d*(?:\\.\\d+)?[a-zA-Z])");
    /** Brackets left with nothing between them, and not those of a function called without an argument. */
    private static final Pattern EMPTY_BRACKETS = Pattern.compile("(?<![\\w'])\\(\\s*\\)");

    private final PolicyRepository policyRepository;
    private final RoleService roleService;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final ConditionTemplateRepository conditionTemplateRepository;
    private final PolicyEnrichmentService policyEnrichmentService;
    private final CustomDynamicAuthorizationManager authorizationManager;
    private final SecuritySpelRepository securitySpelRepository;
    private final CentralAuditFacade centralAuditFacade;
    private final PolicyConflictAnalyzer policyConflictAnalyzer;
    private final PolicyVersionService policyVersionService;
    private final MessageSource messageSource;
    /** Tells the other nodes to reload in the distributed mode; null on a single node. */
    private PolicyReloadBroadcaster policyReloadBroadcaster;

    public BusinessPolicyServiceImpl(PolicyRepository policyRepository,
                                     @Lazy RoleService roleService,
                                     RoleRepository roleRepository,
                                     PermissionRepository permissionRepository,
                                     ConditionTemplateRepository conditionTemplateRepository,
                                     PolicyEnrichmentService policyEnrichmentService,
                                     CustomDynamicAuthorizationManager authorizationManager,
                                     SecuritySpelRepository securitySpelRepository,
                                     CentralAuditFacade centralAuditFacade,
                                     PolicyConflictAnalyzer policyConflictAnalyzer,
                                     PolicyVersionService policyVersionService,
                                     MessageSource messageSource) {
        this.policyRepository = policyRepository;
        this.roleService = roleService;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.conditionTemplateRepository = conditionTemplateRepository;
        this.policyEnrichmentService = policyEnrichmentService;
        this.authorizationManager = authorizationManager;
        this.securitySpelRepository = securitySpelRepository;
        this.centralAuditFacade = centralAuditFacade;
        this.policyConflictAnalyzer = policyConflictAnalyzer;
        this.policyVersionService = policyVersionService;
        this.messageSource = messageSource;
    }

    private String i18n(String code, Object... args) {
        return messageSource.getMessage(code, args, LocaleContextHolder.getLocale());
    }

    @Override
    public Policy createPolicyFromBusinessRule(BusinessPolicyDto dto) {
        Policy policy = policyOf(dto);
        validateConflicts(policy);
        policyEnrichmentService.enrichPolicyWithFriendlyDescription(policy);

        Policy savedPolicy = policyRepository.save(policy);

        policyVersionService.createVersion(savedPolicy,
                PolicyVersion.ChangeType.CREATED, null);

        if (!CollectionUtils.isEmpty(dto.getPermissionIds())) {
            updateResourceStatusForPermissions(dto.getPermissionIds());
        }
        connectTypedTargets(savedPolicy);

        auditBusinessPolicyChange(AuditEventCategory.POLICY_CREATED, savedPolicy, dto);
        reloadAuthorization();

        return savedPolicy;
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Policy previewPolicyFromBusinessRule(BusinessPolicyDto dto) {
        return policyOf(dto);
    }

    private Policy policyOf(BusinessPolicyDto dto) {
        if (dto.getSpelId() == null && CollectionUtils.isEmpty(dto.getRoleIds()) && CollectionUtils.isEmpty(dto.getPermissionIds())
                && !meansEveryone(dto)) {
            throw new IllegalArgumentException(i18n("msg.policy.validation.select.required"));
        }
        Policy policy = new Policy();
        translateAndApplyDtoToPolicy(policy, dto);
        validateConditionExpressions(policy);
        return policy;
    }

    /**
     * Whether a policy without a role is what a request in words asked for: it denies everyone, or it has a condition for
     * everyone. An allow policy with neither would open the resource to people who are not signed in.
     */
    private static boolean meansEveryone(BusinessPolicyDto dto) {
        return StringUtils.hasText(dto.getSourceRequest()) && (dto.getEffect() == Policy.Effect.DENY
                || StringUtils.hasText(dto.getCustomConditionSpel()) || !CollectionUtils.isEmpty(dto.getConditions()));
    }

    @Override
    public Policy updatePolicyFromBusinessRule(Long policyId, BusinessPolicyDto dto) {
        Policy existingPolicy = policyRepository.findByIdWithDetails(policyId)
                .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.not.found", policyId)));

        policyVersionService.createVersion(existingPolicy,
                PolicyVersion.ChangeType.UPDATED, null);

        translateAndApplyDtoToPolicy(existingPolicy, dto);
        // A form opened before this change is told by the time of the policy, also when only its targets or rules change
        existingPolicy.setUpdatedAt(LocalDateTime.now());
        validateConditionExpressions(existingPolicy);
        // An edit that would widen what a seed policy lets through is refused, as on the policy form.
        Optional<String> refusal = SeedPolicyGuard.refuseChange(existingPolicy)
                .or(() -> SeedPolicyGuard.refusePriority(policyId, existingPolicy.getPriority(),
                        policyRepository::findById));
        refusal.ifPresent(key -> {
            log.warn("Edit of seed policy refused. policyId={}", policyId);
            throw new IllegalStateException(i18n(key, policyId));
        });
        validateConflicts(existingPolicy);
        policyEnrichmentService.enrichPolicyWithFriendlyDescription(existingPolicy);

        Policy updatedPolicy = policyRepository.save(existingPolicy);
        updateResourceStatusForPermissions(dto.getPermissionIds());
        connectTypedTargets(updatedPolicy);
        auditBusinessPolicyChange(AuditEventCategory.POLICY_UPDATED, updatedPolicy, dto);
        reloadAuthorization();

                return updatedPolicy;
    }

    public void setPolicyReloadBroadcaster(PolicyReloadBroadcaster policyReloadBroadcaster) {
        this.policyReloadBroadcaster = policyReloadBroadcaster;
    }

    /**
     * Reloads the policies of this node and, in the distributed mode, of the others, as the policy service does: once
     * the change has committed.
     */
    private void reloadAuthorization() {
        PolicyReloadAfterCommit.schedule(() -> {
            authorizationManager.reload();
            if (policyReloadBroadcaster != null) {
                policyReloadBroadcaster.broadcastReload();
            }
        });
    }

    /**
     * The values of a quick or business policy against their columns, refused with the field and its limit instead
     * of the database's constraint, as on the policy form.
     */
    private void checkFormValues(BusinessPolicyDto dto) {
        dto.setPolicyName(ConsoleInput.required(messageSource, "policy.field.name", dto.getPolicyName(),
                DefaultPolicyService.TEXT_MAX));
        dto.setDescription(ConsoleInput.optional(messageSource, "policy.field.description", dto.getDescription(),
                DefaultPolicyService.TEXT_MAX));
        if ("MANUAL".equals(dto.getSourceType())) {
            dto.setManualTargetIdentifier(ConsoleInput.optional(messageSource, "policy.field.target.identifier",
                    dto.getManualTargetIdentifier(), DefaultPolicyService.TEXT_MAX));
            dto.setManualHttpMethod(PolicyTargetCheck.httpMethod(dto.getManualHttpMethod()));
            if (dto.getManualTargetIdentifier() != null) {
                PolicyTargetCheck.require(messageSource, manualTargetTypeOf(dto), dto.getManualTargetIdentifier(),
                        dto.getManualHttpMethod());
            }
        }
    }

    private static String manualTargetTypeOf(BusinessPolicyDto dto) {
        return StringUtils.hasText(dto.getManualTargetType()) ? dto.getManualTargetType() : "URL";
    }

    /**
     * The roles chosen, refused when one of them is no longer there: left out silently, the policy asked for less than
     * was chosen, and for nothing at all when it was the only one.
     */
    private List<Role> chosenRoles(BusinessPolicyDto dto) {
        if (CollectionUtils.isEmpty(dto.getRoleIds())) {
            return List.of();
        }
        List<Role> roles = roleRepository.findAllById(dto.getRoleIds());
        requireAll("msg.policy.validation.role.gone", dto.getRoleIds(), roles.stream().map(Role::getId).toList());
        return roles;
    }

    /** The permissions chosen, refused as the roles are when one of them is no longer there. */
    private Set<Permission> chosenPermissions(BusinessPolicyDto dto) {
        if (CollectionUtils.isEmpty(dto.getPermissionIds())) {
            return Set.of();
        }
        Set<Permission> permissions = new HashSet<>(permissionRepository.findAllById(dto.getPermissionIds()));
        requireAll("msg.policy.validation.permission.gone", dto.getPermissionIds(),
                permissions.stream().map(Permission::getId).toList());
        return permissions;
    }

    private void requireAll(String code, Set<Long> chosen, Collection<Long> found) {
        String gone = chosen.stream()
                .filter(id -> !found.contains(id))
                .sorted(Comparator.nullsFirst(Comparator.naturalOrder()))
                .map(String::valueOf)
                .collect(Collectors.joining(", "));
        if (!gone.isEmpty()) {
            throw new IllegalArgumentException(i18n(code, gone));
        }
    }

    /** The resources of the permissions chosen and the target typed in: what the policy guards, whatever it asks for. */
    private void addTargets(Policy policy, BusinessPolicyDto dto, Set<Permission> permissions) {
        Set<PolicyTarget> targets = permissions.stream()
                .map(Permission::getManagedResource)
                .filter(Objects::nonNull)
                .map(mr -> PolicyTarget.builder()
                        .targetType(mr.getResourceType().name())
                        .targetIdentifier(mr.getResourceIdentifier())
                        .httpMethod(mr.getHttpMethod() != null ? mr.getHttpMethod().name() : "ANY")
                        .targetOrder(0)
                        .sourceType("RESOURCE")
                        .build())
                .collect(Collectors.toSet());

        targets.forEach(policy::addTarget);

        if ("MANUAL".equals(dto.getSourceType()) && dto.getManualTargetIdentifier() != null) {
            PolicyTarget manualTarget = PolicyTarget.builder()
                    .targetType(manualTargetTypeOf(dto))
                    .targetIdentifier(dto.getManualTargetIdentifier())
                    .httpMethod(dto.getManualHttpMethod() != null ? dto.getManualHttpMethod() : "ANY")
                    .targetOrder(dto.getManualTargetOrder())
                    .sourceType("MANUAL")
                    .build();
            policy.addTarget(manualTarget);
        }
        // No request ever reaches a policy without a target: it would be listed as saved and guard nothing.
        if (policy.getTargets().isEmpty()) {
            throw new IllegalArgumentException(i18n("msg.policy.validation.target.none"));
        }
    }

    private void translateAndApplyDtoToPolicy(Policy policy, BusinessPolicyDto dto) {
        checkFormValues(dto);
        List<Role> roles = chosenRoles(dto);
        Set<Permission> permissions = chosenPermissions(dto);
        policy.setName(dto.getPolicyName());
        policy.setDescription(dto.getDescription());
        policy.setEffect(dto.getEffect());
        policy.setPriority(100);

        // Source: use DTO value if provided, otherwise default to MANUAL
        if (dto.getSource() != null) {
            policy.setSource(dto.getSource());
        } else {
            policy.setSource(Policy.PolicySource.MANUAL);
        }

        // AI-generated policies require admin approval, manual policies don't
        if (policy.isAIGenerated()) {
            policy.setApprovalStatus(Policy.ApprovalStatus.PENDING);
        } else {
            policy.setApprovalStatus(Policy.ApprovalStatus.NOT_REQUIRED);
        }
        if (dto.getConfidenceScore() != null) {
            policy.setConfidenceScore(dto.getConfidenceScore());
        }
        if (dto.getAiModel() != null) {
            policy.setAiModel(dto.getAiModel());
        }
        if (dto.getReasoning() != null) {
            policy.setReasoning(dto.getReasoning());
        }
        if (StringUtils.hasText(dto.getSourceRequest())) {
            policy.setSourceRequest(dto.getSourceRequest());
        }
        policy.setIsActive(true);

        policy.getTargets().clear();
        policy.getRules().clear();
        addTargets(policy, dto, permissions);

        // SpEL expression mode: the expression is the whole condition, no role or permission is asked for besides it
        if (dto.getSpelId() != null) {
            SecuritySpel spel = securitySpelRepository.findById(dto.getSpelId())
                    .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.spel.not.found", dto.getSpelId())));

            PolicyRule rule = PolicyRule.builder()
                    .description("SpEL expression: " + spel.getName())
                    .build();
            PolicyCondition condition = PolicyCondition.builder()
                    .expression(spel.getExpression())
                    .authorizationPhase(PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)
                    .build();
            rule.addCondition(condition);
            policy.addRule(rule);
            return;
        }

        String spelCondition = buildSpelCondition(dto, roles, permissions);
        if (StringUtils.hasText(spelCondition)) {
            PolicyRule rule = PolicyRule.builder()
                    .description("Dynamic rule created/modified by intelligent builder")
                    .build();

            PolicyCondition condition = PolicyCondition.builder()
                    .expression(spelCondition)
                    .build();

            rule.addCondition(condition);
            policy.addRule(rule);
        }
    }

    private void updateRolePermissionMappings(Set<Long> roleIds, Set<Long> permissionIdsToAdd) {
        if (CollectionUtils.isEmpty(roleIds)) return;

        for (Long roleId : roleIds) {
            Role role = roleService.getRole(roleId);
            List<Long> currentPermissionIds = role.getRolePermissions().stream()
                    .map(rp -> rp.getPermission().getId())
                    .toList();

            Set<Long> updatedPermissionIdSet = new HashSet<>(currentPermissionIds);
            updatedPermissionIdSet.addAll(permissionIdsToAdd);

            roleService.updateRole(role, new ArrayList<>(updatedPermissionIdSet));
        }
    }

    private String buildSpelCondition(BusinessPolicyDto dto, List<Role> roles, Set<Permission> permissions) {
        List<String> allConditions = new ArrayList<>();

        String roleCondition = roles.stream()
                .map(Role::getRoleName)
                .map(SpelLiteral::hasRoleAuthority)
                .collect(Collectors.joining(" or "));
        if (StringUtils.hasText(roleCondition)) {
            allConditions.add("(" + roleCondition + ")");
        }

        // CRUD permissions (READ, WRITE, UPDATE, DELETE)
        Set<String> crudPerms = dto.getCrudPermissions() != null ? dto.getCrudPermissions() : Collections.emptySet();
        if (!crudPerms.isEmpty()) {
            allConditions.add("(" + anyAuthorityOf(crudPerms.stream()) + ")");
        }

        // Manual permissions only (exclude auto-created URL_*/METHOD_* and CRUD)
        List<Permission> manualPerms = permissions.stream()
                .filter(p -> !p.isAutoCreated() && !"CRUD".equals(p.getTargetType()))
                .toList();
        if (!manualPerms.isEmpty()) {
            allConditions.add("(" + anyAuthorityOf(manualPerms.stream().map(Permission::getName)) + ")");
        }

        if (dto.isAiActionEnabled() && !CollectionUtils.isEmpty(dto.getAllowedActions())) {
            List<String> actions = dto.getAllowedActions();
            if (actions.size() == 1) {
                String action = actions.get(0);
                String expr = switch (action.toUpperCase(Locale.ROOT)) {
                    case "ALLOW" -> "#ai.isAllowed()";
                    case "BLOCK" -> "#ai.isBlocked()";
                    case "CHALLENGE" -> "#ai.needsChallenge()";
                    case "ESCALATE" -> "#ai.needsEscalation()";
                    default -> "#ai.hasAction(" + SpelLiteral.quote(action) + ")";
                };
                allConditions.add(expr);
            } else {
                String actionList = actions.stream()
                        .map(a -> SpelLiteral.quote(a.toUpperCase(Locale.ROOT)))
                        .collect(Collectors.joining(","));
                allConditions.add("#ai.hasActionIn(" + actionList + ")");
            }
        }
        if (StringUtils.hasText(dto.getCustomConditionSpel())) {
            allConditions.add("(" + dto.getCustomConditionSpel() + ")");
        }
        if (!CollectionUtils.isEmpty(dto.getConditions())) {
            dto.getConditions().forEach((templateId, params) -> {
                ConditionTemplate template = conditionTemplateRepository.findById(templateId)
                        .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.condition.not.found", templateId)));
                allConditions.add("(" + filledIn(template, params) + ")");
            });
        }

        return String.join(" and ", allConditions);
    }

    /** One of the permissions, each by the authority it gives its holders. */
    private static String anyAuthorityOf(Stream<String> permissionNames) {
        return SpelLiteral.anyOf(permissionNames
                .map(PermissionAuthority::authorityOf)
                .distinct()
                .map(SpelLiteral::hasAuthority)
                .toList());
    }

    /**
     * The expression of the template with the values given, refused when they are not as many as it takes: a value it
     * has no place for was dropped without a word, and the policy then allowed what the value was to keep out.
     */
    private String filledIn(ConditionTemplate template, List<String> params) {
        List<String> values = params == null ? List.of() : params.stream().filter(StringUtils::hasText).toList();
        int slots = slotsOf(template.getSpelTemplate());
        if (values.size() != slots) {
            throw new IllegalArgumentException(i18n("msg.policy.condition.values.mismatch", template.getName(),
                    String.valueOf(slots), String.valueOf(values.size()), String.join(", ", values)));
        }
        return String.format(template.getSpelTemplate(), values.stream().map(SpelLiteral::quote).toArray());
    }

    private static int slotsOf(String spelTemplate) {
        int unnumbered = 0;
        int highest = 0;
        Matcher slot = TEMPLATE_SLOT.matcher(spelTemplate);
        while (slot.find()) {
            if (slot.group(1) != null) {
                highest = Math.max(highest, Integer.parseInt(slot.group(1)));
            } else if (!"%%".equals(slot.group())) {
                unnumbered++;
            }
        }
        return Math.max(unnumbered, highest);
    }

    @Override
    public BusinessPolicyDto getBusinessRuleForPolicy(Long policyId) {
        Policy policy = policyRepository.findByIdWithDetails(policyId)
                .orElseThrow(() -> new IllegalArgumentException(i18n("msg.policy.not.found", policyId)));

        return translatePolicyToBusinessRule(policy);
    }

    @Override
    public BusinessPolicyDto translatePolicyToBusinessRule(Long policyId) {
        return getBusinessRuleForPolicy(policyId);
    }

    private BusinessPolicyDto translatePolicyToBusinessRule(Policy policy) {
        BusinessPolicyDto dto = new BusinessPolicyDto();

        dto.setPolicyName(policy.getName());
        dto.setDescription(policy.getDescription());
        dto.setEffect(policy.getEffect());

        Set<Long> permissionIds = extractPermissionIds(policy);
        dto.setPermissionIds(permissionIds);

        Set<Long> roleIds = extractRoleIds(policy);
        dto.setRoleIds(roleIds);

        analyzeConditions(policy, dto);

        return dto;
    }

    private Set<Long> extractPermissionIds(Policy policy) {
        Set<Long> permissionIds = new HashSet<>();

        for (PolicyTarget target : policy.getTargets()) {
            
            try {
                ManagedResource.ResourceType resourceType =
                        ManagedResource.ResourceType.valueOf(target.getTargetType());

                List<Permission> permissions = permissionRepository.findByResourceTypeAndIdentifier(
                    resourceType,
                    target.getTargetIdentifier()
                );

                permissions.stream()
                    .map(Permission::getId)
                    .forEach(permissionIds::add);

            } catch (IllegalArgumentException e) {
                log.error("Unknown resource type: {} (target: {})", target.getTargetType(), target.getTargetIdentifier());
            }
        }

        return permissionIds;
    }

    private Set<Long> extractRoleIds(Policy policy) {
        Set<Long> roleIds = new HashSet<>();

        for (PolicyRule rule : policy.getRules()) {
            for (PolicyCondition condition : rule.getConditions()) {
                String expression = condition.getExpression();
                if (StringUtils.hasText(expression)) {
                    
                    Set<String> roleNames = extractRoleNamesFromSpel(expression);

                    for (String roleName : roleNames) {
                        // A condition names the authority a role gives; one written before that kept the role's own name
                        roleRepository.findByRoleName(roleName)
                            .ifPresent(role -> roleIds.add(role.getId()));
                        roleRepository.findAllGrantingAuthority(roleName)
                            .forEach(role -> roleIds.add(role.getId()));
                    }
                }
            }
        }

        return roleIds;
    }

    private Set<String> extractRoleNamesFromSpel(String spelExpression) {
        Set<String> roleNames = new HashSet<>();

        Matcher matcher = HAS_AUTHORITY.matcher(spelExpression);

        while (matcher.find()) {
            String name = SpelLiteral.unquote(matcher.group(1));
            if (!isPermissionName(name)) {
                roleNames.add(name);
            }
        }

        return roleNames;
    }

    private boolean isPermissionName(String name) {
        return name.startsWith("URL_") || name.startsWith("METHOD_");
    }

    private void analyzeConditions(Policy policy, BusinessPolicyDto dto) {
        for (PolicyRule rule : policy.getRules()) {
            for (PolicyCondition condition : rule.getConditions()) {
                String expression = condition.getExpression();
                if (StringUtils.hasText(expression)) {
                    
                    analyzeAiCondition(expression, dto);

                    extractCustomSpelCondition(expression, dto);
                }
            }
        }
    }

    private void analyzeAiCondition(String expression, BusinessPolicyDto dto) {
        if (expression.contains("#ai.isAllowed()")) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(ZeroTrustAction.ALLOW.name()));
            return;
        }
        if (expression.contains("#ai.isBlocked()")) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(ZeroTrustAction.BLOCK.name()));
            return;
        }
        if (expression.contains("#ai.needsChallenge()")) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(ZeroTrustAction.CHALLENGE.name()));
            return;
        }
        if (expression.contains("#ai.needsEscalation()")) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(ZeroTrustAction.ESCALATE.name()));
            return;
        }

        Matcher multiMatcher = Pattern.compile("#ai\\.hasActionIn\\(([^)]+)\\)").matcher(expression);
        if (multiMatcher.find()) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(extractActionValues(multiMatcher.group(1)));
            return;
        }

        Matcher defaultMatcher = Pattern.compile("#ai\\.hasActionOrDefault\\(([^)]+)\\)").matcher(expression);
        if (defaultMatcher.find()) {
            dto.setAiActionEnabled(true);
            List<String> allActions = extractActionValues(defaultMatcher.group(1));
            if (allActions.size() > 1) {
                dto.setAllowedActions(allActions.subList(1, allActions.size()));
            } else {
                dto.setAllowedActions(allActions);
            }
            return;
        }

        Matcher singleMatcher = AI_HAS_ACTION.matcher(expression);
        if (singleMatcher.find()) {
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(SpelLiteral.unquote(singleMatcher.group(1)).toUpperCase(Locale.ROOT)));
        }
    }

    private List<String> extractActionValues(String actionsStr) {
        Matcher valueMatcher = LITERAL.matcher(actionsStr);
        List<String> actions = new ArrayList<>();
        while (valueMatcher.find()) {
            actions.add(SpelLiteral.unquote(valueMatcher.group(1)).toUpperCase(Locale.ROOT));
        }
        return actions;
    }

    private void extractCustomSpelCondition(String expression, BusinessPolicyDto dto) {
        String cleaned = expression;

        cleaned = cleaned.replaceAll("\\(hasAuthority\\(" + SpelLiteral.PATTERN + "\\)( or )?\\)+", "");
        cleaned = cleaned.replaceAll("hasAuthority\\(" + SpelLiteral.PATTERN + "\\)( or )?", "");

        cleaned = cleaned.replaceAll("#ai\\.isAllowed\\(\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.isBlocked\\(\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.needsChallenge\\(\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.needsEscalation\\(\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.isPendingAnalysis\\(\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.hasAction\\(" + SpelLiteral.PATTERN + "\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.hasActionIn\\([^)]*\\)", "");
        cleaned = cleaned.replaceAll("#ai\\.hasActionOrDefault\\([^)]*\\)", "");
        cleaned = EMPTY_BRACKETS.matcher(cleaned).replaceAll("");

        cleaned = cleaned.replaceAll("\\s*and\\s+and\\s*", " and ");
        cleaned = cleaned.replaceAll("^\\s*and\\s*", "");
        cleaned = cleaned.replaceAll("\\s*and\\s*$", "");
        cleaned = cleaned.trim();

        if (isOneBracket(cleaned)) {
            cleaned = cleaned.substring(1, cleaned.length() - 1);
        }

        if (StringUtils.hasText(cleaned) && !cleaned.equals("()")) {
            dto.setCustomConditionSpel(cleaned);
        }
    }

    /** Whether the first bracket is closed by the last character, as in (a or b) and not in (a) and (b). */
    private static boolean isOneBracket(String expression) {
        int depth = 0;
        boolean quoted = false;
        for (int index = 0; index < expression.length(); index++) {
            char c = expression.charAt(index);
            if (c == '\'') {
                quoted = !quoted;
            } else if (!quoted && c == '(') {
                depth++;
            } else if (!quoted && c == ')') {
                depth--;
            }
            if (depth == 0) {
                return index > 0 && index == expression.length() - 1;
            }
        }
        return false;
    }

    /**
     * Validates every condition of the translated policy, including custom SpEL, condition
     * templates filled with user parameters and SecuritySpel catalog expressions.
     */
    private void validateConditionExpressions(Policy policy) {
        try {
            PolicyExpressionValidator.validatePolicy(policy);
        } catch (UnsafePolicyExpressionException e) {
            throw new IllegalArgumentException(i18n(e.getMessageKey(), e.getReason()), e);
        }
    }

    private void updateResourceStatusForPermissions(Set<Long> permissionIds) {
        if (CollectionUtils.isEmpty(permissionIds)) return;
        try {
            permissionRepository.findAllById(permissionIds).forEach(perm -> {
                ManagedResource resource = perm.getManagedResource();
                if (resource != null && resource.getStatus() == ManagedResource.Status.PERMISSION_CREATED) {
                    resource.setStatus(ManagedResource.Status.POLICY_CONNECTED);
                }
            });
        } catch (Exception e) {
            log.error("Failed to update resource status after policy creation", e);
        }
    }

    /** The defined resource whose address was typed in is connected to the policy, as one chosen from the list is. */
    private void connectTypedTargets(Policy policy) {
        for (PolicyTarget target : policy.getTargets()) {
            if (!"MANUAL".equals(target.getSourceType())) {
                continue;
            }
            for (ManagedResource.ResourceType type : ManagedResource.ResourceType.values()) {
                if (type.name().equals(target.getTargetType())) {
                    updateResourceStatusForPermissions(permissionRepository
                            .findByResourceTypeAndIdentifier(type, target.getTargetIdentifier()).stream()
                            .map(Permission::getId)
                            .collect(Collectors.toSet()));
                }
            }
        }
    }

    private void auditBusinessPolicyChange(AuditEventCategory category, Policy policy, BusinessPolicyDto dto) {
        try {
            String principal = "SYSTEM";
            var auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.getName() != null) principal = auth.getName();

            centralAuditFacade.recordAsync(AuditRecord.builder()
                    .eventCategory(category)
                    .principalName(principal)
                    .resourceIdentifier(policy.getName() != null ? policy.getName() : "")
                    .eventSource("IAM")
                    .action(category.name())
                    .decision("SUCCESS")
                    .outcome("SUCCESS")
                    .details(Map.of(
                            "policyId", policy.getId() != null ? policy.getId() : 0L,
                            "policyName", dto.getPolicyName() != null ? dto.getPolicyName() : "",
                            "source", policy.getSource() != null ? policy.getSource().name() : "AI_GENERATED"))
                    .build());
        } catch (Exception e) {
            log.error("Failed to audit business policy change: {}", policy.getName(), e);
        }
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
}