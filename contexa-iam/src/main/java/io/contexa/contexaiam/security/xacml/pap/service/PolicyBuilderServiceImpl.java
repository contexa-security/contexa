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

import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.entity.*;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.PolicyTemplate;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.PolicyTemplateRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyContext;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyTemplateDto;
import io.contexa.contexaiam.security.xacml.pap.dto.VisualPolicyDto;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
public class PolicyBuilderServiceImpl implements PolicyBuilderService {

    private final PolicyRepository policyRepository;
    private final UserRepository userRepository;
    private final PermissionRepository permissionRepository;
    private final PolicyTemplateRepository policyTemplateRepository;
    private final PolicyService policyService;
    private final ModelMapper modelMapper;
    private final ObjectMapper objectMapper;
    private final PolicyConflictAnalyzer policyConflictAnalyzer;
    private static final Pattern AUTHORITY_PATTERN = Pattern.compile("hasAuthority\\(" + SpelLiteral.PATTERN + "\\)");

    @Override
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<PolicyTemplateDto> getAvailableTemplates(PolicyContext context) {
        List<PolicyTemplate> templates = policyTemplateRepository.findAll();
        return templates.stream()
                .map(this::convertTemplateEntityToDto)
                .filter(Objects::nonNull)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public Policy buildPolicyFromVisualComponents(VisualPolicyDto dto) {
        Policy policy = Policy.builder()
                .name(dto.name()).description(dto.description()).effect(dto.effect()).priority(500).build();

        List<String> conditions = new ArrayList<>();
        String subjectExpr = dto.subjects().stream()
                .map(s -> SpelLiteral.hasAuthority(s.type() + "_" + s.id()))
                .collect(Collectors.joining(" or "));
        if (!subjectExpr.isEmpty()) conditions.add("(" + subjectExpr + ")");

        Set<Long> permissionIds = dto.permissions().stream()
                .map(VisualPolicyDto.PermissionIdentifier::id)
                .collect(Collectors.toSet());
        List<Permission> perms = permissionRepository.findAllById(permissionIds);

        String permExpr = perms.stream().map(p -> SpelLiteral.hasAuthority(p.getName()))
                .collect(Collectors.joining(" and "));
        if(!permExpr.isEmpty()) conditions.add("(" + permExpr + ")");

        PolicyRule rule = PolicyRule.builder().policy(policy)
                .description("Visually built rule").build();
        // One condition, so that subjects and permissions are both required of every target: separate conditions are
        // combined with OR for a URL and with AND for a method
        rule.setConditions(conditions.isEmpty() ? Set.of() : Set.of(PolicyCondition.builder()
                .expression(String.join(" and ", conditions)).rule(rule).build()));

        Set<PolicyTarget> targets = perms.stream()
                .map(Permission::getManagedResource) 
                .filter(Objects::nonNull) 
                .map(mr -> PolicyTarget.builder()
                        .policy(policy)
                        .targetType(mr.getResourceType().name())
                        .httpMethod(mr.getHttpMethod() != null ? mr.getHttpMethod().name() : null)
                        .targetIdentifier(mr.getResourceIdentifier())
                        .build())
                .collect(Collectors.toSet());

        policy.setRules(Set.of(rule));
        policy.setTargets(targets);

        PolicyDto policyDto = modelMapper.map(policy, PolicyDto.class);
        return policyService.createPolicy(policyDto);
    }


    @Override
    public List<PolicyConflictDto> detectConflicts(Policy newPolicy) {
        return policyConflictAnalyzer.analyze(newPolicy);
    }

    private PolicyTemplateDto convertTemplateEntityToDto(PolicyTemplate template) {
        try {
            PolicyDto draft = objectMapper.readValue(template.getPolicyDraftJson(), PolicyDto.class);
            return new PolicyTemplateDto(template.getTemplateId(), template.getName(), template.getDescription(), draft);
        } catch (JacksonException e) {
            log.error("Failed to deserialize policy draft for template ID: {}", template.getTemplateId(), e);
            return null;
        }
    }

    private Set<String> getEffectivePermissions(Authentication authentication, Policy temporaryPolicy) {
        Set<String> permissions = authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).collect(Collectors.toSet());
        if (temporaryPolicy != null && doesPolicyApply(temporaryPolicy, authentication)) {
            Set<String> permissionsFromPolicy = getPermissionsFromPolicyRule(temporaryPolicy);
            if (temporaryPolicy.getEffect() == Policy.Effect.ALLOW) permissions.addAll(permissionsFromPolicy);
            else permissions.removeAll(permissionsFromPolicy);
        }
        return permissions;
    }

    private Set<String> getPermissionsFromPolicyRule(Policy policy) {
        Set<String> perms = new HashSet<>();
        policy.getRules().stream()
                .flatMap(r -> r.getConditions().stream())
                .map(PolicyCondition::getExpression)
                .forEach(expr -> {
                    Matcher matcher = AUTHORITY_PATTERN.matcher(expr);
                    while (matcher.find()) {
                        String authority = SpelLiteral.unquote(matcher.group(1));
                        if (authority.startsWith("PERM_")) {
                            perms.add(authority);
                        }
                    }
                });
        return perms;
    }

    private boolean doesPolicyApply(Policy policy, Authentication authentication) {
        // In simulation mode, the policy is always considered applicable
        // to show the full impact of applying it to the target users
        return true;
    }

    private Set<GrantedAuthority> initializeAuthorities(Users user) {
        Set<GrantedAuthority> authorities = new HashSet<>();

        Optional.ofNullable(user.getUserGroups())
                .orElse(Collections.emptySet())
                .stream()
                .map(UserGroup::getGroup)
                .filter(Objects::nonNull)
                .flatMap(group -> Optional.ofNullable(group.getGroupRoles())
                        .orElse(Collections.emptySet()).stream())
                .map(GroupRole::getRole)
                .filter(Objects::nonNull)
                .forEach(role -> {
                    authorities.add(new RoleAuthority(role));

                    Optional.ofNullable(role.getRolePermissions())
                            .orElse(Collections.emptySet())
                            .stream()
                            .map(RolePermission::getPermission)
                            .filter(Objects::nonNull)
                            .forEach(permission -> {
                                authorities.add(new PermissionAuthority(permission));
                            });
                });

        return authorities;
    }
}
