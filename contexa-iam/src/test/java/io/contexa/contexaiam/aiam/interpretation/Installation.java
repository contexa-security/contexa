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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.admin.web.i18n.SeedTexts;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDraftSimulator;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyServiceImpl;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.DomainPermissionEvaluator;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.core.io.support.PathMatchingResourcePatternResolver;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.access.hierarchicalroles.RoleHierarchyImpl;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * An installation as the seed data makes it, with everything but its database: the texts, the role hierarchy, the
 * service that saves a policy and the evaluator that decides are the real ones.
 */
public final class Installation {

    public static final long FINANCE = 4L;
    public static final long ITEMS = 12L;
    public static final long METHOD = 13L;
    public static final long MADE_BY_HAND = 14L;
    public static final long EVERY_METHOD = 15L;

    private static final RoleHierarchy HIERARCHY = RoleHierarchyImpl.fromHierarchy("""
            ROLE_ADMIN > ROLE_DEVELOPER
            ROLE_DEVELOPER > ROLE_INFRA
            ROLE_INFRA > ROLE_USER""");

    /** The policies in force; a test adds its own. */
    public final List<Policy> policies = new ArrayList<>();
    public final List<Role> roles = new ArrayList<>(List.of(
            role(1L, "ROLE_ADMIN", "Administrator of the whole system"),
            role(2L, "ROLE_DEVELOPER", "Development team - software development and customer data"),
            role(3L, "ROLE_INFRA", "Infrastructure team - system operations and security"),
            role(FINANCE, "ROLE_FINANCE", "Finance team - accounting and financial data"),
            role(5L, "ROLE_USER", "Regular user")));
    public final List<ConditionTemplate> templates = new ArrayList<>(List.of(
            template(1L, "Business hours only", "#isBusinessHours()", 0),
            template(2L, "Office IP range", "hasIpAddress('192.168.1.0/24')", 0),
            template(3L, "Chosen address", "hasIpAddress(%s)", 1),
            template(4L, "Night or office", "!#isBusinessHours() or hasIpAddress('192.168.1.0/24')", 0)));
    public final PolicyInterpretationService service;

    public Installation(DomainPermissionEvaluator... evaluators) {
        ResourceBundleMessageSource messages = messages();
        RoleRepository roleRepository = mock(RoleRepository.class);
        when(roleRepository.findAllWithPermissions()).thenAnswer(call -> roles);
        when(roleRepository.findAllById(any())).thenAnswer(call -> {
            Collection<?> ids = call.getArgument(0);
            return roles.stream().filter(role -> ids.contains(role.getId())).toList();
        });
        List<Permission> permissions = List.of(
                permission(ITEMS, true, resource(ManagedResource.ResourceType.URL, "/app/items", ManagedResource.HttpMethod.GET, "항목 조회")),
                permission(METHOD, true, resource(ManagedResource.ResourceType.METHOD, MethodTargetsTest.identifier("getOrder", "Order"), null, "주문 조회")),
                permission(MADE_BY_HAND, false, resource(ManagedResource.ResourceType.URL, "/app/reports", ManagedResource.HttpMethod.GET, "보고서")),
                permission(EVERY_METHOD, true, resource(ManagedResource.ResourceType.URL, "/app/files/{id}", ManagedResource.HttpMethod.ANY, "파일")));
        PermissionRepository permissionRepository = mock(PermissionRepository.class);
        when(permissionRepository.findWithManagedResourceById(anyLong())).thenAnswer(call -> permissions.stream()
                .filter(permission -> permission.getId().equals(call.getArgument(0))).findFirst());
        when(permissionRepository.findAllById(any())).thenAnswer(call -> {
            Collection<?> ids = call.getArgument(0);
            return permissions.stream().filter(permission -> ids.contains(permission.getId())).toList();
        });
        ConditionTemplateRepository templateRepository = mock(ConditionTemplateRepository.class);
        when(templateRepository.findAll()).thenAnswer(call -> templates);
        when(templateRepository.findById(anyLong())).thenAnswer(call -> templates.stream()
                .filter(template -> template.getId().equals(call.getArgument(0))).findFirst());
        PolicyRepository policyRepository = mock(PolicyRepository.class);
        when(policyRepository.findAllWithDetails()).thenAnswer(call -> policies);
        when(policyRepository.findByName(anyString())).thenAnswer(call -> policies.stream()
                .filter(policy -> policy.getName().equals(call.getArgument(0))).findFirst());
        ManagedResourceRepository resourceRepository = mock(ManagedResourceRepository.class);
        when(resourceRepository.findById(anyLong())).thenReturn(Optional.empty());

        SeedTexts seedTexts = SeedTexts.load(new PathMatchingResourcePatternResolver());
        InterpretationSources sources = new InterpretationSources(roleRepository, permissionRepository, resourceRepository,
                templateRepository, HIERARCHY, seedTexts, messages);
        BusinessPolicyServiceImpl saving = new BusinessPolicyServiceImpl(policyRepository, null, roleRepository, permissionRepository,
                templateRepository, null, null, null, null, null, null, messages);
        PolicyDraftSimulator simulator = new PolicyDraftSimulator(policyRepository, roleRepository, HIERARCHY,
                new PolicyDecisionEvaluator(HIERARCHY, new PolicyCombiningEvaluator(), new PolicyCombiningProperties()));
        this.service = new PolicyInterpretationService(sources, new MethodTargets(getClass().getClassLoader(), List.of(evaluators)),
                new PolicyDrafts(sources, saving, simulator, policyRepository, templateRepository));
    }

    public static ResourceBundleMessageSource messages() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        return messages;
    }

    /** A policy in force on a URL or, without an HTTP method, on a method. */
    Policy inForce(String name, Policy.Effect effect, int priority, String httpMethod, String identifier, String expression) {
        Policy policy = Policy.builder().id(100L + policies.size()).name(name).effect(effect).priority(priority).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.NOT_REQUIRED).build();
        policy.addTarget(PolicyTarget.builder().targetType(httpMethod == null ? "METHOD" : "URL").targetIdentifier(identifier)
                .httpMethod(httpMethod == null ? "ANY" : httpMethod).build());
        PolicyRule rule = PolicyRule.builder().build();
        rule.addCondition(PolicyCondition.builder().expression(expression).build());
        policy.addRule(rule);
        policies.add(policy);
        return policy;
    }

    /** Gives the role permissions of its own, so that it is not taken for one that has all of them. */
    void grant(String roleName, String... permissions) {
        Role role = roles.stream().filter(one -> one.getRoleName().equals(roleName)).findFirst().orElseThrow();
        Set<RolePermission> granted = new HashSet<>();
        for (String permission : permissions) {
            granted.add(RolePermission.builder().role(role).permission(Permission.builder().id(900L + granted.size()).name(permission).build()).build());
        }
        role.setRolePermissions(granted);
    }

    static Role role(Long id, String name, String description) {
        return Role.builder().id(id).roleName(name).roleDesc(description).build();
    }

    private static ConditionTemplate template(Long id, String name, String expression, int parameters) {
        return ConditionTemplate.builder().id(id).name(name).spelTemplate(expression).parameterCount(parameters).build();
    }

    private static Permission permission(Long id, boolean autoCreated, ManagedResource resource) {
        return Permission.builder().id(id).name((resource.getResourceType() + "_" + id)).autoCreated(autoCreated).managedResource(resource).build();
    }

    private static ManagedResource resource(ManagedResource.ResourceType type, String identifier, ManagedResource.HttpMethod httpMethod, String name) {
        return ManagedResource.builder().resourceType(type).resourceIdentifier(identifier).httpMethod(httpMethod).friendlyName(name).build();
    }
}
