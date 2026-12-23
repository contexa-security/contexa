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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;
import io.contexa.contexaiam.domain.entity.SecuritySpel;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.entity.RolePermission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.ConditionTemplate;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.SecuritySpelRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import java.util.*;
import java.util.List;
import java.util.Locale;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class BusinessPolicyServiceImplTest {

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private RoleService roleService;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private PermissionRepository permissionRepository;

    @Mock
    private ConditionTemplateRepository conditionTemplateRepository;

    @Mock
    private PolicyEnrichmentService policyEnrichmentService;

    @Mock
    private CustomDynamicAuthorizationManager authorizationManager;

    @Mock
    private CentralAuditFacade centralAuditFacade;

    @Mock
    private SecuritySpelRepository securitySpelRepository;

    @Mock
    private PolicyConflictAnalyzer policyConflictAnalyzer;

    @Mock
    private PolicyVersionService policyVersionService;

    @Mock
    private MessageSource messageSource;

    private BusinessPolicyServiceImpl service;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class))).thenAnswer(inv -> inv.getArgument(0));
        when(policyConflictAnalyzer.analyze(any(Policy.class))).thenReturn(List.of());
        service = new BusinessPolicyServiceImpl(
                policyRepository, roleService, roleRepository,
                permissionRepository, conditionTemplateRepository,
                policyEnrichmentService, authorizationManager, securitySpelRepository,
                centralAuditFacade, policyConflictAnalyzer, policyVersionService, messageSource);
    }

    @Nested
    @DisplayName("SpEL generation from business rules")
    class SpelGenerationTests {

        @Test
        @DisplayName("Should generate SpEL with role conditions")
        void shouldGenerateSpelWithRoles() {
            BusinessPolicyDto dto = createBasicDto();
            Role adminRole = mock(Role.class);
            when(adminRole.getId()).thenReturn(1L);
            when(adminRole.getRoleName()).thenReturn("ROLE_ADMIN");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(adminRole));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getRules()).isNotEmpty();
            PolicyRule rule = result.getRules().iterator().next();
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("hasAuthority('ROLE_ADMIN')");
        }

        @Test
        @DisplayName("Should generate SpEL with permission conditions")
        void shouldGenerateSpelWithPermissions() {
            BusinessPolicyDto dto = createBasicDto();
            Permission perm = createPermission();
            when(perm.getName()).thenReturn("URL_READ_USERS");
            Role role = createRole("ROLE_USER");

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            PolicyRule rule = result.getRules().iterator().next();
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("hasAuthority('URL_READ_USERS')");
        }

        @Test
        @DisplayName("Should generate SpEL with AI action - single ALLOW")
        void shouldGenerateSpelWithSingleAiAction() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of("ALLOW"));
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            PolicyRule rule = result.getRules().iterator().next();
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("#ai.isAllowed()");
        }

        @Test
        @DisplayName("Should generate SpEL with multiple AI actions using hasActionIn")
        void shouldGenerateSpelWithMultipleAiActions() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of("ALLOW", "CHALLENGE"));
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            PolicyRule rule = result.getRules().iterator().next();
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("#ai.hasActionIn(");
        }

        @Test
        @DisplayName("Should throw when both roles and permissions are empty")
        void shouldThrowWhenBothRolesAndPermissionsEmpty() {
            BusinessPolicyDto dto = new BusinessPolicyDto();
            dto.setRoleIds(Collections.emptySet());
            dto.setPermissionIds(Collections.emptySet());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.validation.select.required");
        }

        @Test
        @DisplayName("Should create policy with roles only")
        void shouldCreatePolicyWithRolesOnly() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setPermissionIds(Collections.emptySet());
            typeAddress(dto);

            Role role = Role.builder().id(1L).roleName("ROLE_ADMIN").build();
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result).isNotNull();
            PolicyCondition condition = result.getRules().iterator().next().getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("hasAuthority('ROLE_ADMIN')");
            assertThat(condition.getExpression()).doesNotContain("METHOD_");
        }

        @Test
        @DisplayName("Should create policy with permissions only")
        void shouldCreatePolicyWithPermissionsOnly() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setRoleIds(Collections.emptySet());

            Permission perm = createPermission();
            when(perm.getName()).thenReturn("METHOD_GET_USERS");
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result).isNotNull();
            PolicyCondition condition = result.getRules().iterator().next().getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("hasAuthority('METHOD_GET_USERS')");
            assertThat(condition.getExpression()).doesNotContain("ROLE_");
        }
    }

    @Nested
    @DisplayName("SpEL safety validation")
    class SpelSafetyTests {

        @Test
        @DisplayName("Should reject SpEL with T( pattern")
        void shouldRejectTypePattern() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("T(java.lang.Runtime).getRuntime().exec('cmd')");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            setupRoleServiceMock(dto.getRoleIds());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
        }

        @Test
        @DisplayName("Should reject SpEL with RUNTIME")
        void shouldRejectRuntimePattern() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("Runtime.getRuntime()");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            setupRoleServiceMock(dto.getRoleIds());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
        }

        @Test
        @DisplayName("Should reject SpEL with EXEC(")
        void shouldRejectExecPattern() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("exec('malicious')");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            setupRoleServiceMock(dto.getRoleIds());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
        }

        @Test
        @DisplayName("Should reject SpEL with PROCESSBUILDER")
        void shouldRejectProcessBuilder() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("new ProcessBuilder('cmd')");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            setupRoleServiceMock(dto.getRoleIds());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
        }

        @Test
        @DisplayName("Should reject SpEL with java.lang. reference")
        void shouldRejectJavaLangPattern() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("java.lang.System.exit(0)");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            setupRoleServiceMock(dto.getRoleIds());

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
        }

        @Test
        @DisplayName("Should accept safe SpEL expression")
        void shouldAcceptSafeSpel() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("#request.remoteAddr == '127.0.0.1'");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            PolicyRule rule = result.getRules().iterator().next();
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).contains("#request.remoteAddr == '127.0.0.1'");
        }
    }

    @Nested
    @DisplayName("Names written into the condition")
    class NamesInTheCondition {

        @Test
        @DisplayName("a role, CRUD, permission and AI action named to end their literal are each asked for as they are, the role by its authority")
        void namesThatWouldEndTheirLiteralAreAskedForAsTheyAre() {
            String given = RoleAuthority.authorityOf(AuthorityProbe.ALWAYS_TRUE_NAME);
            String granted = AuthorityProbe.ALWAYS_TRUE_NAME.toUpperCase(Locale.ROOT);
            BusinessPolicyDto dto = createBasicDto();
            dto.setCrudPermissions(Set.of(AuthorityProbe.ALWAYS_TRUE_NAME));
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of(AuthorityProbe.ALWAYS_TRUE_NAME));
            Role role = createRole(AuthorityProbe.ALWAYS_TRUE_NAME);
            Permission perm = createPermission();
            when(perm.getName()).thenReturn(AuthorityProbe.ALWAYS_TRUE_NAME);

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            String expression = onlyCondition(service.createPolicyFromBusinessRule(dto));

            AuthorityProbe.Outcome nobody = AuthorityProbe.evaluate(expression, "R&D", "Ops");
            assertThat(nobody.granted()).isFalse();
            assertThat(nobody.asked()).containsExactly(given);
            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, given, granted);
            assertThat(holder.asked()).containsExactly(given, granted, granted, "ai:" + AuthorityProbe.ALWAYS_TRUE_NAME);
        }

        @Test
        @DisplayName("a permission named in lower case is asked for as its holders are given it")
        void aPermissionInLowerCaseIsAskedForAsItIsGranted() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCrudPermissions(Set.of("read"));
            Role role = createRole("ROLE_USER");
            Permission perm = Permission.builder().id(100L).name("orders.export").targetType("URL").build();
            perm.setManagedResource(ManagedResource.builder().resourceType(ManagedResource.ResourceType.URL)
                    .resourceIdentifier("/orders").build());
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            String granted = new PermissionAuthority(perm).getAuthority();

            String expression = onlyCondition(service.previewPolicyFromBusinessRule(dto));

            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, "ROLE_USER", "READ", granted);
            assertThat(holder.granted()).isTrue();
            assertThat(holder.asked()).containsExactly("ROLE_USER", "READ", "ORDERS.EXPORT");
        }

        @Test
        @DisplayName("several AI actions with a quote are each one value of the list")
        void severalAiActionsWithAQuoteAreEachOneValue() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setAiActionEnabled(true);
            dto.setAllowedActions(List.of("allow", "x') or true or #ai.hasAction('y"));
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            String expression = onlyCondition(service.createPolicyFromBusinessRule(dto));

            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, "ROLE_USER", "URL_READ");
            assertThat(holder.granted()).isFalse();
            assertThat(holder.asked()).containsExactly("ROLE_USER", "URL_READ", "ai:ALLOW", "ai:X') OR TRUE OR #AI.HASACTION('Y");
        }

        @Test
        @DisplayName("a role that does not start with ROLE_ is asked for as the authority it gives its users")
        void aRoleWithoutThePrefixIsAskedForAsTheAuthorityItGives() {
            for (String roleName : List.of("O'Neil", "sales", "R&D")) {
                BusinessPolicyDto dto = createBasicDto();
                Role role = createRole(roleName);
                Permission perm = createPermission();
                when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
                when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
                when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
                setupRoleServiceMock(dto.getRoleIds());
                String given = RoleAuthority.authorityOf(roleName);

                String expression = onlyCondition(service.createPolicyFromBusinessRule(dto));

                AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, given, "URL_READ");
                assertThat(holder.granted()).as("a user who holds " + given).isTrue();
                assertThat(holder.asked()).containsExactly(given, "URL_READ");
                assertThat(AuthorityProbe.evaluate(expression, "ROLE_OTHER", "URL_READ").granted()).isFalse();
            }
        }

        @Test
        @DisplayName("a policy that asks for the authority of a role is opened for editing with that role")
        void aStoredAuthorityOfARoleIsFoundAgain() {
            Role role = createRole("O'Neil");
            when(roleRepository.findAllGrantingAuthority("ROLE_O'NEIL")).thenReturn(List.of(role));
            PolicyCondition condition = PolicyCondition.builder().expression("(" + SpelLiteral.hasRoleAuthority("O'Neil") + ")").build();
            PolicyRule rule = PolicyRule.builder().conditions(new HashSet<>(Set.of(condition))).build();
            Policy policy = Policy.builder().id(9L).name("p").effect(Policy.Effect.ALLOW)
                    .rules(new HashSet<>(Set.of(rule))).targets(new HashSet<>()).build();
            when(policyRepository.findByIdWithDetails(9L)).thenReturn(Optional.of(policy));

            BusinessPolicyDto dto = service.getBusinessRuleForPolicy(9L);

            assertThat(dto.getRoleIds()).containsExactly(1L);
            assertThat(dto.getCustomConditionSpel()).isNull();
        }

        @Test
        @DisplayName("a stored role written with a quote is found again when the policy is opened for editing")
        void aStoredRoleWithAQuoteIsFoundAgain() {
            Role role = createRole("O'Neil");
            when(roleRepository.findByRoleName("O'Neil")).thenReturn(Optional.of(role));
            PolicyCondition condition = PolicyCondition.builder().expression("(" + SpelLiteral.hasAuthority("O'Neil") + ")").build();
            PolicyRule rule = PolicyRule.builder().conditions(new HashSet<>(Set.of(condition))).build();
            Policy policy = Policy.builder().id(9L).name("p").effect(Policy.Effect.ALLOW)
                    .rules(new HashSet<>(Set.of(rule))).targets(new HashSet<>()).build();
            when(policyRepository.findByIdWithDetails(9L)).thenReturn(Optional.of(policy));

            BusinessPolicyDto dto = service.getBusinessRuleForPolicy(9L);

            assertThat(dto.getRoleIds()).containsExactly(1L);
            assertThat(dto.getCustomConditionSpel()).isNull();
        }
    }

    private static String onlyCondition(Policy policy) {
        PolicyRule rule = policy.getRules().iterator().next();
        return rule.getConditions().iterator().next().getExpression();
    }

    @Nested
    @DisplayName("Common policy expression validation")
    class CommonExpressionValidation {

        @Test
        @DisplayName("A condition template parameter that would break out of its quotes stays one value, and nothing in it runs")
        void aTemplateParameterThatWouldBreakOutStaysOneValue() {
            String parameter = "10.0.0.1') or T(java.lang.Runtime).getRuntime().exec('calc') != null or hasIpAddress('10.0.0.2";
            BusinessPolicyDto dto = createBasicDto();
            ConditionTemplate template = ConditionTemplate.builder()
                    .id(5L).name("ip").spelTemplate("hasAuthority(%s)").build();
            dto.setConditions(Map.of(5L, List.of(parameter)));
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(conditionTemplateRepository.findById(5L)).thenReturn(Optional.of(template));
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            String expression = onlyCondition(service.createPolicyFromBusinessRule(dto));

            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, "ROLE_USER", "URL_READ");
            assertThat(holder.granted()).isFalse();
            assertThat(holder.asked()).containsExactly("ROLE_USER", "URL_READ", parameter);
        }

        @Test
        @DisplayName("Should accept a business-hours condition using java.time value types")
        void shouldAcceptJavaTimeCondition() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setCustomConditionSpel("T(java.time.LocalTime).now().hour >= 9 && T(java.time.LocalTime).now().hour <= 18");
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getRules()).hasSize(1);
        }
    }

    @Nested
    @DisplayName("What was chosen and is there no more")
    class WhatIsThereNoMore {

        @Test
        @DisplayName("a permission that was deleted since is refused with its number, on every way the rule is used")
        void aDeletedPermissionIsRefused() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setPermissionIds(Set.of(100L, 7L, 1200L));
            Role role = createRole("ROLE_USER");
            Permission left = createPermission();
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(left));
            when(policyRepository.findByIdWithDetails(10L)).thenReturn(Optional.of(Policy.builder().id(10L)
                    .name("existing").effect(Policy.Effect.ALLOW).build()));

            for (ThrowingCallable use : List.<ThrowingCallable>of(
                    () -> service.createPolicyFromBusinessRule(dto),
                    () -> service.previewPolicyFromBusinessRule(dto),
                    () -> service.updatePolicyFromBusinessRule(10L, dto))) {
                assertThatThrownBy(use).isInstanceOf(IllegalArgumentException.class)
                        .hasMessage("msg.policy.validation.permission.gone");
            }
            verify(messageSource, times(3)).getMessage(eq("msg.policy.validation.permission.gone"),
                    eq(new Object[]{"7, 1200"}), any(Locale.class));
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a role that was deleted since is refused with its number instead of being left out of the condition")
        void aDeletedRoleIsRefused() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setRoleIds(Set.of(1L, 9L));
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));

            assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("msg.policy.validation.role.gone");
            verify(messageSource).getMessage(eq("msg.policy.validation.role.gone"), eq(new Object[]{"9"}),
                    any(Locale.class));
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a policy that would guard nothing is refused: a permission without a resource, or a role alone")
        void aPolicyThatGuardsNothingIsRefused() {
            BusinessPolicyDto permissionWithoutResource = createBasicDto();
            Role role = createRole("ROLE_USER");
            when(roleRepository.findAllById(Set.of(1L))).thenReturn(List.of(role));
            when(permissionRepository.findAllById(Set.of(100L)))
                    .thenReturn(List.of(Permission.builder().id(100L).name("REPORTS").build()));
            BusinessPolicyDto roleAlone = createBasicDto();
            roleAlone.setPermissionIds(null);

            for (BusinessPolicyDto dto : List.of(permissionWithoutResource, roleAlone)) {
                assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                        .isInstanceOf(IllegalArgumentException.class)
                        .hasMessage("msg.policy.validation.target.none");
            }
            verify(policyRepository, never()).save(any());
        }
    }

    @Nested
    @DisplayName("Condition templates")
    class ConditionTemplates {

        private String conditionOf(String spelTemplate, List<String> values) {
            return conditionOf(Map.of(5L, spelTemplate), Map.of(5L, values));
        }

        private String conditionOf(Map<Long, String> templates, Map<Long, List<String>> values) {
            BusinessPolicyDto dto = createBasicDto();
            dto.setConditions(values);
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();
            templates.forEach((id, spel) -> when(conditionTemplateRepository.findById(id)).thenReturn(Optional.of(
                    ConditionTemplate.builder().id(id).name("Template " + id).spelTemplate(spel).build())));
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            return onlyCondition(service.previewPolicyFromBusinessRule(dto));
        }

        @Test
        @DisplayName("a template with an or is one condition: it does not let in who lacks the role")
        void aTemplateWithAnOrIsOneCondition() {
            String expression = conditionOf("hasAuthority('A') or hasAuthority('B')", List.of());

            assertThat(AuthorityProbe.evaluate(expression, "B").granted()).isFalse();
            assertThat(AuthorityProbe.evaluate(expression, "ROLE_USER", "URL_READ", "B").granted()).isTrue();
        }

        @Test
        @DisplayName("a value for a template that takes none is refused, not dropped for the value the template has")
        void aValueForATemplateThatTakesNoneIsRefused() {
            assertThatThrownBy(() -> conditionOf("hasIpAddress('192.168.1.0/24')", List.of("10.0.0.0/8")))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage("msg.policy.condition.values.mismatch");
            verify(messageSource).getMessage(eq("msg.policy.condition.values.mismatch"),
                    eq(new Object[]{"Template 5", "0", "1", "10.0.0.0/8"}), any(Locale.class));
        }

        @Test
        @DisplayName("fewer or more values than the template takes are refused; as many as it takes are filled in")
        void theValuesAreAsManyAsTheTemplateTakes() {
            String two = "hasAuthority(%s) and hasAuthority(%s)";
            for (List<String> values : List.of(List.<String>of(), List.of("A"), List.of("A", " "), List.of("A", "B", "C"))) {
                assertThatThrownBy(() -> conditionOf(two, values)).isInstanceOf(IllegalArgumentException.class)
                        .hasMessage("msg.policy.condition.values.mismatch");
            }

            assertThat(conditionOf(two, List.of("A", "B"))).endsWith("(hasAuthority('A') and hasAuthority('B'))");
            assertThat(conditionOf("hasAuthority(%1$s) or hasRole(%1$s)", List.of("A")))
                    .endsWith("(hasAuthority('A') or hasRole('A'))");
            assertThat(conditionOf("'100%%' != %s", List.of("A"))).endsWith("('100%' != 'A')");
        }

        @Test
        @DisplayName("a template that takes no value is written with none, also when the value sent is blank or missing")
        void aTemplateWithoutAValueIsWritten() {
            Map<Long, List<String>> missing = new HashMap<>();
            missing.put(5L, null);

            assertThat(conditionOf("#isBusinessHours()", List.of())).endsWith("and (#isBusinessHours())");
            assertThat(conditionOf("#isBusinessHours()", List.of(""))).endsWith("and (#isBusinessHours())");
            assertThat(conditionOf(Map.of(5L, "#isBusinessHours()"), missing)).endsWith("and (#isBusinessHours())");
        }

        @Test
        @DisplayName("a policy of templates is read back: its conditions stay whole expressions, its roles are found")
        void aPolicyOfTemplatesIsReadBack() {
            Role role = createRole("ROLE_USER");
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(role));

            assertThat(readBack("(hasAuthority('ROLE_USER')) and (#isBusinessHours())"))
                    .isEqualTo("#isBusinessHours()");
            assertThat(readBack("(hasAuthority('ROLE_USER') or hasAuthority('ROLE_OPS')) and (#isBusinessHours())"
                    + " and (hasIpAddress('192.168.1.0/24'))"))
                    .isEqualTo("(#isBusinessHours()) and (hasIpAddress('192.168.1.0/24'))");
            // As written before the templates were kept in parentheses.
            assertThat(readBack("(hasAuthority('ROLE_USER')) and #isBusinessHours()")).isEqualTo("#isBusinessHours()");
            assertThat(readBack("(hasAuthority('ROLE_USER')) and (hasIpAddress('10.0.0.0/8')) and (isAuthenticated())"))
                    .isEqualTo("(hasIpAddress('10.0.0.0/8')) and (isAuthenticated())");
        }

        private String readBack(String expression) {
            PolicyRule rule = PolicyRule.builder().build();
            rule.addCondition(PolicyCondition.builder().expression(expression).build());
            Policy policy = Policy.builder().id(9L).name("p").effect(Policy.Effect.ALLOW).build();
            policy.addRule(rule);
            when(policyRepository.findByIdWithDetails(9L)).thenReturn(Optional.of(policy));
            BusinessPolicyDto dto = service.getBusinessRuleForPolicy(9L);
            assertThat(dto.getRoleIds()).containsExactly(1L);
            return dto.getCustomConditionSpel();
        }
    }

    @Nested
    @DisplayName("authorizationManager.reload() called")
    class ReloadTests {

        @Test
        @DisplayName("Should call reload after create")
        void shouldCallReloadAfterCreate() {
            BusinessPolicyDto dto = createBasicDto();
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            service.createPolicyFromBusinessRule(dto);

            verify(authorizationManager).reload();
        }

        @Test
        @DisplayName("Should call reload after update")
        void shouldCallReloadAfterUpdate() {
            BusinessPolicyDto dto = createBasicDto();
            Role role = createRole("ROLE_USER");
            Permission perm = createPermission();

            Policy existingPolicy = Policy.builder().name("existing").effect(Policy.Effect.ALLOW).build();
            existingPolicy.setTargets(new HashSet<>());
            existingPolicy.setRules(new HashSet<>());

            when(policyRepository.findByIdWithDetails(10L)).thenReturn(Optional.of(existingPolicy));
            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            service.updatePolicyFromBusinessRule(10L, dto);

            verify(authorizationManager).reload();
        }
    }

    // =========================================================================
    // Source and ApprovalStatus tests
    // =========================================================================

    @Nested
    @DisplayName("Source and ApprovalStatus field setting")
    class SourceAndApprovalStatus {

        @Test
        @DisplayName("should default to MANUAL source when dto.source is null")
        void shouldDefaultToManual() {
            BusinessPolicyDto dto = createBasicDto();
            // dto.source is null by default
            Permission perm = createPermission();
            Role role = createRole("ROLE_USER");

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getSource()).isEqualTo(Policy.PolicySource.MANUAL);
            assertThat(result.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.NOT_REQUIRED);
        }

        @Test
        @DisplayName("should set PENDING when source is AI_GENERATED")
        void shouldSetPendingForAiGenerated() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setSource(Policy.PolicySource.AI_GENERATED);
            Permission perm = createPermission();
            Role role = createRole("ROLE_USER");

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getSource()).isEqualTo(Policy.PolicySource.AI_GENERATED);
            assertThat(result.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.PENDING);
        }

        @Test
        @DisplayName("should set PENDING when source is AI_EVOLVED")
        void shouldSetPendingForAiEvolved() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setSource(Policy.PolicySource.AI_EVOLVED);
            Permission perm = createPermission();
            Role role = createRole("ROLE_USER");

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getSource()).isEqualTo(Policy.PolicySource.AI_EVOLVED);
            assertThat(result.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.PENDING);
        }

        @Test
        @DisplayName("should keep NOT_REQUIRED when source is MANUAL explicitly")
        void shouldKeepNotRequiredForManual() {
            BusinessPolicyDto dto = createBasicDto();
            dto.setSource(Policy.PolicySource.MANUAL);
            Permission perm = createPermission();
            Role role = createRole("ROLE_USER");

            when(roleRepository.findAllById(dto.getRoleIds())).thenReturn(List.of(role));
            when(permissionRepository.findAllById(dto.getPermissionIds())).thenReturn(List.of(perm));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            setupRoleServiceMock(dto.getRoleIds());

            Policy result = service.createPolicyFromBusinessRule(dto);

            assertThat(result.getSource()).isEqualTo(Policy.PolicySource.MANUAL);
            assertThat(result.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.NOT_REQUIRED);
        }
    }

    @Nested
    @DisplayName("a policy made from a request in words")
    class ARequestInWords {

        private static final String REQUEST = "Nobody may use this outside business hours";

        private BusinessPolicyDto dto(Policy.Effect effect, String condition) {
            BusinessPolicyDto dto = createBasicDto();
            dto.setSourceType("MANUAL");
            dto.setManualTargetIdentifier("/app/items/**");
            dto.setRoleIds(Set.of());
            dto.setPermissionIds(Set.of());
            dto.setSource(Policy.PolicySource.AI_GENERATED);
            dto.setSourceRequest(REQUEST);
            dto.setEffect(effect);
            dto.setCustomConditionSpel(condition);
            return dto;
        }

        @Test
        @DisplayName("keeps the words it was made from, also when it is changed later without them")
        void keepsTheWords() {
            BusinessPolicyDto dto = dto(Policy.Effect.DENY, "!#isBusinessHours()");
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            Policy created = service.createPolicyFromBusinessRule(dto);

            assertThat(created.getSourceRequest()).isEqualTo(REQUEST);
            assertThat(created.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.PENDING);
            created.setId(7L);
            when(policyRepository.findByIdWithDetails(7L)).thenReturn(Optional.of(created));
            dto.setSourceRequest(null);
            dto.setSource(Policy.PolicySource.MANUAL);
            dto.setPermissionIds(Set.of(100L));
            Permission permission = createPermission();
            when(permissionRepository.findAllById(any())).thenReturn(List.of(permission));
            assertThat(service.updatePolicyFromBusinessRule(7L, dto).getSourceRequest()).isEqualTo(REQUEST);
        }

        @Test
        @DisplayName("may concern everyone: a deny policy, or an allow policy with a condition")
        void mayConcernEveryone() {
            Policy denied = service.previewPolicyFromBusinessRule(dto(Policy.Effect.DENY, null));
            assertThat(denied.getTargets()).singleElement()
                    .satisfies(target -> assertThat(target.getTargetIdentifier()).isEqualTo("/app/items/**"));

            Policy allowed = service.previewPolicyFromBusinessRule(dto(Policy.Effect.ALLOW, "isAuthenticated()"));
            assertThat(allowed.getRules()).flatExtracting(rule -> rule.getConditions().stream()
                    .map(PolicyCondition::getExpression).toList()).containsExactly("(isAuthenticated())");
        }

        @Test
        @DisplayName("may not allow without anybody or any condition, and without the words a role is asked for as before")
        void mayNotOpenAResource() {
            assertThatThrownBy(() -> service.previewPolicyFromBusinessRule(dto(Policy.Effect.ALLOW, null)))
                    .isInstanceOf(IllegalArgumentException.class).hasMessage("msg.policy.validation.select.required");
            BusinessPolicyDto withoutWords = dto(Policy.Effect.DENY, null);
            withoutWords.setSourceRequest(" ");
            assertThatThrownBy(() -> service.previewPolicyFromBusinessRule(withoutWords))
                    .isInstanceOf(IllegalArgumentException.class).hasMessage("msg.policy.validation.select.required");
        }
    }

    // -- Helper methods --

    /** A business rule changes the policies of every node, as a policy changed in the policy service does. */
    @Test
    @DisplayName("A business rule change is reloaded here and broadcast to the other nodes")
    void businessRuleChangeIsBroadcastToTheOtherNodes() {
        PolicyReloadBroadcaster broadcaster = mock(PolicyReloadBroadcaster.class);
        service.setPolicyReloadBroadcaster(broadcaster);
        BusinessPolicyDto dto = createBasicDto();
        dto.setPermissionIds(Collections.emptySet());
        typeAddress(dto);
        when(roleRepository.findAllById(dto.getRoleIds()))
                .thenReturn(List.of(Role.builder().id(1L).roleName("ROLE_ADMIN").build()));
        when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        when(policyRepository.findByIdWithDetails(7L)).thenReturn(Optional.of(Policy.builder().id(7L)
                .name("existing").effect(Policy.Effect.ALLOW).build()));

        service.createPolicyFromBusinessRule(dto);
        service.updatePolicyFromBusinessRule(7L, dto);

        InOrder order = inOrder(authorizationManager, broadcaster);
        order.verify(authorizationManager).reload();
        order.verify(broadcaster).broadcastReload();
        order.verify(authorizationManager).reload();
        order.verify(broadcaster).broadcastReload();
    }

    private BusinessPolicyDto createBasicDto() {
        BusinessPolicyDto dto = new BusinessPolicyDto();
        dto.setPolicyName("Test Policy");
        dto.setDescription("Test description");
        dto.setRoleIds(Set.of(1L));
        dto.setPermissionIds(Set.of(100L));
        dto.setEffect(Policy.Effect.ALLOW);
        return dto;
    }

    private static void typeAddress(BusinessPolicyDto dto) {
        dto.setSourceType("MANUAL");
        dto.setManualTargetIdentifier("/api/test");
    }

    private Permission createPermission() {
        Permission perm = mock(Permission.class);
        when(perm.getId()).thenReturn(100L);
        when(perm.getName()).thenReturn("URL_READ");
        ManagedResource mr = mock(ManagedResource.class);
        when(mr.getResourceType()).thenReturn(ManagedResource.ResourceType.URL);
        when(mr.getResourceIdentifier()).thenReturn("/api/test");
        when(mr.getHttpMethod()).thenReturn(null);
        when(perm.getManagedResource()).thenReturn(mr);
        return perm;
    }

    private Role createRole(String roleName) {
        Role role = mock(Role.class);
        when(role.getId()).thenReturn(1L);
        when(role.getRoleName()).thenReturn(roleName);
        when(role.getRolePermissions()).thenReturn(new HashSet<>());
        return role;
    }

    private void setupRoleServiceMock(Set<Long> roleIds) {
        for (Long roleId : roleIds) {
            Role role = createRole("ROLE_USER");
            role.setRolePermissions(new HashSet<>());
            when(roleService.getRole(roleId)).thenReturn(role);
        }
    }

    @Test
    @DisplayName("a policy of an expression guards the resources of the chosen permissions, and asks for the expression only")
    void aPolicyOfAnExpressionKeepsItsTargets() {
        SecuritySpel spel = mock(SecuritySpel.class);
        when(spel.getExpression()).thenReturn("isAuthenticated()");
        when(securitySpelRepository.findById(4L)).thenReturn(Optional.of(spel));
        Permission permission = createPermission();
        when(permissionRepository.findAllById(any())).thenReturn(List.of(permission));
        BusinessPolicyDto dto = createBasicDto();
        dto.setRoleIds(null);
        dto.setSpelId(4L);

        Policy policy = service.previewPolicyFromBusinessRule(dto);

        assertThat(policy.getTargets()).singleElement()
                .satisfies(target -> assertThat(target.getTargetIdentifier()).isEqualTo("/api/test"));
        assertThat(policy.getRules()).flatExtracting(rule -> rule.getConditions().stream()
                .map(condition -> condition.getExpression()).toList()).containsExactly("isAuthenticated()");
        verify(policyRepository, never()).save(any());
    }

    @Test
    @DisplayName("a typed address that cannot be read is refused")
    void aTypedAddressThatCannotBeReadIsRefused() {
        BusinessPolicyDto dto = createBasicDto();
        dto.setSourceType("MANUAL");
        dto.setManualTargetIdentifier("api/no-slash");

        assertThatThrownBy(() -> service.createPolicyFromBusinessRule(dto))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("msg.policy.validation.target.url.slash");
        verify(policyRepository, never()).save(any());
    }
}
