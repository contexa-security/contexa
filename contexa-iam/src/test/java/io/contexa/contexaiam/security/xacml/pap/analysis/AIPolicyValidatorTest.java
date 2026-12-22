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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pap.dto.AIPolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.AIPolicyValidationReport.CheckResult;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class AIPolicyValidatorTest {

    @Mock private RoleRepository roleRepository;
    @Mock private PermissionRepository permissionRepository;
    @Mock private PolicyConflictAnalyzer conflictAnalyzer;
    @Mock private PolicyDuplicateDetector duplicateDetector;
    @Mock private MessageSource messageSource;

    private AIPolicyValidator validator;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class))).thenAnswer(inv -> inv.getArgument(0));
        validator = new AIPolicyValidator(roleRepository, permissionRepository,
                conflictAnalyzer, duplicateDetector, messageSource);
        when(conflictAnalyzer.analyze(any())).thenReturn(List.of());
        when(duplicateDetector.detect(any())).thenReturn(List.of());
    }

    private Policy buildPolicy(String condition) {
        Policy policy = Policy.builder().name("ai-test").effect(Policy.Effect.ALLOW)
                .priority(100).source(Policy.PolicySource.AI_GENERATED).build();
        PolicyTarget target = PolicyTarget.builder().policy(policy)
                .targetType("URL").targetIdentifier("/api/test").build();
        policy.getTargets().add(target);
        PolicyRule rule = PolicyRule.builder().policy(policy).build();
        PolicyCondition cond = PolicyCondition.builder().rule(rule).expression(condition).build();
        rule.setConditions(Set.of(cond));
        policy.getRules().add(rule);
        return policy;
    }

    // ── 1. Reference integrity ──────────────────────────────────

    @Nested
    @DisplayName("Reference integrity validation")
    class ReferentialIntegrity {

        @Test
        @DisplayName("PASS when every referenced role exists")
        void allRolesExist() {
            when(roleRepository.findByRoleName("ROLE_ADMIN")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_ADMIN')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Referential Integrity".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.PASS);
        }

        @Test
        @DisplayName("FAIL when a referenced role does not exist")
        void missingRole() {
            when(roleRepository.findByRoleName("ROLE_NONEXISTENT")).thenReturn(Optional.empty());
            Policy policy = buildPolicy("hasAuthority('ROLE_NONEXISTENT')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Referential Integrity".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.FAIL);
            assertThat(report.canApprove()).isFalse();
        }

        @Test
        @DisplayName("the authority a role without the ROLE_ prefix gives is a role that exists")
        void theAuthorityOfARoleWithoutThePrefixExists() {
            when(roleRepository.findByRoleName("ROLE_O'NEIL")).thenReturn(Optional.empty());
            when(roleRepository.findAllGrantingAuthority("ROLE_O'NEIL")).thenReturn(List.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_O''NEIL')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Referential Integrity".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.PASS);
        }

        @Test
        @DisplayName("a permission named in lower case, asked for as it is granted, is a permission that exists")
        void aPermissionInLowerCaseExists() {
            when(permissionRepository.findAllByNameIn(Set.of("ORDERS.EXPORT"))).thenReturn(List.of(new Permission()));
            Policy policy = buildPolicy("hasAuthority('ORDERS.EXPORT')");

            assertThat(validator.validate(policy).canApprove()).isTrue();
        }

        @Test
        @DisplayName("FAIL when a referenced permission does not exist")
        void missingPermission() {
            when(permissionRepository.findByName("PERM_MISSING")).thenReturn(Optional.empty());
            Policy policy = buildPolicy("hasAuthority('PERM_MISSING')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isFalse();
        }
    }

    // ── 2. Conflict check ───────────────────────────────────────

    @Nested
    @DisplayName("Conflict check")
    class ConflictCheck {

        @Test
        @DisplayName("PASS without conflicts")
        void noConflicts() {
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Conflict Check".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.PASS);
        }

        @Test
        @DisplayName("FAIL on a CRITICAL conflict")
        void criticalConflict() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of(
                    new PolicyConflictDto(null, "ai", 1L, "existing", "conflict",
                            PolicyConflictDto.Severity.CRITICAL)));
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isFalse();
        }

        @Test
        @DisplayName("WARNING when there are only HIGH conflicts")
        void highConflictWarning() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of(
                    new PolicyConflictDto(null, "ai", 1L, "existing", "overlap",
                            PolicyConflictDto.Severity.HIGH)));
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isTrue();
            assertThat(report.hasWarnings()).isTrue();
        }
    }

    // ── 3. Duplicate check ──────────────────────────────────────

    @Nested
    @DisplayName("Duplicate check")
    class DuplicateCheck {

        @Test
        @DisplayName("FAIL on an EXACT duplicate")
        void exactDuplicate() {
            when(duplicateDetector.detect(any())).thenReturn(List.of(
                    new DuplicatePolicyDto("exact", List.of(1L), "hash",
                            DuplicatePolicyDto.DuplicateType.EXACT)));
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isFalse();
        }

        @Test
        @DisplayName("WARNING when there are only SEMANTIC duplicates")
        void semanticDuplicateWarning() {
            when(duplicateDetector.detect(any())).thenReturn(List.of(
                    new DuplicatePolicyDto("semantic", List.of(1L), "hash",
                            DuplicatePolicyDto.DuplicateType.SEMANTIC)));
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isTrue();
            assertThat(report.hasWarnings()).isTrue();
        }
    }

    // ── 4. Risky patterns ───────────────────────────────────────

    @Nested
    @DisplayName("Risky pattern check")
    class DangerousPatterns {

        @Test
        @DisplayName("permitAll + ALLOW effect -> WARNING")
        void permitAllWarning() {
            Policy policy = buildPolicy("permitAll");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Dangerous Patterns".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.WARNING);
        }

        @Test
        @DisplayName("isAuthenticated() used alone -> WARNING")
        void isAuthenticatedAloneWarning() {
            Policy policy = buildPolicy("isAuthenticated()");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Dangerous Patterns".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.WARNING);
        }

        @Test
        @DisplayName("DENY effect + permitAll condition blocks all access -> WARNING")
        void denyWithPermitAllWarning() {
            Policy policy = buildPolicy("permitAll");
            policy.setEffect(Policy.Effect.DENY);

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Dangerous Patterns".equals(i.checkName()))
                    .findFirst().get().detail()).contains("msg.policy.ai.check.danger.denyall");
        }

        @Test
        @DisplayName("DENY effect + denyAll condition never applies, so there is no blocking warning")
        void denyWithDenyAllIsNotBlockAllWarning() {
            Policy policy = buildPolicy("denyAll");
            policy.setEffect(Policy.Effect.DENY);

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Dangerous Patterns".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.PASS);
        }

        @Test
        @DisplayName("A normal condition is PASS")
        void normalConditionPass() {
            when(roleRepository.findByRoleName("ROLE_ADMIN")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_ADMIN')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.items().stream()
                    .filter(i -> "Dangerous Patterns".equals(i.checkName()))
                    .findFirst().get().result()).isEqualTo(CheckResult.PASS);
        }
    }

    // ── 5. Passing every check ──────────────────────────────────

    @Nested
    @DisplayName("Every check passes")
    class AllPass {

        @Test
        @DisplayName("canApprove=true when every check is PASS")
        void allPassCanApprove() {
            when(roleRepository.findByRoleName("ROLE_USER")).thenReturn(Optional.of(new Role()));
            Policy policy = buildPolicy("hasAuthority('ROLE_USER')");

            AIPolicyValidationReport report = validator.validate(policy);

            assertThat(report.canApprove()).isTrue();
            assertThat(report.blockedReason()).isNull();
            assertThat(report.items()).hasSize(5);
            assertThat(report.items()).allMatch(i -> i.result() != CheckResult.FAIL);
        }
    }
}
