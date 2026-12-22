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
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import io.contexa.contexaiam.domain.dto.ConditionDto;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.dto.RuleDto;
import io.contexa.contexaiam.domain.dto.TargetDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto;
import io.contexa.contexaiam.security.xacml.pap.dto.DuplicatePolicyDto.DuplicateType;
import io.contexa.contexaiam.security.xacml.pap.dto.FullValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto.Severity;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyNoteDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyValidationReport;
import io.contexa.contexaiam.security.xacml.prp.PolicyGeneration;
import java.util.List;
import java.util.Locale;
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
class PolicyValidationServiceTest {

    @Mock private PolicyConflictAnalyzer conflictAnalyzer;
    @Mock private PolicyDuplicateDetector duplicateDetector;
    @Mock private PolicyRepository policyRepository;
    @Mock private MessageSource messageSource;

    private PolicyValidationService service;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class)))
                .thenAnswer(inv -> {
                    String code = inv.getArgument(0);
                    return switch (code) {
                        case "msg.policy.validation.blocked.critical" -> "CRITICAL conflict detected with existing policy";
                        case "msg.policy.validation.blocked.duplicate" -> "Exact duplicate policy already exists";
                        default -> code;
                    };
                });
        service = new PolicyValidationService(conflictAnalyzer, duplicateDetector, policyRepository, messageSource);
    }

    private Policy buildPolicy(Long id, String name) {
        return Policy.builder().id(id).name(name).effect(Policy.Effect.ALLOW).priority(100).isActive(true).build();
    }

    @Nested
    @DisplayName("Single policy validation (validate)")
    class SingleValidation {

        @Test
        @DisplayName("canCreate=true without conflicts or duplicates")
        void noIssues() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of());
            when(duplicateDetector.detect(any(Policy.class))).thenReturn(List.of());

            PolicyValidationReport report = service.validate(buildPolicy(null, "safe"));

            assertThat(report.canCreate()).isTrue();
            assertThat(report.blockedReason()).isNull();
            assertThat(report.conflicts()).isEmpty();
            assertThat(report.duplicates()).isEmpty();
        }

        @Test
        @DisplayName("canCreate=false on a CRITICAL conflict")
        void criticalConflictBlocks() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of(
                    new PolicyConflictDto(null, "new", 1L, "existing",
                            "Exact conflict", Severity.CRITICAL)));
            when(duplicateDetector.detect(any(Policy.class))).thenReturn(List.of());

            PolicyValidationReport report = service.validate(buildPolicy(null, "blocked"));

            assertThat(report.canCreate()).isFalse();
            assertThat(report.blockedReason()).contains("CRITICAL");
        }

        @Test
        @DisplayName("canCreate=false on a HIGH conflict, as the creation refuses it")
        void highConflictBlocks() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of(
                    new PolicyConflictDto(null, "new", 1L, "existing",
                            "Wildcard overlap", Severity.HIGH)));
            when(duplicateDetector.detect(any(Policy.class))).thenReturn(List.of());

            PolicyValidationReport report = service.validate(buildPolicy(null, "warned"));

            assertThat(report.canCreate()).isFalse();
            assertThat(report.blockedReason()).isNotBlank();
        }

        @Test
        @DisplayName("canCreate=false on an EXACT duplicate")
        void exactDuplicateBlocks() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of());
            when(duplicateDetector.detect(any())).thenReturn(List.of(
                    new DuplicatePolicyDto("Exact duplicate: identical targets, conditions, and effect",
                            List.of(1L), "hash123")));

            PolicyValidationReport report = service.validate(buildPolicy(null, "dup"));

            assertThat(report.canCreate()).isFalse();
            assertThat(report.blockedReason()).contains("Exact duplicate");
        }

        @Test
        @DisplayName("canCreate=true on a SEMANTIC duplicate (warning only)")
        void semanticDuplicateAllows() {
            when(conflictAnalyzer.analyze(any())).thenReturn(List.of());
            when(duplicateDetector.detect(any())).thenReturn(List.of(
                    new DuplicatePolicyDto("Semantic duplicate: equivalent after SpEL normalization",
                            List.of(1L), "hash456", DuplicateType.SEMANTIC)));

            PolicyValidationReport report = service.validate(buildPolicy(null, "semantic-dup"));

            assertThat(report.canCreate()).isTrue();
            assertThat(report.hasWarnings()).isTrue();
        }
    }

    @Nested
    @DisplayName("What a policy does beside what its form says")
    class Notes {

        private final PolicyNoteDto note = new PolicyNoteDto(PolicyNoteDto.Code.METHOD_NOT_GUARDED, 1L, "p", "note");
        private final PolicyAdvisor advisor = mock(PolicyAdvisor.class);

        @BeforeEach
        void advise() {
            service.setPolicyAdvisor(advisor);
        }

        @Test
        @DisplayName("is told, and does not keep the policy from being saved")
        void isToldAndBlocksNothing() {
            Policy candidate = buildPolicy(null, "p");
            when(advisor.advise(candidate)).thenReturn(List.of(note));

            PolicyValidationReport report = service.validate(candidate);

            assertThat(report.notes()).containsExactly(note);
            assertThat(report.hasWarnings()).isTrue();
            assertThat(report.canCreate()).isTrue();
            assertThat(service.validate(candidate, List.of()).notes()).containsExactly(note);
        }

        @Test
        @DisplayName("is a WARNING of the whole system, and a CRITICAL conflict stays CRITICAL")
        void isAWarningOfTheSystem() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(buildPolicy(1L, "p")));
            when(advisor.notInForce(any())).thenReturn(List.of(note));

            assertThat(service.validateAll().healthStatus()).isEqualTo("WARNING");
            assertThat(service.validateAll().notes()).containsExactly(note);

            when(conflictAnalyzer.analyzeAll(any())).thenReturn(List.of(
                    new PolicyConflictDto(1L, "p", 2L, "other", "Exact match", Severity.CRITICAL)));
            assertThat(service.validateAll().healthStatus()).isEqualTo("CRITICAL");
        }
    }

    @Nested
    @DisplayName("Validation of every policy (validateAll)")
    class FullValidation {

        @Test
        @DisplayName("HEALTHY without policies")
        void emptyPolicies() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());

            FullValidationReport report = service.validateAll();

            assertThat(report.totalPolicies()).isEqualTo(0);
            assertThat(report.healthStatus()).isEqualTo("HEALTHY");
        }

        @Test
        @DisplayName("HEALTHY without conflicts")
        void noConflicts() {
            Policy p = buildPolicy(1L, "safe");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(p));
            when(conflictAnalyzer.analyzeAll(any())).thenReturn(List.of());
            when(duplicateDetector.detectAll(any())).thenReturn(List.of());

            FullValidationReport report = service.validateAll();

            assertThat(report.healthStatus()).isEqualTo("HEALTHY");
        }

        @Test
        @DisplayName("CRITICAL when a CRITICAL conflict exists")
        void criticalHealth() {
            Policy p = buildPolicy(1L, "conflict");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(p));
            when(conflictAnalyzer.analyzeAll(any())).thenReturn(List.of(
                    new PolicyConflictDto(1L, "conflict", 2L, "other",
                            "Exact match", Severity.CRITICAL)));
            when(duplicateDetector.detectAll(any())).thenReturn(List.of());

            FullValidationReport report = service.validateAll();

            assertThat(report.healthStatus()).isEqualTo("CRITICAL");
        }

        @Test
        @DisplayName("WARNING when only HIGH conflicts exist")
        void warningHealth() {
            Policy p = buildPolicy(1L, "warn");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(p));
            when(conflictAnalyzer.analyzeAll(any())).thenReturn(List.of(
                    new PolicyConflictDto(1L, "warn", 2L, "other",
                            "Wildcard", Severity.HIGH)));
            when(duplicateDetector.detectAll(any())).thenReturn(List.of());

            FullValidationReport report = service.validateAll();

            assertThat(report.healthStatus()).isEqualTo("WARNING");
        }

        @Test
        @DisplayName("A symmetric conflict is counted once (A vs B == B vs A)")
        void deduplicateSymmetricConflicts() {
            Policy p1 = buildPolicy(1L, "p1");
            Policy p2 = buildPolicy(2L, "p2");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(p1, p2));

            // Analysing p1 finds a conflict with p2, and analysing p2 finds one with p1 (symmetric)
            when(conflictAnalyzer.analyzeAll(List.of(p1, p2))).thenReturn(List.of(
                    new PolicyConflictDto(1L, "p1", 2L, "p2", "conflict", Severity.HIGH),
                    new PolicyConflictDto(2L, "p2", 1L, "p1", "conflict", Severity.HIGH)));
            when(duplicateDetector.detectAll(any())).thenReturn(List.of());

            FullValidationReport report = service.validateAll();

            assertThat(report.conflicts()).hasSize(1);
        }

        @Test
        @DisplayName("Inactive policies are left out of the validation")
        void skipInactive() {
            Policy inactive = buildPolicy(1L, "inactive");
            inactive.setIsActive(false);
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(inactive));

            FullValidationReport report = service.validateAll();

            assertThat(report.conflicts()).isEmpty();
        }
    }

    @Nested
    @DisplayName("What creating a policy needs")
    class RequiredFields {

        @Test
        @DisplayName("an empty policy form lacks a name, an effect and a target")
        void anEmptyFormLacksItsRequiredFields() {
            List<String> missing = service.missingForCreation(PolicyDto.builder().build());

            assertThat(missing).containsExactly("msg.policy.validation.name.required",
                    "msg.policy.validation.effect.required", "msg.policy.validation.target.required");
            PolicyValidationReport report = PolicyValidationService.blockedFor(missing);
            assertThat(report.canCreate()).isFalse();
            assertThat(report.blockedReason()).contains("msg.policy.validation.name.required");
        }

        @Test
        @DisplayName("a condition the validator refuses is named too, and a complete form lacks nothing")
        void aRefusedConditionIsNamed() {
            PolicyDto dto = PolicyDto.builder().name("p").effect(Policy.Effect.ALLOW)
                    .targets(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/x").build()))
                    .rules(List.of(new RuleDto("r", List.of(new ConditionDto("#notAFunction()",
                            PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)))))
                    .build();

            assertThat(service.missingForCreation(dto)).hasSize(1);
            dto.getRules().get(0).getConditions().get(0).setExpression("hasRole('USER')");
            assertThat(service.missingForCreation(dto)).isEmpty();
        }

        @Test
        @DisplayName("a quick policy needs a name, an effect and something chosen")
        void aQuickPolicyNeedsSomethingChosen() {
            assertThat(service.missingForQuickCreation(null, Policy.Effect.ALLOW, false)).containsExactly(
                    "msg.policy.validation.name.required", "msg.policy.validation.select.required");
            assertThat(service.missingForQuickCreation("q", Policy.Effect.ALLOW, true)).isEmpty();
        }
    }

    @Nested
    @DisplayName("The dashboard report")
    class DashboardReport {

        @Test
        @DisplayName("is worked out once until the policies are reloaded, then again")
        void isKeptUntilThePoliciesAreReloaded() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(buildPolicy(1L, "p")));

            FullValidationReport first = service.validateAllForDashboard();
            FullValidationReport second = service.validateAllForDashboard();
            PolicyGeneration.advance();
            FullValidationReport third = service.validateAllForDashboard();

            assertThat(second).isSameAs(first);
            assertThat(third).isNotSameAs(first);
            verify(policyRepository, times(2)).findAllWithDetails();
        }
    }
}
