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

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import org.mockito.ArgumentCaptor;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.repository.PolicyTemplateRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.VisualPolicyDto;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.modelmapper.ModelMapper;
import tools.jackson.databind.ObjectMapper;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyBuilderServiceImplTest {

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private UserRepository userRepository;

    @Mock
    private PermissionRepository permissionRepository;

    @Mock
    private PolicyTemplateRepository policyTemplateRepository;

    @Mock
    private PolicyService policyService;

    @Mock
    private ModelMapper modelMapper;

    @Mock
    private ObjectMapper objectMapper;

    @Mock
    private PolicyConflictAnalyzer policyConflictAnalyzer;

    private PolicyBuilderServiceImpl service;

    @BeforeEach
    void setUp() {
        service = new PolicyBuilderServiceImpl(
                policyRepository, userRepository, permissionRepository,
                policyTemplateRepository, policyService, modelMapper, objectMapper,
                policyConflictAnalyzer);
    }

    @Nested
    @DisplayName("Converting visual components into a policy")
    class VisualToPolicyTests {

        @Test
        @DisplayName("Creates a policy from visual components holding subjects and permissions")
        void shouldBuildPolicyFromVisualComponents() {
            Permission perm = mock(Permission.class);
            when(perm.getName()).thenReturn("URL_READ_USERS");
            ManagedResource mr = mock(ManagedResource.class);
            when(mr.getResourceType()).thenReturn(ManagedResource.ResourceType.URL);
            when(mr.getResourceIdentifier()).thenReturn("/api/users");
            when(mr.getHttpMethod()).thenReturn(null);
            when(perm.getManagedResource()).thenReturn(mr);

            when(permissionRepository.findAllById(Set.of(1L))).thenReturn(List.of(perm));

            Policy expectedPolicy = Policy.builder().name("visual-policy").effect(Policy.Effect.ALLOW).build();
            when(modelMapper.map(any(Policy.class), eq(PolicyDto.class))).thenReturn(new PolicyDto());
            when(policyService.createPolicy(any())).thenReturn(expectedPolicy);

            VisualPolicyDto dto = new VisualPolicyDto(
                    "visual-policy",
                    "Visual policy description",
                    Policy.Effect.ALLOW,
                    Set.of(new VisualPolicyDto.SubjectIdentifier(10L, "ROLE")),
                    Set.of(new VisualPolicyDto.PermissionIdentifier(1L)),
                    Set.of()
            );

            Policy result = service.buildPolicyFromVisualComponents(dto);

            assertThat(result).isNotNull();
            verify(policyService).createPolicy(any());
        }

        @Test
        @DisplayName("a subject type and a permission named to end their literal are each asked for as they are")
        void namesThatWouldEndTheirLiteralAreAskedForAsTheyAre() {
            String name = AuthorityProbe.ALWAYS_TRUE_NAME;
            Permission perm = mock(Permission.class);
            when(perm.getName()).thenReturn(name);
            when(perm.getManagedResource()).thenReturn(null);
            when(permissionRepository.findAllById(Set.of(5L))).thenReturn(List.of(perm));
            when(modelMapper.map(any(Policy.class), eq(PolicyDto.class))).thenReturn(new PolicyDto());
            when(policyService.createPolicy(any())).thenReturn(Policy.builder().name("p").effect(Policy.Effect.ALLOW).build());

            service.buildPolicyFromVisualComponents(new VisualPolicyDto(
                    "p", "desc", Policy.Effect.ALLOW,
                    Set.of(new VisualPolicyDto.SubjectIdentifier(10L, name)),
                    Set.of(new VisualPolicyDto.PermissionIdentifier(5L)),
                    Set.of()));

            ArgumentCaptor<Policy> captor = ArgumentCaptor.forClass(Policy.class);
            verify(modelMapper).map(captor.capture(), eq(PolicyDto.class));
            List<String> expressions = captor.getValue().getRules().iterator().next().getConditions().stream()
                    .map(PolicyCondition::getExpression)
                    .toList();
            assertThat(expressions).hasSize(1);
            String expression = expressions.get(0);
            AuthorityProbe.Outcome nobody = AuthorityProbe.evaluate(expression, "R&D", "Ops", "Ops_10");
            assertThat(nobody.granted()).as(expression).isFalse();
            assertThat(nobody.asked()).as(expression).hasSize(1).first().asString().startsWith(name);
            // the subject alone is not enough, whatever the target: the permission is asked for too
            AuthorityProbe.Outcome subjectOnly = AuthorityProbe.evaluate(expression, name + "_10");
            assertThat(subjectOnly.granted()).as(expression).isFalse();
            assertThat(subjectOnly.asked()).as(expression).containsExactly(name + "_10", name);
            assertThat(AuthorityProbe.evaluate(expression, name + "_10", name).granted()).as(expression).isTrue();
        }

        @Test
        @DisplayName("Creates a rule holding the SpEL expression for the subjects and permissions")
        void shouldCreateRuleWithSpelExpressions() {
            Permission perm = mock(Permission.class);
            when(perm.getName()).thenReturn("URL_WRITE");
            when(perm.getManagedResource()).thenReturn(null);

            when(permissionRepository.findAllById(Set.of(5L))).thenReturn(List.of(perm));
            when(modelMapper.map(any(Policy.class), eq(PolicyDto.class))).thenReturn(new PolicyDto());
            when(policyService.createPolicy(any())).thenAnswer(inv -> {
                PolicyDto dto = inv.getArgument(0);
                return Policy.builder().name("test").effect(Policy.Effect.ALLOW).build();
            });

            VisualPolicyDto dto = new VisualPolicyDto(
                    "test-policy", "desc", Policy.Effect.ALLOW,
                    Set.of(new VisualPolicyDto.SubjectIdentifier(1L, "USER")),
                    Set.of(new VisualPolicyDto.PermissionIdentifier(5L)),
                    Set.of()
            );

            service.buildPolicyFromVisualComponents(dto);

            verify(policyService).createPolicy(any());
        }
    }

    @Nested
    @DisplayName("Conflict detection delegation")
    class ConflictDetectionTests {

        @Test
        @DisplayName("detectConflicts delegates to PolicyConflictAnalyzer")
        void shouldDelegateToAnalyzer() {
            Policy newPolicy = Policy.builder()
                    .id(2L).name("deny-policy").effect(Policy.Effect.DENY).build();
            newPolicy.setTargets(Set.of(PolicyTarget.builder()
                    .targetType("URL").targetIdentifier("/api/users").build()));

            service.detectConflicts(newPolicy);

            verify(policyConflictAnalyzer).analyze(newPolicy);
        }
    }
}
