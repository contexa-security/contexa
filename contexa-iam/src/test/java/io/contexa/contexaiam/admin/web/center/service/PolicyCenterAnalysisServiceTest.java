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

import io.contexa.contexaiam.admin.web.center.dto.*;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.*;
import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyMatrixService;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyValidationService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.security.xacml.pap.dto.*;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@DisplayName("PolicyCenterAnalysisService")
class PolicyCenterAnalysisServiceTest {

    @Mock private PolicyService policyService;
    @Mock private PolicyValidationService policyValidationService;
    @Mock private BusinessPolicyService businessPolicyService;
    @Mock private PolicyMatrixService policyMatrixService;

    @InjectMocks
    private PolicyCenterAnalysisService service;

    @Test
    @DisplayName("getValidationReport should delegate to policyValidationService")
    void getValidationReport() {
        when(policyValidationService.validateAll()).thenReturn(mock(FullValidationReport.class));

        PolicyFullValidationResponse report = service.getValidationReport();

        assertThat(report).isNotNull();
        verify(policyValidationService).validateAll();
    }

    @Test
    @DisplayName("validatePolicy should delegate to policyService")
    void validatePolicy() {
        PolicyCenterPolicyRequest request = new PolicyCenterPolicyRequest();
        request.setName("P1");
        request.setEffect("ALLOW");
        request.setTargets(Collections.emptyList());

        when(policyService.validateBeforeCreate(any())).thenReturn(mock(PolicyValidationReport.class));

        PolicyValidationResponse res = service.validatePolicy(request);

        assertThat(res).isNotNull();
        verify(policyService).validateBeforeCreate(any());
    }

    @Nested
    @DisplayName("validateQuickPolicy")
    class ValidateQuickPolicy {

        private QuickPolicyRequest request() {
            QuickPolicyRequest request = new QuickPolicyRequest();
            request.setPolicyName("QP");
            request.setEffect(Policy.Effect.ALLOW);
            request.setSourceType("PERMISSION");
            request.setRoleIds(Set.of(3L));
            request.setPermissionIds(Set.of(10L));
            return request;
        }

        @Test
        @DisplayName("validates the very policy the creation would build")
        void validatesWhatWouldBeCreated() {
            Policy built = Policy.builder().name("QP").build();
            when(businessPolicyService.previewPolicyFromBusinessRule(any(BusinessPolicyDto.class))).thenReturn(built);
            when(policyValidationService.validate(built)).thenReturn(mock(PolicyValidationReport.class));

            service.validateQuickPolicy(request());

            verify(businessPolicyService).previewPolicyFromBusinessRule(argThat(dto ->
                    dto.getPolicyName().equals("QP") && dto.getRoleIds().contains(3L)
                            && dto.getPermissionIds().contains(10L)));
            verify(policyValidationService).validate(same(built));
        }

        @Test
        @DisplayName("says what the creation would refuse instead of passing it")
        void saysWhatTheCreationWouldRefuse() {
            when(businessPolicyService.previewPolicyFromBusinessRule(any(BusinessPolicyDto.class)))
                    .thenThrow(new IllegalArgumentException("no such role"));

            PolicyValidationResponse response = service.validateQuickPolicy(request());

            assertThat(response.canCreate()).isFalse();
            verify(policyValidationService, never()).validate(any());
        }

        @Test
        @DisplayName("builds nothing while something needed is missing")
        void buildsNothingWhileSomethingIsMissing() {
            when(policyValidationService.missingForQuickCreation(any(), any(), anyBoolean()))
                    .thenReturn(List.of("name"));

            assertThat(service.validateQuickPolicy(request()).canCreate()).isFalse();
            verifyNoInteractions(businessPolicyService);
        }
    }

    @Test
    @DisplayName("an AI policy is checked together with the words it was made from and the condition it is saved with")
    void validateAIPolicy() {
        PolicyRule rule = PolicyRule.builder().build();
        rule.addCondition(PolicyCondition.builder().expression("hasAuthority('ROLE_FINANCE')").build());
        Policy policy = Policy.builder().id(1L).name("Items - finance").effect(Policy.Effect.ALLOW)
                .sourceRequest("Only the finance team may view this").build();
        policy.addRule(rule);
        when(policyService.validateAIPolicy(1L)).thenReturn(new AIPolicyValidationReport(List.of(), true, null));
        when(policyService.findById(1L)).thenReturn(policy);

        PolicyAiValidationResponse response = service.validateAIPolicy(1L);

        assertThat(response).isEqualTo(new PolicyAiValidationResponse(List.of(), true, null, 1L, "Items - finance", "ALLOW",
                "Only the finance team may view this", "hasAuthority('ROLE_FINANCE')"));
    }

    @Test
    @DisplayName("simulate should delegate to policyService")
    void simulate() {
        PolicySimulationRequest request = new PolicySimulationRequest();
        request.setCandidatePolicy(new PolicyCenterPolicyRequest());
        request.setTestCases(Collections.emptyList());

        when(policyService.simulate(any(), any())).thenReturn(mock(SimulationReport.class));

        PolicySimulationResponse res = service.simulate(request);

        assertThat(res).isNotNull();
        verify(policyService).simulate(any(), any());
    }

    @Test
    @DisplayName("analyzeImpact should delegate to policyService")
    void analyzeImpact() {
        PolicyCenterPolicyRequest request = new PolicyCenterPolicyRequest();
        request.setTargets(Collections.emptyList());

        when(policyService.analyzeImpact(any())).thenReturn(mock(PolicyImpactReport.class));

        PolicyImpactResponse res = service.analyzeImpact(request);

        assertThat(res).isNotNull();
        verify(policyService).analyzeImpact(any());
    }

    @Test
    @DisplayName("getMatrix should delegate to policyMatrixService")
    void getMatrix() {
        when(policyMatrixService.generateMatrix("r", "role")).thenReturn(mock(PolicyMatrixReport.class));

        PolicyMatrixResponse res = service.getMatrix("r", "role");

        assertThat(res).isNotNull();
        verify(policyMatrixService).generateMatrix("r", "role");
    }
}
