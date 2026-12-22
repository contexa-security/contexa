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

import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;

public interface BusinessPolicyService {

    Policy createPolicyFromBusinessRule(BusinessPolicyDto dto);

    /**
     * The policy {@link #createPolicyFromBusinessRule} would save, not saved: what a check before the creation looks at.
     *
     * @throws IllegalArgumentException when the creation would be refused for what the rule says
     */
    Policy previewPolicyFromBusinessRule(BusinessPolicyDto dto);

    Policy updatePolicyFromBusinessRule(Long policyId, BusinessPolicyDto dto);

    BusinessPolicyDto getBusinessRuleForPolicy(Long policyId);

    BusinessPolicyDto translatePolicyToBusinessRule(Long policyId);

}
