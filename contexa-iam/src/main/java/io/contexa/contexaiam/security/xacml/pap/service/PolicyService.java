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

import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyConflictDto;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyDeletionImpact;
import io.contexa.contexaiam.security.xacml.pap.dto.AIPolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationTestCase;
import io.contexa.contexacommon.entity.Permission;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

public interface PolicyService {
    List<Policy> getAllPolicies();
    Page<Policy> searchPolicies(String keyword, Pageable pageable);
    Page<Policy> searchPolicies(String keyword, Policy.ApprovalStatus approvalStatus, Boolean activeFilter, Pageable pageable);

    /** As {@link #searchPolicies(String, Policy.ApprovalStatus, Boolean, Pageable)}, of the policies of the IDs only. */
    Page<Policy> searchPolicies(String keyword, Policy.ApprovalStatus approvalStatus, Boolean activeFilter,
                                Collection<Long> onlyIds, Pageable pageable);
    Policy findById(Long id);

    /** The policy with its targets and rules, or empty when there is none: a lookup that throws nothing. */
    Optional<Policy> findPolicy(Long id);

    Policy createPolicy(PolicyDto policyDto);
    void updatePolicy(PolicyDto policyDto);
    void deletePolicy(Long id);
    void deletePolicy(Long id, String changeReason);

    /** What {@link #deletePolicy(Long, String)} would take with the policy, as things stand now. */
    PolicyDeletionImpact deletionImpact(Long id);

    /**
     * Deletes a role's automatic policy that has nothing left to target, keeping the permissions and their links
     * to the resources: a resource no other policy targets goes back from POLICY_CONNECTED to PERMISSION_CREATED.
     * Deleting a role keeps the cleanup of {@link #deletePolicy(Long, String)}.
     */
    void deleteAutomaticPolicy(Long id, String changeReason);
    void synchronizePolicyForPermission(Permission permission);
    void approvePolicy(Long id, String approver);
    void rejectPolicy(Long id, String rejector);
    List<PolicyConflictDto> detectConflicts(PolicyDto policyDto);

    /** Why the policy cannot be saved as it is written, apart from a conflict; empty when nothing of it is refused. */
    default Optional<String> refusalOf(PolicyDto policyDto) {
        return Optional.empty();
    }

    PolicyValidationReport validateBeforeCreate(PolicyDto policyDto);
    List<PolicyVersion> getVersions(Long policyId);
    Policy rollbackPolicy(Long policyId, int versionNumber, String reason);
    PolicyImpactReport analyzeImpact(PolicyDto policyDto);
    SimulationReport simulate(PolicyDto candidatePolicy, List<SimulationTestCase> testCases);
    AIPolicyValidationReport validateAIPolicy(Long policyId);
}