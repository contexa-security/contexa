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
package io.contexa.contexaiam.security.xacml.pap.dto;

import java.util.List;

/**
 * A policy that can go without changing a decision, and the one that decides in its place.
 *
 * @param reason              what is said to the administrator, with the names of both
 * @param policyIds           the policy that can go and the one to keep, without one that is not saved yet
 * @param policySignature     the signature of the policy to keep
 * @param redundantPolicyId   the policy that can go, null for one that is not saved yet
 * @param redundantPolicyName the name of the policy that can go
 * @param keptPolicyId        the policy to keep
 * @param keptPolicyName      the name of the policy to keep
 */
public record DuplicatePolicyDto(String reason, List<Long> policyIds, String policySignature,
                                  DuplicateType type, Long redundantPolicyId, String redundantPolicyName,
                                  Long keptPolicyId, String keptPolicyName) {

    public enum DuplicateType {
        EXACT,
        SEMANTIC,
        SUBSET,
        HIERARCHY_SUBSUME
    }

    public DuplicatePolicyDto(String reason, List<Long> policyIds, String policySignature) {
        this(reason, policyIds, policySignature, DuplicateType.EXACT);
    }

    public DuplicatePolicyDto(String reason, List<Long> policyIds, String policySignature, DuplicateType type) {
        this(reason, policyIds, policySignature, type, null, null, null, null);
    }
}