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

import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;

import java.util.List;

/**
 * What a draft would be saved as and whom it would let through.
 *
 * @param expression  the condition as it is saved; empty for a policy without one
 * @param situational whether the policy has conditions that depend on the request, so that two outcomes are shown
 * @param decisions   the outcome for each active role
 * @param notices     what the outcomes show that the draft does not say
 * @param policy      the values to save the policy with
 */
public record PolicyPreview(String expression, boolean situational, List<RoleDecision> decisions, List<String> notices,
                            BusinessPolicyDto policy) {

    /**
     * Whether a person who holds only this role gets through.
     *
     * @param named      whether the draft names the role
     * @param now        with the policies in force
     * @param whenMet    with the policy, when its conditions hold
     * @param whenNotMet with the policy, when they do not; null for a policy without such conditions
     */
    public record RoleDecision(Long roleId, String role, String description, boolean named, boolean now, boolean whenMet,
                               Boolean whenNotMet) {
    }
}
