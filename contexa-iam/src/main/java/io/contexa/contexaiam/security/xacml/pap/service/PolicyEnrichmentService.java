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

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyTranslator;
import lombok.RequiredArgsConstructor;

@RequiredArgsConstructor
public class PolicyEnrichmentService {

    private static final String MORE = "...";

    private final PolicyTranslator policyTranslator;

    /** A condition can be longer than its description may be; the whole of it is on the policy itself. */
    private static String shortened(String description) {
        return description == null || description.length() <= Policy.FRIENDLY_DESCRIPTION_MAX ? description
                : description.substring(0, Policy.FRIENDLY_DESCRIPTION_MAX - MORE.length()) + MORE;
    }

    public void enrichPolicyWithFriendlyDescription(Policy policy) {

        if (policy == null) {
            return;
        }
        
        String description = policyTranslator.translatePolicyToString(policy);
        policy.setFriendlyDescription(shortened(description));
    }
}
