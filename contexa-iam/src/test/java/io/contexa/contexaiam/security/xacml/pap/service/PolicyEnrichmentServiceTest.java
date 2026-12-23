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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** A policy is saved with the description its column can hold, however long its condition is. */
class PolicyEnrichmentServiceTest {

    private final PolicyTranslator translator = mock(PolicyTranslator.class);
    private final PolicyEnrichmentService service = new PolicyEnrichmentService(translator);

    @Test
    @DisplayName("a description longer than its column ends in an ellipsis, and one at the limit is kept whole")
    void aLongDescriptionIsShortened() {
        assertThat(describedAs("d".repeat(Policy.FRIENDLY_DESCRIPTION_MAX + 1)))
                .hasSize(Policy.FRIENDLY_DESCRIPTION_MAX).endsWith("d...");
        assertThat(describedAs("d".repeat(Policy.FRIENDLY_DESCRIPTION_MAX)))
                .hasSize(Policy.FRIENDLY_DESCRIPTION_MAX).endsWith("dddd");
        assertThat(describedAs(null)).isNull();
    }

    private String describedAs(String description) {
        when(translator.translatePolicyToString(any())).thenReturn(description);
        Policy policy = new Policy();
        service.enrichPolicyWithFriendlyDescription(policy);
        return policy.getFriendlyDescription();
    }
}
