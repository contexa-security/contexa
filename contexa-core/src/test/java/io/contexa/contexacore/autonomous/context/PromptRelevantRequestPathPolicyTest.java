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
package io.contexa.contexacore.autonomous.context;

import io.contexa.contexacore.autonomous.context.policy.PromptRelevantRequestPathPolicy;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PromptRelevantRequestPathPolicyTest {

    @Test
    @DisplayName("Test screens and MFA helper paths must not be prompt-relevant paths that consume the novelty judgment")
    void shouldTreatTestAndMfaPathsAsNoise() {
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/admin/test/security")).isFalse();
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/customLogin")).isFalse();
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/admin/mfa/login")).isFalse();
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/admin/login/mfa-ott")).isFalse();
    }

    @Test
    @DisplayName("Protected resource paths must stay prompt-relevant paths")
    void shouldKeepProtectedResourcePathsRelevant() {
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/admin/api/security-test/sensitive/resource-001")).isTrue();
        assertThat(PromptRelevantRequestPathPolicy.isPromptRelevantPath("/admin/api/security-test/critical/resource-001")).isTrue();
    }
}
