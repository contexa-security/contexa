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
package io.contexa.contexacore.autonomous.agent;

import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class ReadOnlyAgentScopeNarrowerFallbackTest {

    private final ReadOnlyAgentScopeNarrower narrower = new ReadOnlyAgentScopeNarrower(Duration.ofHours(1), 0.70);
    private final ZeroTrustSubject agent = new ZeroTrustSubject(null, "S2018006", SubjectKind.DELEGATED_AGENT,
            "SVC_AGT_APR05", "del-1");

    @Test
    @DisplayName("Technical fallback CHALLENGE when the model is unreachable does not narrow agent scope for an hour")
    void technicalFallbackChallengeDoesNotNarrowScope() {
        ProcessingResult fallback = ProcessingResult.builder()
                .action("CHALLENGE")
                .llmDecisionPresent(false)
                .technicalFallbackApplied(true)
                .technicalFallbackReason("Model server unreachable")
                .build();

        assertThat(narrower.narrowing(agent, null, fallback)).isEmpty();
    }

    @Test
    @DisplayName("A genuine model CHALLENGE narrows the agent to READ as designed")
    void genuineModelChallengeStillNarrowsToRead() {
        ProcessingResult modelChallenge = ProcessingResult.builder()
                .action("CHALLENGE")
                .llmDecisionPresent(true)
                .technicalFallbackApplied(false)
                .riskScore(0.55)
                .build();

        Optional<AgentScopeNarrower.Narrowing> result = narrower.narrowing(agent, null, modelChallenge);
        assertThat(result).isPresent();
        assertThat(result.get().allowed()).containsExactly(ActionFamily.READ);
        assertThat(result.get().reason()).contains("0.55");
    }
}
