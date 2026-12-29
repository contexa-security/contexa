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
package io.contexa.contexacore.monitoring.zerotrust;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter.AnalysisFailure;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** What the application's own monitoring reads of the decisions of a node. */
class ZeroTrustDecisionMetricsTest {

    private final SimpleMeterRegistry registry = new SimpleMeterRegistry();

    @Test
    void theDecisionsTheFailuresAndTheLineAreRead() {
        AiSecurityDecisionObservationWriter writer = mock(AiSecurityDecisionObservationWriter.class);
        when(writer.decisions("ENFORCE", ZeroTrustAction.BLOCK)).thenReturn(3L);
        when(writer.decisions("SHADOW", ZeroTrustAction.BLOCK)).thenReturn(1L);
        when(writer.failures(AnalysisFailure.TIMEOUT)).thenReturn(2L);
        SecurityPlaneAgent agent = mock(SecurityPlaneAgent.class);
        when(agent.analysesInProgress()).thenReturn(4);
        when(agent.analysisLineBound()).thenReturn(10_000);
        when(agent.analysesLeftOut()).thenReturn(5L);

        new ZeroTrustDecisionMetrics(writer, agent).bindTo(registry);

        assertThat(decisions("BLOCK", "ENFORCE")).isEqualTo(3);
        assertThat(decisions("BLOCK", "SHADOW")).isEqualTo(1);
        assertThat(decisions("ALLOW", "ENFORCE")).isZero();
        assertThat(registry.get(ZeroTrustDecisionMetrics.FAILURES).tag("kind", "timeout").functionCounter().count())
                .isEqualTo(2);
        assertThat(registry.get(ZeroTrustDecisionMetrics.FAILURES).functionCounters())
                .hasSize(AnalysisFailure.values().length);
        assertThat(registry.get(ZeroTrustDecisionMetrics.LINE).gauge().value()).isEqualTo(4);
        assertThat(registry.get(ZeroTrustDecisionMetrics.LINE_LIMIT).gauge().value()).isEqualTo(10_000);
        assertThat(registry.get(ZeroTrustDecisionMetrics.LEFT_OUT).functionCounter().count()).isEqualTo(5);
    }

    @Test
    void whatTheApplicationDoesNotHaveIsLeftOut() {
        new ZeroTrustDecisionMetrics(null, null).bindTo(registry);

        assertThat(registry.getMeters()).isEmpty();
    }

    private double decisions(String action, String mode) {
        return registry.get(ZeroTrustDecisionMetrics.DECISIONS).tag("action", action).tag("mode", mode)
                .functionCounter().count();
    }
}
