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
package io.contexa.autoconfigure.core.autonomous;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The decisions and the line of the analyses are published to the application's own registry when it has one, and an
 * application without a registry starts as before.
 */
class DecisionMetricsWiringTest {

    private final AiSecurityDecisionObservationWriter writer = mock(AiSecurityDecisionObservationWriter.class);
    private final SecurityPlaneAgent agent = mock(SecurityPlaneAgent.class);
    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(CoreAutonomousEventAutoConfiguration.DecisionMetricsConfiguration.class)
            .withBean(AiSecurityDecisionObservationWriter.class, () -> writer)
            .withBean(SecurityPlaneAgent.class, () -> agent);

    @Test
    void theDecisionsArePublishedToTheApplicationsRegistry() {
        when(writer.decisions("ENFORCE", ZeroTrustAction.BLOCK)).thenReturn(2L);
        when(agent.analysisLineBound()).thenReturn(10_000);
        SimpleMeterRegistry registry = new SimpleMeterRegistry();

        contextRunner.withBean(MeterRegistry.class, () -> registry).run(context -> {
            assertThat(registry.get(ZeroTrustDecisionMetrics.DECISIONS).tag("action", "BLOCK").tag("mode", "ENFORCE")
                    .functionCounter().count()).isEqualTo(2);
            assertThat(registry.get(ZeroTrustDecisionMetrics.LINE_LIMIT).gauge().value()).isEqualTo(10_000);
        });
    }

    @Test
    void withoutARegistryNothingIsBoundAndTheContextStarts() {
        contextRunner.run(context -> assertThat(context).hasNotFailed());
    }
}
