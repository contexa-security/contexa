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
import io.micrometer.core.instrument.FunctionCounter;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;

import java.util.List;
import java.util.Locale;

/**
 * Publishes to a Micrometer registry what an operator watches of the decisions without opening the console, so the
 * application's own monitoring can raise an alert on it: the decisions of this node by action and mode, a BLOCK among
 * them, the analyses the model gave no decision to, and the line of the analyses. It sits next to
 * {@code contexa.baseline.learning.lost} and the {@code contexa.vector.store.*} counters in the same registry; reading
 * it queries nothing and changes no decision.
 */
public class ZeroTrustDecisionMetrics implements MeterBinder {

    public static final String DECISIONS = "contexa.zero.trust.decisions";
    public static final String FAILURES = "contexa.zero.trust.analysis.failures";
    public static final String LINE = "contexa.zero.trust.analysis.line";
    public static final String LINE_LIMIT = "contexa.zero.trust.analysis.line.limit";
    public static final String LEFT_OUT = "contexa.zero.trust.analysis.left.out";

    /** The actions a decision ends in. */
    private static final List<ZeroTrustAction> ACTIONS = List.of(ZeroTrustAction.ALLOW, ZeroTrustAction.CHALLENGE,
            ZeroTrustAction.ESCALATE, ZeroTrustAction.BLOCK);
    /** The modes a decision is made in. */
    private static final List<String> MODES = List.of("SHADOW", "ENFORCE");

    private final AiSecurityDecisionObservationWriter writer;
    private final SecurityPlaneAgent agent;

    /** Either may be null, when the application has none; its meters are left out then. */
    public ZeroTrustDecisionMetrics(AiSecurityDecisionObservationWriter writer, SecurityPlaneAgent agent) {
        this.writer = writer;
        this.agent = agent;
    }

    @Override
    public void bindTo(MeterRegistry registry) {
        // The registry holds what it reads weakly, so it is given the beans themselves, not a lambda over them.
        if (writer != null) {
            for (String mode : MODES) {
                for (ZeroTrustAction action : ACTIONS) {
                    FunctionCounter.builder(DECISIONS, writer, counts -> counts.decisions(mode, action))
                            .tag("action", action.name())
                            .tag("mode", mode)
                            .description("Decisions stored by this node; a SHADOW decision is not enforced")
                            .register(registry);
                }
            }
            for (AnalysisFailure failure : AnalysisFailure.values()) {
                FunctionCounter.builder(FAILURES, writer, counts -> counts.failures(failure))
                        .tag("kind", failure.name().toLowerCase(Locale.ROOT))
                        .description("Analyses of this node the model gave no decision to")
                        .register(registry);
            }
        }
        if (agent != null) {
            Gauge.builder(LINE, agent, SecurityPlaneAgent::analysesInProgress)
                    .description("Analyses accepted and not finished on this node, the waiting ones among them")
                    .register(registry);
            Gauge.builder(LINE_LIMIT, agent, SecurityPlaneAgent::analysisLineBound)
                    .description("Analyses this node may have accepted and not finished")
                    .register(registry);
            FunctionCounter.builder(LEFT_OUT, agent, SecurityPlaneAgent::analysesLeftOut)
                    .description("Requests that found the line of analyses full and were not analysed")
                    .register(registry);
        }
    }
}
