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

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.NewContextDecisionLimit;
import io.contexa.contexacore.autonomous.service.RedisNewContextDecisionLimitStore;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Verifies fail-safe fallback behaviour of all four Redis-backed guard stores when Redis is unreachable.
 */
class RedisAgentGuardsFallbackTest {

    @SuppressWarnings("unchecked")
    private static StringRedisTemplate failingRedis() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), any(Object[].class)))
                .thenThrow(new RedisConnectionFailureException("simulated Redis outage"));
        return redis;
    }

    @Test
    @DisplayName("NewContextDecisionLimit falls back to local window when Redis fails")
    void newContextDecisionLimitFallsBackLocally() {
        SecurityZeroTrustProperties.NewContextLimit settings = new SecurityZeroTrustProperties.NewContextLimit();
        settings.setDecisions(2);
        settings.setWindow(Duration.ofMinutes(1));
        NewContextDecisionLimit limit = new NewContextDecisionLimit(settings, null, null,
                new RedisNewContextDecisionLimitStore(failingRedis()));

        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isFalse();
    }

    @Test
    @DisplayName("AgentCallGuard falls back to local call counts when Redis fails")
    void agentCallGuardFallsBackLocally() {
        SecurityZeroTrustProperties.CallLimit limits = new SecurityZeroTrustProperties.CallLimit();
        limits.setPerDelegationPerMinute(1);
        AgentCallGuard guard = new AgentCallGuard(limits, new SecurityZeroTrustProperties.DenialAlarm(),
                null, null, null, null, new RedisAgentCallGuardStore(failingRedis()));
        ZeroTrustSubject subject = new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "agent-1", null);

        assertThat(guard.admit(subject, null).admitted()).isTrue();
        assertThat(guard.admit(subject, null).admitted()).isFalse();
    }

    @Test
    @DisplayName("AgentAllowReuse falls back to local anchors when Redis fails")
    void agentAllowReuseFallsBackLocally() {
        AgentAllowReuse reuse = new AgentAllowReuse(5, 2, 1, null,
                new RedisAgentAllowReuseStore(failingRedis()));
        reuse.decided("alice:agent-1", "ctx-1", ActionFamily.READ, "CUS-1", true);

        assertThat(reuse.answers("alice:agent-1", "ctx-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(reuse.answers("alice:agent-1", "ctx-1", ActionFamily.READ, "CUS-2", true)).isFalse();
    }

    @Test
    @DisplayName("AgentDecisionFlights analyses the request on its own when Redis fails (Rule 4)")
    void agentDecisionFlightsFallsBackToOwnAnalysis() throws Exception {
        AgentDecisionFlights.Settings settings = new AgentDecisionFlights.Settings(
                true, 2, 5, Duration.ofSeconds(2), 2, Set.of(ActionFamily.READ));
        AgentDecisionFlights flights = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(failingRedis()));

        AgentDecisionFlights.Request req = new AgentDecisionFlights.Request(
                "alice:agent-1", "ctx-1", ActionFamily.READ, "/api/docs/1", false, true, false);
        AgentDecisionFlights.Ground ground = new AgentDecisionFlights.Ground() {
            @Override
            public ZeroTrustAction restriction(AgentDecisionFlights.Request request) {
                return null;
            }

            @Override
            public boolean covered(AgentDecisionFlights.Request request) {
                return false;
            }

            @Override
            public boolean coveredJoined(AgentDecisionFlights.Request request) {
                return false;
            }

            @Override
            public boolean decisionLanded(AgentDecisionFlights.Request request) {
                return false;
            }

            @Override
            public void allowed(AgentDecisionFlights.Request leader) {
            }
        };

        AgentDecisionFlights.Result<ZeroTrustAction> result = flights.execute(req, ground, () -> ZeroTrustAction.ALLOW);
        assertThat(result.kind()).isEqualTo(AgentDecisionFlights.Kind.LED);
        assertThat(result.value()).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(flights.counters().fallbacks()).isEqualTo(1);
        assertThat(flights.tryPass(req, ground)).isEqualTo(AgentDecisionFlights.Pass.NONE);
    }
}
