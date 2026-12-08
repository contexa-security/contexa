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

import io.contexa.contexacore.autonomous.agent.AgentAllowReuseStore;
import io.contexa.contexacore.autonomous.agent.AgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentAllowReuseStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.service.NewContextDecisionLimitStore;
import io.contexa.contexacore.autonomous.service.RedisNewContextDecisionLimitStore;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Verifies that distributed mode registers the four Redis-backed guard stores and standalone mode keeps them absent.
 */
class DistributedAgentGuardsAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CoreAutonomousAutoConfiguration.DistributedRepositoryConfiguration.class))
            .withBean(SecurityZeroTrustProperties.class, SecurityZeroTrustProperties::new)
            .withBean(SecurityPlaneProperties.class, SecurityPlaneProperties::new);

    @Test
    @DisplayName("Distributed mode with Redis templates registers all four Redis guard stores")
    void distributedModeRegistersRedisGuardStores() {
        runner.withPropertyValues("contexa.infrastructure.mode=distributed")
                .withBean("contexaGeneralRedisTemplate", RedisTemplate.class, () -> mock(RedisTemplate.class))
                .withBean("contexaStringRedisTemplate", StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .run(context -> {
                    assertThat(context).hasSingleBean(NewContextDecisionLimitStore.class);
                    assertThat(context).hasSingleBean(AgentCallGuardStore.class);
                    assertThat(context).hasSingleBean(AgentAllowReuseStore.class);
                    assertThat(context).hasSingleBean(AgentDecisionFlightsStore.class);
                    assertThat(context.getBean(NewContextDecisionLimitStore.class))
                            .isInstanceOf(RedisNewContextDecisionLimitStore.class);
                    assertThat(context.getBean(AgentCallGuardStore.class))
                            .isInstanceOf(RedisAgentCallGuardStore.class);
                    assertThat(context.getBean(AgentAllowReuseStore.class))
                            .isInstanceOf(RedisAgentAllowReuseStore.class);
                    assertThat(context.getBean(AgentDecisionFlightsStore.class))
                            .isInstanceOf(RedisAgentDecisionFlightsStore.class);
                });
    }

    @Test
    @DisplayName("Standalone mode registers none of the Redis guard stores")
    void standaloneModeRegistersNoRedisGuardStores() {
        runner.withPropertyValues("contexa.infrastructure.mode=standalone")
                .withBean("contexaGeneralRedisTemplate", RedisTemplate.class, () -> mock(RedisTemplate.class))
                .withBean("contexaStringRedisTemplate", StringRedisTemplate.class, () -> mock(StringRedisTemplate.class))
                .run(context -> {
                    assertThat(context).doesNotHaveBean(NewContextDecisionLimitStore.class);
                    assertThat(context).doesNotHaveBean(AgentCallGuardStore.class);
                    assertThat(context).doesNotHaveBean(AgentAllowReuseStore.class);
                    assertThat(context).doesNotHaveBean(AgentDecisionFlightsStore.class);
                });
    }
}
