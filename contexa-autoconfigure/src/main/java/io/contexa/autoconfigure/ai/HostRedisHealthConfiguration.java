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
package io.contexa.autoconfigure.ai;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.health.contributor.ReactiveHealthIndicator;
import org.springframework.boot.health.registry.HealthContributorRegistry;
import org.springframework.boot.health.registry.ReactiveHealthContributorRegistry;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import reactor.core.publisher.Flux;

import java.util.List;

/**
 * In distributed mode Contexa requires Redis, so a host application that does not use Redis itself still gets Spring Boot's
 * {@code redis} health indicator on the class path. When only Contexa uses that Redis server, an outage of Contexa's Redis
 * should not fail the host application's {@code /actuator/health} probe.
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnClass({HealthContributorRegistry.class, RedisConnectionFactory.class})
@ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
public class HostRedisHealthConfiguration {

    @Bean(name = "contexaBlockingRedisHealthSlot")
    @ConditionalOnMissingBean(name = "contexaBlockingRedisHealthSlot")
    HostHealthWithoutContexaRedis.HealthSlot blockingRedisHealthSlot(
            ObjectProvider<HealthContributorRegistry> healthContributorRegistry) {
        return HostHealthWithoutContexaRedis.blockingSlot(healthContributorRegistry.getIfAvailable());
    }

    @Bean(name = "contexaHostHealthWithoutContexaRedis")
    @ConditionalOnMissingBean(name = "contexaHostHealthWithoutContexaRedis")
    HostHealthWithoutContexaRedis hostHealthWithoutContexaRedis(
            ObjectProvider<HostHealthWithoutContexaRedis.HealthSlot> slots,
            ConfigurableListableBeanFactory beanFactory,
            Environment environment) {
        List<HostHealthWithoutContexaRedis.HealthSlot> resolvedSlots = slots.orderedStream().toList();
        return new HostHealthWithoutContexaRedis(resolvedSlots, beanFactory, environment);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass({ReactiveHealthContributorRegistry.class, Flux.class})
    static class ReactiveSlotConfiguration {

        @Bean(name = "contexaReactiveRedisHealthSlot")
        @ConditionalOnMissingBean(name = "contexaReactiveRedisHealthSlot")
        HostHealthWithoutContexaRedis.HealthSlot reactiveRedisHealthSlot(
                ObjectProvider<ReactiveHealthContributorRegistry> reactiveHealthContributorRegistry) {
            ReactiveHealthContributorRegistry registry = reactiveHealthContributorRegistry.getIfAvailable();
            return new HostHealthWithoutContexaRedis.HealthSlot() {
                @Override
                public boolean matches(Object contributorBean) {
                    return registry != null
                            && contributorBean instanceof ReactiveHealthIndicator
                            && contributorBean == registry.getContributor(HostHealthWithoutContexaRedis.REDIS_HEALTH);
                }

                @Override
                public void unregister() {
                    if (registry != null) {
                        registry.unregisterContributor(HostHealthWithoutContexaRedis.REDIS_HEALTH);
                    }
                }
            };
        }
    }
}
