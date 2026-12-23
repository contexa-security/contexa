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
package io.contexa.autoconfigure.core.infra;

import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.config.*;
import io.contexa.contexacore.infra.kafka.KafkaConfiguration;
import io.contexa.contexacore.infra.redis.UnifiedRedisConfiguration;
import io.contexa.contexacore.properties.OpenTelemetryProperties;
import io.contexa.contexacore.security.async.InMemoryAsyncSecurityContextProvider;
import io.contexa.contexacore.security.async.RedisAsyncSecurityContextProvider;
import org.redisson.api.RedissonClient;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.env.Environment;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.kafka.core.KafkaTemplate;

@AutoConfiguration
@AutoConfigureBefore(name = "org.springframework.boot.kafka.autoconfigure.KafkaAutoConfiguration")
@AutoConfigureAfter(name = {
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration",
        "org.redisson.spring.starter.RedissonAutoConfiguration",
        "io.contexa.contexacommon.config.redis.CommonRedisAutoConfiguration"
})
@ConditionalOnProperty(prefix = "contexa", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties({ ContexaProperties.class, OpenTelemetryProperties.class })
@Import({
        ApplicationConfig.class,
        AsyncConfig.class,
        OpenTelemetryConfiguration.class
})
public class CoreInfrastructureAutoConfiguration {

    public CoreInfrastructureAutoConfiguration() {
    }

    /** Java 21 to 23 on Windows: says whether virtual threads are off there, or on by the application's own setting. */
    @Bean(name = "contexaVirtualThreadsStartupNotice")
    @ConditionalOnMissingBean
    public VirtualThreadsStartupNotice virtualThreadsStartupNotice(Environment environment) {
        return new VirtualThreadsStartupNotice(environment);
    }

    @Configuration
    @ConditionalOnClass(name = "org.redisson.api.RedissonClient")
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    @Import({
            UnifiedRedisConfiguration.class,
            RedissonConfiguration.class
    })
    static class DistributedRedisInfraConfiguration {
    }

    @Configuration
    @ConditionalOnClass(name = {
            "org.springframework.kafka.core.KafkaTemplate",
            "org.springframework.boot.kafka.autoconfigure.KafkaProperties"
    })
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    @Import({
            KafkaConfiguration.class,
            KafkaTopicConfiguration.class
    })
    static class DistributedKafkaInfraConfiguration {
    }

    @Configuration
    @ConditionalOnClass(name = "org.springframework.data.redis.core.RedisTemplate")
    @ConditionalOnBean(name = "contexaGeneralRedisTemplate")
    @ConditionalOnProperty(prefix = "contexa.security.async", name = "enabled", havingValue = "true", matchIfMissing = true)
    static class RedisAsyncConfiguration {

        @Bean(name = "contexaAsyncSecurityContextProvider")
        @ConditionalOnMissingBean
        public RedisAsyncSecurityContextProvider asyncSecurityContextProvider(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate) {
            return new RedisAsyncSecurityContextProvider(redisTemplate);
        }
    }

    @Configuration
    @ConditionalOnMissingBean(name = "contexaGeneralRedisTemplate")
    static class StandaloneAsyncConfiguration {

        @Bean(name = "contexaInMemoryAsyncSecurityContextProvider")
        @ConditionalOnMissingBean
        @ConditionalOnProperty(prefix = "contexa.security.async", name = "enabled", havingValue = "true", matchIfMissing = true)
        public InMemoryAsyncSecurityContextProvider inMemoryAsyncSecurityContextProvider() {
            return new InMemoryAsyncSecurityContextProvider();
        }
    }
}
