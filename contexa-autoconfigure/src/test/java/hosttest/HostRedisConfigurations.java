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
package hosttest;

import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;

import static org.mockito.Mockito.mock;

/** Host-owned Redis configuration fixtures outside the {@code io.contexa.} package. */
public final class HostRedisConfigurations {

    private HostRedisConfigurations() {
    }

    @Configuration(proxyBeanMethods = false)
    public static class HostRedisCacheConfiguration {

        @Bean
        public RedisCacheManager hostRedisCacheManager() {
            return mock(RedisCacheManager.class);
        }
    }

    @Configuration(proxyBeanMethods = false)
    public static class HostCustomTemplateConfiguration {

        @Bean
        public RedisTemplate<String, String> customHostRedisTemplate(RedisConnectionFactory factory) {
            RedisTemplate<String, String> template = new RedisTemplate<>();
            template.setConnectionFactory(factory);
            return template;
        }
    }

    @Configuration(proxyBeanMethods = false)
    public static class HostConnectionFactoryConfiguration {

        @Bean
        public LettuceConnectionFactory hostRedisConnectionFactory() {
            return new LettuceConnectionFactory("127.0.0.1", 1);
        }
    }

    @Configuration(proxyBeanMethods = false)
    public static class HostCustomRedisHealthConfiguration {

        @Bean
        public HealthIndicator redisHealthIndicator() {
            return () -> Health.up().build();
        }
    }
}
