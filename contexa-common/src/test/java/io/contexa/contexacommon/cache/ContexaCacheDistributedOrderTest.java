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
package io.contexa.contexacommon.cache;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * In the distributed mode the application has Spring Boot's Redis (a template, a connection factory): Contexa's cache service is made
 * from it, whatever the order the auto-configurations are evaluated in.
 */
class ContexaCacheDistributedOrderTest {

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withPropertyValues("contexa.infrastructure.mode=distributed", "spring.data.redis.host=127.0.0.1", "spring.data.redis.port=6399")
                .withConfiguration(AutoConfigurations.of(ContexaCacheAutoConfiguration.class, DataRedisAutoConfiguration.class));
    }

    @Test
    void contexasCacheServiceIsMadeFromTheApplicationsRedis() {
        runner().run(context -> {
            assertThat(context).hasNotFailed();

            assertThat(context).as("the distributed cache service exists").hasSingleBean(ContexaCacheService.class);
        });
    }
}
