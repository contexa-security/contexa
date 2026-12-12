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

import io.contexa.contexacore.config.KafkaTopicConfiguration;
import io.contexa.contexacore.infra.kafka.KafkaConfiguration;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests CoreInfrastructureAutoConfiguration conditional annotations.
 * Full ApplicationContextRunner tests are not feasible due to @Import
 * pulling in AsyncConfig/ApplicationConfig with transitive dependencies.
 */
@DisplayName("CoreInfrastructureAutoConfiguration")
class CoreInfrastructureAutoConfigurationTest {

    @Nested
    @DisplayName("Conditional annotations")
    class ConditionalAnnotations {

        @Test
        @DisplayName("Should have @ConditionalOnProperty for contexa.enabled with matchIfMissing=true")
        void shouldHaveEnabledCondition() {
            ConditionalOnProperty annotation = CoreInfrastructureAutoConfiguration.class
                    .getAnnotation(ConditionalOnProperty.class);

            assertThat(annotation).isNotNull();
            assertThat(annotation.prefix()).isEqualTo("contexa");
            assertThat(annotation.name()).containsExactly("enabled");
            assertThat(annotation.havingValue()).isEqualTo("true");
            assertThat(annotation.matchIfMissing()).isTrue();
        }

        @Test
        @DisplayName("Should have DistributedRedisInfraConfiguration and DistributedKafkaInfraConfiguration inner classes with distributed mode condition")
        void shouldHaveDistributedInnerClasses() throws Exception {
            Class<?> redisClass = Class.forName(
                    CoreInfrastructureAutoConfiguration.class.getName() + "$DistributedRedisInfraConfiguration");

            ConditionalOnProperty redisAnnotation = redisClass
                    .getAnnotation(ConditionalOnProperty.class);

            assertThat(redisAnnotation).isNotNull();
            assertThat(redisAnnotation.name()).containsExactly("contexa.infrastructure.mode");
            assertThat(redisAnnotation.havingValue()).isEqualTo("distributed");

            Class<?> kafkaClass = Class.forName(
                    CoreInfrastructureAutoConfiguration.class.getName() + "$DistributedKafkaInfraConfiguration");

            ConditionalOnProperty kafkaAnnotation = kafkaClass
                    .getAnnotation(ConditionalOnProperty.class);

            assertThat(kafkaAnnotation).isNotNull();
            assertThat(kafkaAnnotation.name()).containsExactly("contexa.infrastructure.mode");
            assertThat(kafkaAnnotation.havingValue()).isEqualTo("distributed");

            ConditionalOnClass kafkaClassCond = kafkaClass.getAnnotation(ConditionalOnClass.class);
            assertThat(kafkaClassCond).isNotNull();
            assertThat(kafkaClassCond.name()).containsExactlyInAnyOrder(
                    "org.springframework.kafka.core.KafkaTemplate",
                    "org.springframework.boot.kafka.autoconfigure.KafkaProperties");
        }

        @Test
        @DisplayName("KafkaConfiguration and KafkaTopicConfiguration should guard on Boot 4 KafkaProperties as well as KafkaTemplate")
        void kafkaConfigurationsShouldGuardOnKafkaProperties() {
            ConditionalOnClass kafkaConfigCond = KafkaConfiguration.class.getAnnotation(ConditionalOnClass.class);
            assertThat(kafkaConfigCond).isNotNull();
            assertThat(kafkaConfigCond.name()).containsExactlyInAnyOrder(
                    "org.springframework.kafka.core.KafkaTemplate",
                    "org.springframework.boot.kafka.autoconfigure.KafkaProperties");

            ConditionalOnClass topicConfigCond = KafkaTopicConfiguration.class.getAnnotation(ConditionalOnClass.class);
            assertThat(topicConfigCond).isNotNull();
            assertThat(topicConfigCond.name()).containsExactlyInAnyOrder(
                    "org.springframework.kafka.core.KafkaTemplate",
                    "org.springframework.boot.kafka.autoconfigure.KafkaProperties");
        }

        @Test
        @DisplayName("DistributedKafkaInfraConfiguration should skip cleanly when spring-kafka is present without spring-boot-kafka KafkaProperties")
        void distributedKafkaConfigurationSkipsCleanlyWithoutKafkaProperties() throws Exception {
            Class<?> kafkaClass = Class.forName(
                    CoreInfrastructureAutoConfiguration.class.getName() + "$DistributedKafkaInfraConfiguration");
            new ApplicationContextRunner()
                    .withUserConfiguration(kafkaClass)
                    .withClassLoader(new FilteredClassLoader(
                            "org.springframework.boot.kafka.autoconfigure.KafkaProperties"))
                    .withPropertyValues("contexa.infrastructure.mode=distributed")
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).doesNotHaveBean("contexaKafkaTemplate");
                        assertThat(context).doesNotHaveBean("contexaKafkaTopics");
                    });
        }

        @Test
        @DisplayName("Should have StandaloneAsyncConfiguration inner class")
        void shouldHaveStandaloneInnerClass() throws Exception {
            Class<?> standaloneClass = Class.forName(
                    CoreInfrastructureAutoConfiguration.class.getName() + "$StandaloneAsyncConfiguration");

            assertThat(standaloneClass).isNotNull();
        }
    }
}
