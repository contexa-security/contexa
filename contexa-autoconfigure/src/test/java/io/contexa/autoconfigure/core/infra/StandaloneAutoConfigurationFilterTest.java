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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurationMetadata;
import org.springframework.core.env.MapPropertySource;
import org.springframework.mock.env.MockEnvironment;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@DisplayName("StandaloneAutoConfigurationFilter")
class StandaloneAutoConfigurationFilterTest {

    private final AutoConfigurationMetadata metadata = mock(AutoConfigurationMetadata.class);

    private StandaloneAutoConfigurationFilter createFilter(String mode) {
        StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
        MockEnvironment env = new MockEnvironment();
        if (mode != null) {
            env.setProperty("contexa.infrastructure.mode", mode);
        }
        filter.setEnvironment(env);
        return filter;
    }

    private StandaloneAutoConfigurationFilter createActiveFilter(String mode) {
        StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
        MockEnvironment env = new MockEnvironment();
        if (mode != null) {
            env.setProperty("contexa.infrastructure.mode", mode);
        }
        env.getPropertySources().addFirst(new MapPropertySource(
                "contexaAiSecurityAnnotation", Map.of("contexa.ai.security.mode", "SANDBOX")));
        filter.setEnvironment(env);
        return filter;
    }

    @Nested
    @DisplayName("Standalone mode filtering")
    class StandaloneModeFiltering {

        /** The application's third-party auto-configuration is the application's; only Contexa's own stays out. */
        @Test
        @DisplayName("Spring Boot's Redis auto-configuration is not excluded in standalone mode either (it belongs to the application)")
        void shouldKeepSpringBootsRedis() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {"org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration"};

            boolean[] result = filter.match(classes, metadata);

            assertThat(result[0]).isTrue();
        }

        @Test
        @DisplayName("Should exclude Contexa's Kafka auto-configuration and keep Spring Boot's in standalone mode")
        void shouldExcludeKafka() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {
                    "io.contexa.autoconfigure.core.scope.ContexaScopedKafkaAutoConfiguration",
                    "org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(false, true);
        }

        @Test
        @DisplayName("Redisson's auto-configuration is not excluded in standalone mode either (it belongs to the application)")
        void shouldKeepRedisson() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {"org.redisson.spring.starter.RedissonAutoConfiguration"};

            boolean[] result = filter.match(classes, metadata);

            assertThat(result[0]).isTrue();
        }

        @Test
        @DisplayName("Should allow non-Redis/Kafka/Redisson configs in standalone mode")
        void shouldAllowOtherConfigs() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {
                    "org.springframework.boot.autoconfigure.web.servlet.WebMvcAutoConfiguration",
                    "org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result[0]).isTrue();
            assertThat(result[1]).isTrue();
        }

        @Test
        @DisplayName("Without a mode setting standalone is assumed and only Contexa's own Redis auto-configuration is excluded")
        void shouldDefaultToStandalone() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter(null);
            String[] classes = {
                    "io.contexa.contexacommon.config.redis.CommonRedisAutoConfiguration",
                    "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(false, true);
        }
    }

    @Nested
    @DisplayName("Distributed mode passthrough")
    class DistributedModePassthrough {

        @Test
        @DisplayName("Should allow all auto-configurations in distributed mode")
        void shouldAllowAllInDistributed() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("distributed");
            String[] classes = {
                    "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
                    "org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                    "org.redisson.spring.starter.RedissonAutoConfiguration",
                    "org.springframework.boot.autoconfigure.web.servlet.WebMvcAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true, true, true);
        }
    }

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("Should handle null class name gracefully")
        void shouldHandleNullClassName() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {null, "org.springframework.boot.autoconfigure.web.WebAutoConfig"};

            boolean[] result = filter.match(classes, metadata);

            // null entries pass through (result[i] = true)
            assertThat(result[0]).isTrue();
            assertThat(result[1]).isTrue();
        }

        @Test
        @DisplayName("Whatever the letter case, only Contexa's own Redis and Kafka auto-configurations are excluded and third-party ones are kept")
        void shouldMatchCaseInsensitive() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("standalone");
            String[] classes = {"com.example.REDIS_Configuration", "io.contexa.example.KAFKAProducer",
                    "io.contexa.example.REDISStore"};

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, false, false);
        }
    }

    @Nested
    @DisplayName("Contexa platform activation")
    class ContexaPlatformActivation {

        @Test
        @DisplayName("Should exclude Contexa auto-configurations when @EnableAISecurity did not activate the platform")
        void shouldExcludeContexaAutoConfigurationsWhenPlatformIsInactive() {
            StandaloneAutoConfigurationFilter filter = createFilter("standalone");
            String[] classes = {
                    "io.contexa.autoconfigure.core.CoreDataAutoConfiguration",
                    "io.contexa.contexacommon.cache.ContexaCacheAutoConfiguration",
                    "io.contexa.contexacore.config.CoreSecurityAutoConfiguration",
                    "io.contexa.autoconfigure.identity.IdentityAsepAutoConfiguration",
                    "org.springframework.boot.autoconfigure.web.servlet.WebMvcAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(false, false, false, false, true);
        }

        @Test
        @DisplayName("Should exclude Contexa auto-configurations when only the settings name a mode")
        void shouldExcludeContexaAutoConfigurationsWhenOnlyTheSettingsNameAMode() {
            StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
            filter.setEnvironment(new MockEnvironment().withProperty("contexa.ai.security.mode", "SANDBOX"));
            String[] classes = {
                    "io.contexa.autoconfigure.iam.admin.IamAdminIpAutoConfiguration",
                    "io.contexa.autoconfigure.core.CoreDataAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(false, false);
        }

        @Test
        @DisplayName("Dependency-only policy should preserve Boot-generated host security")
        void shouldExcludeDefaultSecurityAutoConfigurationsWhenPlatformIsInactive() {
            StandaloneAutoConfigurationFilter filter = createFilter("standalone");
            String[] classes = {
                    "org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration",
                    "org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration",
                    "org.springframework.boot.actuate.autoconfigure.security.servlet.ManagementWebSecurityAutoConfiguration",
                    "org.springframework.boot.autoconfigure.security.servlet.SecurityFilterAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true, true, true);
        }

        @Test
        @DisplayName("Should not filter customer Redis/Kafka auto-configurations when @EnableAISecurity did not activate the platform")
        void shouldNotFilterCustomerInfrastructureAutoConfigurationsWhenPlatformIsInactive() {
            StandaloneAutoConfigurationFilter filter = createFilter("standalone");
            String[] classes = {
                    "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
                    "org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                    "org.redisson.spring.starter.RedissonAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true, true);
        }

        @Test
        @DisplayName("Should allow Contexa-owned DataSource auto-configuration when platform is inactive")
        void shouldAllowContexaOwnedDataSourceWhenPlatformIsInactive() {
            StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
            MockEnvironment env = new MockEnvironment()
                    .withProperty("contexa.datasource.url", "jdbc:postgresql://localhost:5432/customer")
                    .withProperty("contexa.datasource.isolation.contexa-owned-application", "true");
            filter.setEnvironment(env);
            String[] classes = {
                    "io.contexa.autoconfigure.core.ContexaOwnedDataSourceAutoConfiguration",
                    "io.contexa.autoconfigure.core.CoreDataAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, false);
        }

        @Test
        @DisplayName("Should allow Boot DataSource and JPA auto-configurations for Contexa-owned applications")
        void shouldAllowBootDataSourceAndJpaForContexaOwnedApplication() {
            StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
            MockEnvironment env = new MockEnvironment()
                    .withProperty("contexa.datasource.url", "jdbc:postgresql://localhost:5432/customer")
                    .withProperty("contexa.datasource.isolation.contexa-owned-application", "true");
            filter.setEnvironment(env);
            String[] classes = {
                    "org.springframework.boot.autoconfigure.jdbc.DataSourceAutoConfiguration",
                    "org.springframework.boot.autoconfigure.orm.jpa.HibernateJpaAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true);
        }

        @Test
        @DisplayName("Should allow Contexa auto-configurations after @EnableAISecurity activates the platform")
        void shouldAllowContexaAutoConfigurationsWhenPlatformIsActive() {
            StandaloneAutoConfigurationFilter filter = createActiveFilter("distributed");
            String[] classes = {
                    "io.contexa.autoconfigure.core.CoreDataAutoConfiguration",
                    "io.contexa.contexacommon.cache.ContexaCacheAutoConfiguration",
                    "io.contexa.contexacore.config.CoreSecurityAutoConfiguration",
                    "io.contexa.autoconfigure.identity.IdentityAsepAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true, true, true);
        }
    }

    @Nested
    @DisplayName("Host application infrastructure in standalone mode")
    class HostApplicationInfrastructure {

        private final String[] infrastructureClasses = {
                "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
                "org.springframework.boot.autoconfigure.data.redis.RedisRepositoriesAutoConfiguration",
                "org.redisson.spring.starter.RedissonAutoConfigurationV2",
                "org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                "io.contexa.contexacommon.config.redis.CommonRedisAutoConfiguration",
                "io.contexa.contexaidentity.config.ZeroTrustRedisConfig"
        };

        private StandaloneAutoConfigurationFilter createActiveStandaloneFilter(String... properties) {
            StandaloneAutoConfigurationFilter filter = new StandaloneAutoConfigurationFilter();
            MockEnvironment env = new MockEnvironment().withProperty("contexa.infrastructure.mode", "standalone");
            env.getPropertySources().addFirst(new MapPropertySource(
                    "contexaAiSecurityAnnotation", Map.of("contexa.ai.security.mode", "SANDBOX")));
            for (int i = 0; i < properties.length; i += 2) {
                env.setProperty(properties[i], properties[i + 1]);
            }
            filter.setEnvironment(env);
            return filter;
        }

        @Test
        @DisplayName("Should keep host Redis and Redisson auto-configurations when the host configured Redis")
        void shouldKeepHostRedisWhenHostConfiguredRedis() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.data.redis.host", "redis.host.internal");

            boolean[] result = filter.match(infrastructureClasses, metadata);

            assertThat(result).containsExactly(true, true, true, true, false, false);
        }

        @Test
        @DisplayName("An application that configures only Kafka also keeps the third-party Redis and Kafka auto-configurations and only Contexa's are excluded")
        void shouldKeepHostKafkaWhenHostConfiguredKafka() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.kafka.bootstrap-servers", "kafka.host.internal:9092");

            boolean[] result = filter.match(infrastructureClasses, metadata);

            assertThat(result).containsExactly(true, true, true, true, false, false);
        }

        @Test
        @DisplayName("Should detect list-style cluster nodes and bootstrap servers")
        void shouldDetectIndexedListProperties() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.data.redis.cluster.nodes[0]", "redis-a:6379",
                    "spring.kafka.producer.bootstrap-servers[0]", "kafka-a:9092");

            boolean[] result = filter.match(infrastructureClasses, metadata);

            assertThat(result).containsExactly(true, true, true, true, false, false);
        }

        @Test
        @DisplayName("Should keep Redis auto-configurations when only Redisson is configured")
        void shouldKeepRedisWhenOnlyRedissonIsConfigured() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.data.redis.redisson.config", "singleServerConfig:\n  address: redis://redis:6379");

            boolean[] result = filter.match(infrastructureClasses, metadata);

            assertThat(result).containsExactly(true, true, true, true, false, false);
        }

        /**
         * An application that uses Redis without a connection key (a password only, Spring Session, a cache type) would lose
         * Spring Boot's Redis support. Contexa brings no Redis library, so what is on the class path is the application's.
         */
        @Test
        @DisplayName("Even without connection settings the third-party Redis auto-configuration belongs to the application and is kept; only Contexa's is excluded")
        void shouldKeepThirdPartyInfrastructureWithoutHostConfiguration() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.data.redis.password", "secret", "spring.session.redis.namespace", "app");

            boolean[] result = filter.match(infrastructureClasses, metadata);

            assertThat(result).containsExactly(true, true, true, true, false, false);
        }

        /**
         * RC grid start-host-redisson: the application has Spring for Apache Kafka on its class path, its own Redis settings, and
         * neither a Kafka setting nor a class that names Kafka. Without Contexa Spring Boot made its kafkaTemplate, factories, admin and
         * listener support; switched on in the standalone mode they were gone (19 beans), although nothing of Contexa's standalone
         * mode uses Kafka. They stay, and Contexa's own Kafka auto-configuration stays out.
         */
        @Test
        @DisplayName("Should keep Spring Boot's Kafka support for an application that only has the Kafka library")
        void shouldKeepBootKafkaForAnApplicationThatOnlyHasTheLibrary() {
            StandaloneAutoConfigurationFilter filter = createActiveStandaloneFilter(
                    "spring.data.redis.host", "127.0.0.1", "spring.data.redis.port", "6379");
            String[] classes = {
                    "org.springframework.boot.autoconfigure.kafka.KafkaAutoConfiguration",
                    "org.springframework.boot.actuate.autoconfigure.metrics.KafkaMetricsAutoConfiguration",
                    "io.contexa.autoconfigure.core.scope.ContexaScopedKafkaAutoConfiguration"
            };

            boolean[] result = filter.match(classes, metadata);

            assertThat(result).containsExactly(true, true, false);
        }
    }
}
