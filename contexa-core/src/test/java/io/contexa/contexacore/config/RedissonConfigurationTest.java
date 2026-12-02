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
package io.contexa.contexacore.config;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.redisson.config.Config;
import org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails;
import org.springframework.boot.data.redis.autoconfigure.DataRedisProperties;
import org.springframework.boot.ssl.SslBundle;

import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Contexa's Redisson client connects to the Redis the application describes, with everything the application says about it, and does not
 * connect before it is used.
 */
class RedissonConfigurationTest {

    /** Spring Boot 4 names the TLS bundle once for the connection, no longer for each topology. */
    private static DataRedisConnectionDetails standalone(String user, String password, int database, boolean tls) {
        return new DataRedisConnectionDetails() {
            @Override
            public String getUsername() {
                return user;
            }

            @Override
            public String getPassword() {
                return password;
            }

            @Override
            public SslBundle getSslBundle() {
                return tls ? mock(SslBundle.class) : null;
            }

            @Override
            public Standalone getStandalone() {
                return Standalone.of("redis.example", 6380, database);
            }
        };
    }

    /**
     * The credentials are read from the configuration itself: Redisson 4 writes its YAML with SnakeYAML in plain scalars,
     * where Redisson 3 wrote it with Jackson and quoted every text, so the quoting is the library's, not Contexa's. They
     * are set on the configuration, which Redisson 4 reads first for every topology; a server configuration's own
     * credential setters are deprecated there and log a warning at each call.
     */
    @Test
    @DisplayName("the password, the database, the user and TLS of the application's Redis are used")
    void thePasswordTheDatabaseTheUserAndTlsOfTheApplicationsRedisAreUsed() throws Exception {
        Config config = RedissonConfiguration.configFor(standalone("svc", "s3cret", 4, true), new DataRedisProperties());

        assertThat(config.toYAML()).contains("rediss://redis.example:6380").contains("database: 4");
        assertThat(config.getPassword()).isEqualTo("s3cret");
        assertThat(config.getUsername()).isEqualTo("svc");
    }

    @Test
    void aRedisWithoutPasswordOrTlsIsReachedAsBefore() throws Exception {
        String yaml = RedissonConfiguration.configFor(standalone(null, null, 0, false), new DataRedisProperties()).toYAML();

        assertThat(yaml).contains("redis://redis.example:6380").doesNotContain("rediss://").contains("database: 0");
    }

    @Test
    @DisplayName("the properties are used when Spring Boot made no connection details")
    void thePropertiesAreUsedWhenSpringBootMadeNoConnectionDetails() throws Exception {
        DataRedisProperties properties = new DataRedisProperties();
        properties.setHost("props.example");
        properties.setPort(6390);
        properties.setPassword("pw");
        properties.setDatabase(2);
        properties.getSsl().setEnabled(true);

        Config config = RedissonConfiguration.configFor(null, properties);

        assertThat(config.toYAML()).contains("rediss://props.example:6390").contains("database: 2");
        assertThat(config.getPassword()).isEqualTo("pw");
    }

    @Test
    void sentinelAndClusterAreReadToo() throws Exception {
        DataRedisConnectionDetails sentinel = new DataRedisConnectionDetails() {
            @Override
            public Sentinel getSentinel() {
                return new Sentinel() {
                    @Override
                    public int getDatabase() {
                        return 3;
                    }

                    @Override
                    public String getMaster() {
                        return "mymaster";
                    }

                    @Override
                    public List<Node> getNodes() {
                        return List.of(new Node("s1.example", 26379), new Node("s2.example", 26379));
                    }

                    @Override
                    public String getUsername() {
                        return null;
                    }

                    @Override
                    public String getPassword() {
                        return "sentinel-pw";
                    }
                };
            }
        };
        DataRedisConnectionDetails cluster = new DataRedisConnectionDetails() {
            @Override
            public Cluster getCluster() {
                return () -> List.of(new Node("c1.example", 7000), new Node("c2.example", 7001));
            }
        };

        assertThat(RedissonConfiguration.configFor(sentinel, new DataRedisProperties()).toYAML()).contains("mymaster")
                .contains("redis://s1.example:26379").contains("redis://s2.example:26379").contains("database: 3");
        assertThat(RedissonConfiguration.configFor(cluster, new DataRedisProperties()).toYAML()).contains("redis://c1.example:7000")
                .contains("redis://c2.example:7001");
    }

    @Test
    void itConnectsWhenFirstUsedNotWhenTheApplicationStarts() throws Exception {
        Config config = RedissonConfiguration.configFor(standalone(null, null, 0, false), new DataRedisProperties());

        assertThat(config.isLazyInitialization()).as("a Redis that is down at start must not stop the application").isTrue();
    }

    @Test
    void aDefaultLocaleWithOtherDigitsDoesNotChangeTheAddress() throws Exception {
        Locale before = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"));

            assertThat(RedissonConfiguration.configFor(standalone(null, null, 0, false), new DataRedisProperties()).toYAML())
                    .contains("redis://redis.example:6380");
        } finally {
            Locale.setDefault(before);
        }
    }
}
