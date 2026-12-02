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

import io.contexa.contexacommon.config.redis.ContexaRedisRequestPath;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.redisson.Redisson;
import org.redisson.api.RedissonClient;
import org.redisson.config.Config;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails;
import org.springframework.boot.data.redis.autoconfigure.DataRedisProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Fallback;
import org.springframework.util.StringUtils;

import java.time.Duration;

/**
 * Contexa's Redisson client, connected the way the application's own Redis is: user name, password, database, TLS, and standalone, sentinel
 * or cluster as Spring Boot reads them from {@code spring.data.redis.*} (the url form included). It connects when it is first used, so a
 * Redis that is down when the application starts does not stop the application from starting.
 * <p>
 * A request of the application takes Contexa's locks through this client, so it waits for Redis as long as Contexa's other
 * Redis clients let a request wait (about a second): to connect, and for the answer of a command, and a call that failed is
 * not tried again. With the settings Redisson had here before, a command that did not answer held a request three seconds and one
 * that is tried again sixteen, a Redis that refuses five, and a Redis no packet comes from twenty-four.
 */
@Slf4j
@Configuration
@RequiredArgsConstructor
@ConditionalOnClass(name = "org.redisson.api.RedissonClient")
@ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
public class RedissonConfiguration {

    private final DataRedisProperties redisProperties;

    /**
     * Contexa's own client, whether or not the application has one: Contexa's locks and signals, and the clean-up of its MFA
     * flows, never go through a client the application configured (its server, database, codec or timeouts). It is a
     * fallback candidate, so the application's own client is the one a plain injection point of the application is given,
     * and an application without one is given this one, as before. Contexa's injection points name it.
     */
    @Bean(name = "contexaRedissonClient")
    @Fallback
    @ConditionalOnMissingBean(name = "contexaRedissonClient")
    public RedissonClient redissonClient(ObjectProvider<DataRedisConnectionDetails> connectionDetails) {
        return Redisson.create(configFor(connectionDetails.getIfAvailable(), redisProperties));
    }

    /**
     * The Redisson configuration for the connection the application describes; {@code details} may be absent, then the properties are used.
     * Spring Boot names the TLS bundle once for the connection, whichever its topology.
     */
    static Config configFor(DataRedisConnectionDetails details, DataRedisProperties properties) {
        Duration timeout = properties.getTimeout() != null && properties.getTimeout().compareTo(ContexaRedisRequestPath.REQUEST_WAIT) < 0
                ? properties.getTimeout() : ContexaRedisRequestPath.REQUEST_WAIT;
        Config config = new Config();
        config.setLazyInitialization(true);
        if (details != null && details.getCluster() != null) {
            DataRedisConnectionDetails.Cluster cluster = details.getCluster();
            String scheme = details.getSslBundle() != null ? "rediss" : "redis";
            credentials(config, details.getUsername(), details.getPassword());
            var servers = config.useClusterServers().setConnectTimeout((int) timeout.toMillis()).setTimeout((int) timeout.toMillis()).setRetryAttempts(0);
            for (DataRedisConnectionDetails.Node node : cluster.getNodes()) {
                servers.addNodeAddress(address(scheme, node.host(), node.port()));
            }
        } else if (details != null && details.getSentinel() != null) {
            DataRedisConnectionDetails.Sentinel sentinel = details.getSentinel();
            String scheme = details.getSslBundle() != null ? "rediss" : "redis";
            var servers = config.useSentinelServers().setMasterName(sentinel.getMaster()).setDatabase(sentinel.getDatabase())
                    .setConnectTimeout((int) timeout.toMillis()).setTimeout((int) timeout.toMillis()).setRetryAttempts(0);
            credentials(config, sentinel.getUsername(), sentinel.getPassword());
            for (DataRedisConnectionDetails.Node node : sentinel.getNodes()) {
                servers.addSentinelAddress(address(scheme, node.host(), node.port()));
            }
        } else {
            String host;
            int port;
            int database;
            boolean tls;
            String username;
            String password;
            if (details != null && details.getStandalone() != null) {
                host = details.getStandalone().getHost();
                port = details.getStandalone().getPort();
                database = details.getStandalone().getDatabase();
                tls = details.getSslBundle() != null;
                username = details.getUsername();
                password = details.getPassword();
            } else {
                host = properties.getHost();
                port = properties.getPort();
                database = properties.getDatabase();
                tls = properties.getSsl().isEnabled();
                username = properties.getUsername();
                password = properties.getPassword();
            }
            credentials(config, username, password);
            config.useSingleServer()
                    .setAddress(address(tls ? "rediss" : "redis", host, port))
                    .setDatabase(database)
                    .setConnectionMinimumIdleSize(2)
                    .setConnectionPoolSize(10)
                    .setIdleConnectionTimeout(10000)
                    .setConnectTimeout((int) timeout.toMillis())
                    .setTimeout((int) timeout.toMillis())
                    .setRetryAttempts(0)
                    .setPingConnectionInterval(0);
        }
        return config;
    }

    /**
     * The credentials of the connection, set on the configuration itself: Redisson 4 reads them there first for every
     * topology (a server configuration's own setters are deprecated and log a warning at each call, null included).
     */
    private static void credentials(Config config, String username, String password) {
        config.setUsername(StringUtils.hasText(username) ? username : null);
        config.setPassword(StringUtils.hasText(password) ? password : null);
    }

    /** The port is written as text, never formatted: a default locale with other digits must not change an address. */
    private static String address(String scheme, String host, int port) {
        return scheme + "://" + host + ":" + port;
    }
}
