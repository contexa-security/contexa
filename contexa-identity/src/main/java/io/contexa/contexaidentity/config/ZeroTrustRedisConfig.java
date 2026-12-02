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
package io.contexa.contexaidentity.config;

import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.lettuce.core.ClientOptions;
import io.lettuce.core.metrics.CommandLatencyRecorder;
import io.lettuce.core.resource.ClientResources;
import io.lettuce.core.resource.DefaultClientResources;
import io.lettuce.core.SocketOptions;
import io.lettuce.core.TimeoutOptions;
import io.netty.util.concurrent.DefaultThreadFactory;
import java.time.Duration;
import lombok.RequiredArgsConstructor;
import org.apache.commons.pool2.impl.GenericObjectPoolConfig;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.DataRedisProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.data.redis.connection.lettuce.LettuceClientConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.connection.lettuce.LettucePoolingClientConfiguration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.StringRedisSerializer;

/**
 * Contexa's own Redis connection, for an application that has none: when the application's Redis is configured (Spring Boot's
 * auto-configuration or its own {@code RedisConnectionFactory}), that connection is the one Contexa's templates use, with everything the
 * application says about it (url, database, TLS, sentinel, cluster, pool, timeouts). This configuration comes after Spring Boot's.
 */
@AutoConfiguration(after = DataRedisAutoConfiguration.class)
@RequiredArgsConstructor
@EnableConfigurationProperties(DataRedisProperties.class)
@ConditionalOnClass(name = {
        "org.springframework.data.redis.core.RedisTemplate",
        "io.lettuce.core.ClientOptions"
})
@ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
public class ZeroTrustRedisConfig {

    private final SecurityZeroTrustProperties securityZeroTrustProperties;
    private final DataRedisProperties redisProperties;

    @Bean(name = "contexaClientResources")
    @ConditionalOnMissingBean(RedisConnectionFactory.class)
    public ClientResources clientResources() {
        DefaultClientResources.Builder builder = DefaultClientResources.builder()
                .ioThreadPoolSize(8)  
                .computationThreadPoolSize(8)  
                .commandLatencyRecorder(CommandLatencyRecorder.disabled());
        // Lettuce's own thread factory (daemon threads named after the pool), with a name that says the threads are Contexa's and not the
        // application's Lettuce client's: "contexa-lettuce-nioEventLoop-4-1"
        builder.threadFactoryProvider(poolName -> new DefaultThreadFactory("contexa-" + poolName, true));
        return builder.build();
    }

    @Bean(name = "contexaLettuceClientConfiguration")
    @ConditionalOnMissingBean(RedisConnectionFactory.class)
    public LettuceClientConfiguration lettuceClientConfiguration(@Qualifier("contexaClientResources") ClientResources contexaClientResources) {
        
        SocketOptions socketOptions = SocketOptions.builder()
                .connectTimeout(Duration.ofMillis(securityZeroTrustProperties.getRedis().getTimeout()))  
                .keepAlive(true)  
                .tcpNoDelay(true)  
                .build();

        ClientOptions clientOptions = ClientOptions.builder()
                .socketOptions(socketOptions)
                .autoReconnect(true)  
                .disconnectedBehavior(ClientOptions.DisconnectedBehavior.REJECT_COMMANDS)  
                .timeoutOptions(TimeoutOptions.enabled(Duration.ofMillis(securityZeroTrustProperties.getRedis().getTimeout())))  
                .build();

        GenericObjectPoolConfig poolConfig = 
                new GenericObjectPoolConfig();
        poolConfig.setMaxTotal(100);  
        poolConfig.setMaxIdle(50);    
        poolConfig.setMinIdle(10);    
        poolConfig.setMaxWaitMillis(securityZeroTrustProperties.getRedis().getTimeout());  
        poolConfig.setTestOnBorrow(false);  
        poolConfig.setTestOnReturn(false);  
        poolConfig.setTestWhileIdle(true);  
        poolConfig.setTimeBetweenEvictionRunsMillis(30000);  

        LettucePoolingClientConfiguration.LettucePoolingClientConfigurationBuilder builder = LettucePoolingClientConfiguration.builder()
                        .poolConfig(poolConfig)
                        .clientOptions(clientOptions)
                        .clientResources(contexaClientResources)
                        .commandTimeout(Duration.ofMillis(securityZeroTrustProperties.getRedis().getTimeout()));
        if (redisProperties.getSsl().isEnabled()) {
            builder.useSsl();
        }
        return builder.build();
    }

    @Bean(name = "contexaRedisConnectionFactory")
    @ConditionalOnMissingBean(RedisConnectionFactory.class)
    public RedisConnectionFactory redisConnectionFactory(@Qualifier("contexaLettuceClientConfiguration") LettuceClientConfiguration contexaLettuceClientConfiguration) {
        RedisStandaloneConfiguration redisConfig = new RedisStandaloneConfiguration();
        redisConfig.setHostName(redisProperties.getHost());
        redisConfig.setPort(redisProperties.getPort());
        redisConfig.setDatabase(redisProperties.getDatabase());
        String redisUsername = redisProperties.getUsername();
        if (redisUsername != null && !redisUsername.isEmpty()) {
            redisConfig.setUsername(redisUsername);
        }
        String redisPassword = redisProperties.getPassword();
        if (redisPassword != null && !redisPassword.isEmpty()) {
            redisConfig.setPassword(redisPassword);
        }
        
        return new LettuceConnectionFactory(redisConfig, contexaLettuceClientConfiguration);
    }

    @Bean(name = "contexaStateMachineRedisTemplate", defaultCandidate = false)
    public RedisTemplate<String, Object> stateMachineRedisTemplate(RedisConnectionFactory contexaRedisConnectionFactory) {
        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(contexaRedisConnectionFactory);

        StringRedisSerializer stringSerializer = new StringRedisSerializer();
        template.setKeySerializer(stringSerializer);
        template.setHashKeySerializer(stringSerializer);
        template.setValueSerializer(stringSerializer);
        template.setHashValueSerializer(stringSerializer);
        template.setEnableTransactionSupport(false);

        template.afterPropertiesSet();
        return template;
    }
}