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
package io.contexa.contexacommon.config.redis;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.store.ContexaStores;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.DataRedisConnectionDetails;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Fallback;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.serializer.GenericJacksonJsonRedisSerializer;
import org.springframework.data.redis.serializer.StringRedisSerializer;
import org.springframework.lang.Nullable;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;


@Slf4j
@AutoConfiguration
@ConditionalOnClass(name = "org.springframework.data.redis.core.RedisTemplate")
@ConditionalOnBean(type = "org.springframework.data.redis.connection.RedisConnectionFactory")
@AutoConfigureAfter(DataRedisAutoConfiguration.class)
public class CommonRedisAutoConfiguration {

    
    @Nullable
    private ObjectProvider<ContexaRedisRequestPath> requestPaths;

    @Autowired
    void setRequestPaths(ObjectProvider<ContexaRedisRequestPath> requestPaths) {
        this.requestPaths = requestPaths;
    }

    /**
     * Shared Contexa template for polymorphic values. It is a fallback candidate so that an
     * application-defined {@code RedisTemplate<String, Object>} wins plain by-type injection;
     * Contexa injection points select this template by name.
     */
    @Bean(name = "contexaGeneralRedisTemplate")
    @Fallback
    @ConditionalOnMissingBean(name = "contexaGeneralRedisTemplate")
    public RedisTemplate<String, Object> generalRedisTemplate(RedisConnectionFactory connectionFactory) {
        
        RedisTemplate<String, Object> template = newTemplate(connectionFactory);

        JsonMapper objectMapper = ContexaJsonRedisSerializer.activateDefaultTyping(createBaseMapperBuilder()).build();

        StringRedisSerializer stringSerializer = new StringRedisSerializer();
        GenericJacksonJsonRedisSerializer jsonSerializer = new ContexaJsonRedisSerializer(objectMapper);

        template.setKeySerializer(stringSerializer);
        template.setHashKeySerializer(stringSerializer);
        template.setValueSerializer(jsonSerializer);
        template.setHashValueSerializer(jsonSerializer);
        template.setDefaultSerializer(jsonSerializer);
        template.setEnableTransactionSupport(false);

        template.afterPropertiesSet();
        return template;
    }

    
    @Bean(name = "contexaEventRedisTemplate", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaEventRedisTemplate")
    public RedisTemplate<String, Object> eventRedisTemplate(RedisConnectionFactory connectionFactory) {
        
        RedisTemplate<String, Object> template = newTemplate(connectionFactory);

        JsonMapper objectMapper = createBaseMapperBuilder().build();

        StringRedisSerializer stringSerializer = new StringRedisSerializer();
        GenericJacksonJsonRedisSerializer jsonSerializer =
            new GenericJacksonJsonRedisSerializer(objectMapper);

        template.setKeySerializer(stringSerializer);
        template.setHashKeySerializer(stringSerializer);
        template.setValueSerializer(jsonSerializer);
        template.setHashValueSerializer(jsonSerializer);
        template.setDefaultSerializer(jsonSerializer);
        template.setEnableTransactionSupport(false);

        template.afterPropertiesSet();
        return template;
    }

    
    @Bean
    @ConditionalOnMissingBean(type = "org.springframework.data.redis.core.StringRedisTemplate")
    public StringRedisTemplate stringRedisTemplate(RedisConnectionFactory connectionFactory) {
        
        StringRedisTemplate template = new StringRedisTemplate();
        template.setConnectionFactory(connectionFactory);
        template.setEnableTransactionSupport(false);
        template.afterPropertiesSet();
        return template;
    }

    
    @Bean(name = "contexaTrustScoreRedisTemplate", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaTrustScoreRedisTemplate")
    public RedisTemplate<String, Double> trustScoreRedisTemplate(RedisConnectionFactory connectionFactory) {
        
        RedisTemplate<String, Double> template = newTemplate(connectionFactory);

        StringRedisSerializer stringSerializer = new StringRedisSerializer();

        template.setKeySerializer(stringSerializer);
        template.setHashKeySerializer(stringSerializer);
        template.setValueSerializer(stringSerializer);
        template.setHashValueSerializer(stringSerializer);
        template.setDefaultSerializer(stringSerializer);
        template.setEnableTransactionSupport(false);

        template.afterPropertiesSet();
        return template;
    }

    
    /**
     * The strings of Contexa's own code. The {@link StringRedisTemplate} an application has is the application's, with its
     * client and its waits; a request must not wait as long on what Contexa reads for it.
     */
    @Bean(name = "contexaStringRedisTemplate", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaStringRedisTemplate")
    public StringRedisTemplate contexaStringRedisTemplate(RedisConnectionFactory connectionFactory) {
        ContexaRedisRequestPath requestPath = requestPath();
        StringRedisTemplate template = requestPath != null ? new WatchedStringRedisTemplate(requestPath.gate()) : new StringRedisTemplate();
        template.setConnectionFactory(requestPath != null ? requestPath.connections() : connectionFactory);
        template.setEnableTransactionSupport(false);
        template.afterPropertiesSet();
        return template;
    }

    /** Only the distributed mode keeps Contexa's state in Redis; an application's own Redis gets no client of Contexa's. */
    @Bean(name = "contexaRedisRequestPath")
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    ContexaRedisRequestPath contexaRedisRequestPath(RedisConnectionFactory connectionFactory, ObjectProvider<ContexaStores> stores) {
        return new ContexaRedisRequestPath(connectionFactory, stores.getIfAvailable(ContexaStores::new).redis());
    }

    /** A Redis Cluster is named at the start; only the distributed mode keeps Contexa's state in Redis. */
    @Bean(name = "contexaRedisClusterNotice", defaultCandidate = false)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    RedisClusterNotice redisClusterNotice(RedisConnectionFactory connectionFactory,
                                          ObjectProvider<DataRedisConnectionDetails> connectionDetails) {
        return new RedisClusterNotice(connectionFactory, connectionDetails.getIfAvailable());
    }

    /** Only the distributed mode keeps Contexa's state in Redis and Kafka: an application without a name is told what that means. */
    @Bean(name = "contexaApplicationNamespaceNotice", defaultCandidate = false)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    ApplicationNamespaceNotice applicationNamespaceNotice() {
        return new ApplicationNamespaceNotice();
    }

    private <K, V> RedisTemplate<K, V> newTemplate(RedisConnectionFactory connectionFactory) {
        ContexaRedisRequestPath requestPath = requestPath();
        RedisTemplate<K, V> template = requestPath != null ? new WatchedRedisTemplate<>(requestPath.gate()) : new RedisTemplate<>();
        template.setConnectionFactory(requestPath != null ? requestPath.connections() : connectionFactory);
        return template;
    }

    @Nullable
    private ContexaRedisRequestPath requestPath() {
        return requestPaths != null ? requestPaths.getIfAvailable() : null;
    }

    private JsonMapper.Builder createBaseMapperBuilder() {
        return ContexaJsonMappers.builder()
                .disable(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS)
                .changeDefaultVisibility(visibility ->
                        visibility.withVisibility(PropertyAccessor.ALL, JsonAutoDetect.Visibility.ANY));
    }
}
