/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexacore.security.async;

import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedisAsyncSecurityContextProviderRegressionTest {

    @Test
    @SuppressWarnings("unchecked")
    void transientRedisFailureIsNotNegativeCached() {
        RedisTemplate<String, Object> redis = mock(RedisTemplate.class);
        ValueOperations<String, Object> values = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(values);

        AsyncAuthenticationData recovered = AsyncAuthenticationData.builder()
                .userId("alice")
                .sessionId("s-1")
                .authorities(List.of("ROLE_USER"))
                .createdAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(300))
                .build();
        when(values.get(anyString()))
                .thenThrow(new RedisConnectionFailureException("temporary outage"))
                .thenReturn(recovered);

        RedisAsyncSecurityContextProvider provider = new RedisAsyncSecurityContextProvider(
                redis, Duration.ofMinutes(5));

        assertThat(provider.resolveByUserId("alice")).isEmpty();
        Optional<AsyncAuthenticationData> second = provider.resolveByUserId("alice");
        assertThat(second).isPresent();
        assertThat(second.get().getUserId()).isEqualTo("alice");
        verify(values, times(2)).get(anyString());
    }
}
