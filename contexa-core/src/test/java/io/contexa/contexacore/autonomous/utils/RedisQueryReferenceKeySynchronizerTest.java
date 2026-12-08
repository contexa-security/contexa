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
package io.contexa.contexacore.autonomous.utils;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedisQueryReferenceKeySynchronizerTest {

    @AfterEach
    void tearDown() {
        RequestFactRedaction.resetQueryReferenceKeyForTest();
    }

    @Test
    @DisplayName("Two distributed nodes synchronize the same cluster HMAC key via Redis SETNX")
    @SuppressWarnings("unchecked")
    void twoNodesShareTheSameKeyViaRedisSetIfAbsent() {
        ConcurrentMap<String, String> fakeRedis = new ConcurrentHashMap<>();
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        ValueOperations<String, String> ops = mock(ValueOperations.class);
        when(redis.opsForValue()).thenReturn(ops);
        when(ops.setIfAbsent(anyString(), anyString())).thenAnswer(inv ->
                fakeRedis.putIfAbsent(inv.getArgument(0), inv.getArgument(1)) == null);
        when(ops.get(anyString())).thenAnswer(inv -> fakeRedis.get(inv.getArgument(0)));

        RedisQueryReferenceKeySynchronizer node1 = new RedisQueryReferenceKeySynchronizer(redis);
        assertThat(node1.synchronize()).isTrue();
        String refNode1 = RequestFactRedaction.queryReference("size=5&docId=DWG-001");

        // Simulate second JVM starting with its own fresh random key
        RequestFactRedaction.resetQueryReferenceKeyForTest();
        String beforeSync = RequestFactRedaction.queryReference("size=5&docId=DWG-001");
        assertThat(beforeSync).isNotEqualTo(refNode1);

        RedisQueryReferenceKeySynchronizer node2 = new RedisQueryReferenceKeySynchronizer(redis);
        assertThat(node2.synchronize()).isTrue();
        String refNode2 = RequestFactRedaction.queryReference("size=5&docId=DWG-001");

        assertThat(refNode2).isEqualTo(refNode1);
    }

    @Test
    @DisplayName("An explicitly configured secret takes precedence and skips Redis lookup")
    void explicitSecretTakesPrecedenceOverRedis() {
        StringRedisTemplate redis = mock(StringRedisTemplate.class);
        RequestFactRedaction.configureQueryReferenceKeyFromSecret("explicit-prod-secret");
        String expected = RequestFactRedaction.queryReference("id=99");

        RedisQueryReferenceKeySynchronizer sync = new RedisQueryReferenceKeySynchronizer(redis);
        assertThat(sync.synchronize()).isTrue();
        assertThat(RequestFactRedaction.queryReference("id=99")).isEqualTo(expected);
        verify(redis, never()).opsForValue();
    }
}
