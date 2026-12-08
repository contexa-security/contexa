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

import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.util.StringUtils;

import java.security.SecureRandom;
import java.util.HexFormat;
import java.util.Objects;

/**
 * Bootstraps and aligns the cluster-shared HMAC key for {@link RequestFactRedaction#queryReference(String)} across
 * distributed nodes via Redis {@code SETNX}.
 * <p>
 * When {@code contexa.security.query-reference-key} is explicitly configured in properties, that key takes precedence
 * and Redis is not consulted. Otherwise, the first node to start writes a fresh 32-byte random key atomically under
 * {@link ZeroTrustRedisKeys#queryReferenceKey()} and every node reads and binds that exact key so Redis-backed
 * {@code AgentAllowReuse} and {@code AgentDecisionFlights} match identical query references cluster-wide.
 */
@Slf4j
public class RedisQueryReferenceKeySynchronizer {

    private static final int KEY_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final StringRedisTemplate redisTemplate;

    public RedisQueryReferenceKeySynchronizer(StringRedisTemplate redisTemplate) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate");
    }

    /**
     * Synchronizes the shared query-reference key once unless an explicit property secret is already configured.
     *
     * @return {@code true} if a shared key is now active (explicitly configured or synchronized from Redis)
     */
    public boolean synchronize() {
        if (RequestFactRedaction.isQueryReferenceKeyConfigured()) {
            return true;
        }
        String redisKey = ZeroTrustRedisKeys.queryReferenceKey();
        try {
            byte[] candidate = new byte[KEY_BYTES];
            RANDOM.nextBytes(candidate);
            String candidateHex = HexFormat.of().formatHex(candidate);
            redisTemplate.opsForValue().setIfAbsent(redisKey, candidateHex);
            String storedHex = redisTemplate.opsForValue().get(redisKey);
            if (!StringUtils.hasText(storedHex)) {
                log.warn("[Contexa] Shared query-reference key at {} was empty; falling back to per-process key", redisKey);
                return false;
            }
            byte[] sharedKey = HexFormat.of().parseHex(storedHex.trim());
            if (sharedKey.length < 16) {
                log.warn("[Contexa] Shared query-reference key at {} was shorter than 16 bytes; falling back to per-process key", redisKey);
                return false;
            }
            RequestFactRedaction.configureQueryReferenceKey(sharedKey);
            log.info("[Contexa] Synchronized cluster-shared query-reference HMAC key from {}", redisKey);
            return true;
        } catch (RuntimeException e) {
            log.warn("[Contexa] Could not synchronize shared query-reference key from {}: {}; falling back to per-process key",
                    redisKey, e.getMessage());
            return false;
        }
    }
}
