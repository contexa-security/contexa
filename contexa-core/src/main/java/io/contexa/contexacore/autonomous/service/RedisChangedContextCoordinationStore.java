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
package io.contexa.contexacore.autonomous.service;

import io.contexa.contexacommon.store.StoreFailures;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Redis-backed {@link ChangedContextCoordinationStore} that shares changed-context analysis dedup, unanswered pause,
 * and new-context limit decisions across every node in distributed mode, falling back locally when Redis is down.
 */
@Slf4j
public class RedisChangedContextCoordinationStore implements ChangedContextCoordinationStore {

    private static final String GRANTED_SUFFIX = "|1";
    private static final String REFUSED_SUFFIX = "|0";

    private final StringRedisTemplate stringRedisTemplate;
    private final InMemoryChangedContextCoordinationStore fallback;

    public RedisChangedContextCoordinationStore(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate");
        this.fallback = new InMemoryChangedContextCoordinationStore();
    }

    @Override
    public boolean claimAskedAbout(String question, Duration ttl) {
        String key = ZeroTrustRedisKeys.changedContextAskedAbout(question);
        Duration effectiveTtl = positiveTtl(ttl, Duration.ofSeconds(90));
        try {
            Boolean claimed = stringRedisTemplate.opsForValue().setIfAbsent(key, "1", effectiveTtl);
            return Boolean.TRUE.equals(claimed);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.warn("[ChangedContext] Distributed claimAskedAbout failed; falling back locally: {}", e.getMessage());
            }
            return fallback.claimAskedAbout(question, effectiveTtl);
        }
    }

    @Override
    public boolean isUnanswered(String question) {
        String key = ZeroTrustRedisKeys.changedContextUnanswered(question);
        try {
            return Boolean.TRUE.equals(stringRedisTemplate.hasKey(key));
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.warn("[ChangedContext] Distributed isUnanswered failed; falling back locally: {}", e.getMessage());
            }
            return fallback.isUnanswered(question);
        }
    }

    @Override
    public void markUnanswered(String question, Duration ttl) {
        String key = ZeroTrustRedisKeys.changedContextUnanswered(question);
        Duration effectiveTtl = positiveTtl(ttl, Duration.ofSeconds(60));
        try {
            stringRedisTemplate.opsForValue().set(key, "1", effectiveTtl);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.warn("[ChangedContext] Distributed markUnanswered failed; falling back locally: {}", e.getMessage());
            }
            fallback.markUnanswered(question, effectiveTtl);
        }
    }

    @Override
    public boolean resolveLimitPlace(String question, String against, Duration ttl, BooleanSupplier takeSlot) {
        String key = ZeroTrustRedisKeys.changedContextLimitPlace(question);
        String marker = against != null ? against : "";
        String grantedVal = marker + GRANTED_SUFFIX;
        String refusedVal = marker + REFUSED_SUFFIX;
        Duration effectiveTtl = positiveTtl(ttl, Duration.ofMinutes(5));
        try {
            String stored = stringRedisTemplate.opsForValue().get(key);
            if (grantedVal.equals(stored)) {
                return true;
            }
            if (refusedVal.equals(stored)) {
                return false;
            }
            boolean taken = takeSlot.getAsBoolean();
            stringRedisTemplate.opsForValue().set(key, taken ? grantedVal : refusedVal, effectiveTtl);
            return taken;
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.warn("[ChangedContext] Distributed resolveLimitPlace failed; falling back locally: {}", e.getMessage());
            }
            return fallback.resolveLimitPlace(question, marker, effectiveTtl, takeSlot);
        }
    }

    private static Duration positiveTtl(Duration candidate, Duration defaultTtl) {
        return candidate != null && !candidate.isZero() && !candidate.isNegative() ? candidate : defaultTtl;
    }
}
