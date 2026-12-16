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
import org.springframework.data.redis.core.script.DefaultRedisScript;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.BooleanSupplier;

/**
 * Redis-backed {@link ChangedContextCoordinationStore} that shares changed-context analysis dedup, unanswered pause,
 * and new-context limit decisions across every node in distributed mode, falling back locally when Redis is down.
 */
@Slf4j
public class RedisChangedContextCoordinationStore implements ChangedContextCoordinationStore {

    private static final String GRANTED_SUFFIX = "|1";
    private static final String REFUSED_SUFFIX = "|0";
    private static final String PENDING_PREFIX = "|PENDING|";
    private static final long PENDING_LEASE_MS = 3_000L;
    private static final long WAIT_TIMEOUT_MS = 2_000L;
    private static final long WAIT_POLL_MS = 15L;

    /**
     * Atomically inspects the existing decision for the marker or claims a short-lived pending lease so only one
     * node invokes {@code takeSlot} for a given {@code (question, against)} pair.
     */
    private static final DefaultRedisScript<String> CLAIM_LIMIT_PLACE_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local granted = ARGV[1]\n"
                    + "local refused = ARGV[2]\n"
                    + "local pendingPrefix = ARGV[3]\n"
                    + "local pendingVal = ARGV[4]\n"
                    + "local leaseMs = tonumber(ARGV[5])\n"
                    + "local cur = redis.call('GET', key)\n"
                    + "if cur == granted then return 'GRANTED' end\n"
                    + "if cur == refused then return 'REFUSED' end\n"
                    + "if cur and string.sub(cur, 1, #pendingPrefix) == pendingPrefix then return 'PENDING' end\n"
                    + "redis.call('SET', key, pendingVal, 'PX', leaseMs)\n"
                    + "return 'CLAIMED'\n",
            String.class);

    /** Writes the final verdict only if this caller still owns the pending lease. */
    private static final DefaultRedisScript<String> COMMIT_LIMIT_PLACE_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local expectedPending = ARGV[1]\n"
                    + "local finalVal = ARGV[2]\n"
                    + "local ttlMs = tonumber(ARGV[3])\n"
                    + "local granted = ARGV[4]\n"
                    + "local refused = ARGV[5]\n"
                    + "local cur = redis.call('GET', key)\n"
                    + "if cur == expectedPending or not cur then\n"
                    + "  redis.call('SET', key, finalVal, 'PX', ttlMs)\n"
                    + "  return finalVal\n"
                    + "end\n"
                    + "if cur == granted or cur == refused then return cur end\n"
                    + "return finalVal\n",
            String.class);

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
        String pendingPrefix = marker + PENDING_PREFIX;
        String pendingVal = pendingPrefix + UUID.randomUUID();
        Duration effectiveTtl = positiveTtl(ttl, Duration.ofMinutes(5));
        long deadline = System.currentTimeMillis() + WAIT_TIMEOUT_MS;
        try {
            while (true) {
                String state = stringRedisTemplate.execute(CLAIM_LIMIT_PLACE_SCRIPT, List.of(key),
                        grantedVal, refusedVal, pendingPrefix, pendingVal, Long.toString(PENDING_LEASE_MS));
                if ("GRANTED".equals(state)) {
                    return true;
                }
                if ("REFUSED".equals(state)) {
                    return false;
                }
                if ("CLAIMED".equals(state)) {
                    boolean taken = takeSlot.getAsBoolean();
                    String finalVal = taken ? grantedVal : refusedVal;
                    String committed = stringRedisTemplate.execute(COMMIT_LIMIT_PLACE_SCRIPT, List.of(key),
                            pendingVal, finalVal, Long.toString(effectiveTtl.toMillis()), grantedVal, refusedVal);
                    return grantedVal.equals(committed != null ? committed : finalVal);
                }
                if (System.currentTimeMillis() >= deadline) {
                    boolean taken = takeSlot.getAsBoolean();
                    stringRedisTemplate.opsForValue().set(key, taken ? grantedVal : refusedVal, effectiveTtl);
                    return taken;
                }
                try {
                    Thread.sleep(WAIT_POLL_MS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return fallback.resolveLimitPlace(question, marker, effectiveTtl, takeSlot);
                }
            }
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
