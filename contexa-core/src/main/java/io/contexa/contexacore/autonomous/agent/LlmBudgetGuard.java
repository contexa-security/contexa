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
package io.contexa.contexacore.autonomous.agent;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacommon.store.StoreFailures;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.lang.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Atomic per-minute, per-hour, and per-day LLM call, token, and estimated cost (in micro-dollars, {@code $1 = 1_000_000})
 * guard preventing Denial-of-Wallet (DoW) exhaustion under autonomous agent swarms. Once a cap is reached, callers
 * degrade deterministically without issuing an external LLM request.
 */
@Slf4j
public class LlmBudgetGuard {

    /** Configured caps; any value {@code <= 0} disables that specific cap. */
    public record Settings(boolean enabled, long maxCallsPerMinute, long maxTokensPerHour,
                           long maxMicroDollarsPerDay, int estimatedClusterNodes) {

        public static Settings defaults() {
            return new Settings(false, 600, 2_000_000, 10_000_000, 1);
        }
    }

    /** Result of a budget reservation or check. */
    public record Permit(boolean admitted, @Nullable String exceededWindow, long currentUsage, long limit) {

        public static final Permit ALLOWED = new Permit(true, null, 0, 0);
    }

    private static final class BucketCounter {
        long bucketId;
        long value;
    }

    private static final class RedisSupport {

        @SuppressWarnings("rawtypes")
        private static final DefaultRedisScript<List> TRY_CONSUME_SCRIPT = new DefaultRedisScript<>(
                "local key = KEYS[1]\n"
                        + "local delta = tonumber(ARGV[1])\n"
                        + "local limit = tonumber(ARGV[2])\n"
                        + "local ttlMs = tonumber(ARGV[3])\n"
                        + "local cur = tonumber(redis.call('GET', key) or '0')\n"
                        + "if cur + delta > limit then\n"
                        + "  return {0, cur}\n"
                        + "end\n"
                        + "local nextVal = redis.call('INCRBY', key, delta)\n"
                        + "if nextVal == delta then\n"
                        + "  redis.call('PEXPIRE', key, ttlMs)\n"
                        + "end\n"
                        + "return {1, nextVal}\n",
                List.class);

        static StringRedisTemplate requireTemplate(Object candidate) {
            if (candidate instanceof StringRedisTemplate template) {
                return template;
            }
            throw new IllegalArgumentException("Expected StringRedisTemplate but received " + candidate.getClass().getName());
        }

        @Nullable
        static List<?> consume(Object redisTemplate, String redisKey, long delta, long limit, long ttlMs) {
            return ((StringRedisTemplate) redisTemplate).execute(TRY_CONSUME_SCRIPT, List.of(redisKey),
                    Long.toString(delta), Long.toString(limit), Long.toString(ttlMs));
        }

        static void consumeUnbounded(Object redisTemplate, String redisKey, long delta, long ttlMs) {
            StringRedisTemplate template = (StringRedisTemplate) redisTemplate;
            Long next = template.opsForValue().increment(redisKey, delta);
            if (next != null && next == delta) {
                template.expire(redisKey, Duration.ofMillis(ttlMs));
            }
        }
    }

    private static final long MINUTE_MS = Duration.ofMinutes(1).toMillis();
    private static final long HOUR_MS = Duration.ofHours(1).toMillis();
    private static final long DAY_MS = Duration.ofDays(1).toMillis();
    private static final long DEFAULT_REDIS_OUTAGE_COOLDOWN_MS = 5_000L;

    private final Settings settings;
    @Nullable
    private final Object redisTemplate;
    private final Clock clock;
    private final int clusterNodes;
    private final Map<String, BucketCounter> localCounters;
    private final AtomicLong redisOpenUntilMillis = new AtomicLong();
    private volatile long redisOutageCooldownMillis = DEFAULT_REDIS_OUTAGE_COOLDOWN_MS;

    public LlmBudgetGuard(Settings settings) {
        this(settings, null, null);
    }

    /**
     * Accepts an optional {@link StringRedisTemplate} typed as {@link Object} so reflective inspection of constructors
     * on standalone classpaths without Spring Data Redis does not trigger {@link NoClassDefFoundError}.
     */
    public LlmBudgetGuard(@Nullable Settings settings, @Nullable Object redisTemplate,
                          @Nullable Clock clock) {
        this.settings = settings != null ? settings : Settings.defaults();
        this.redisTemplate = redisTemplate != null ? RedisSupport.requireTemplate(redisTemplate) : null;
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.clusterNodes = Math.max(1, this.settings.estimatedClusterNodes());
        Cache<String, BucketCounter> cache = ContexaCaffeine.newBuilder().maximumSize(20_000).build();
        this.localCounters = cache.asMap();
    }

    public boolean isEnabled() {
        return settings.enabled();
    }

    /**
     * Checks whether an LLM call under {@code scope} fits within the configured minute-call, hour-token, and
     * day-cost budgets using estimated token and micro-dollar deltas.
     */
    public Permit tryAcquire(@Nullable String scope, long estimatedTokens, long estimatedMicroDollars) {
        if (!settings.enabled()) {
            return Permit.ALLOWED;
        }
        String keyScope = scope != null && !scope.isBlank() ? scope.trim() : "global";
        long nowMs = clock.millis();

        Permit calls = consume(keyScope, "calls-1m", Math.floorDiv(nowMs, MINUTE_MS), MINUTE_MS * 2L,
                1L, settings.maxCallsPerMinute());
        if (!calls.admitted()) {
            return calls;
        }
        if (estimatedTokens > 0) {
            Permit tokens = consume(keyScope, "tokens-1h", Math.floorDiv(nowMs, HOUR_MS), HOUR_MS * 2L,
                    estimatedTokens, settings.maxTokensPerHour());
            if (!tokens.admitted()) {
                return tokens;
            }
        }
        if (estimatedMicroDollars > 0) {
            Permit cost = consume(keyScope, "cost-1d", Math.floorDiv(nowMs, DAY_MS), DAY_MS * 2L,
                    estimatedMicroDollars, settings.maxMicroDollarsPerDay());
            if (!cost.admitted()) {
                return cost;
            }
        }
        return Permit.ALLOWED;
    }

    /** Records additional post-call usage delta (actual minus estimated) without rejecting the completed call. */
    public void recordActualDelta(@Nullable String scope, long extraTokens, long extraMicroDollars) {
        if (!settings.enabled()) {
            return;
        }
        String keyScope = scope != null && !scope.isBlank() ? scope.trim() : "global";
        long nowMs = clock.millis();
        if (extraTokens > 0 && settings.maxTokensPerHour() > 0) {
            consumeUnbounded(keyScope, "tokens-1h", Math.floorDiv(nowMs, HOUR_MS), HOUR_MS * 2L, extraTokens);
        }
        if (extraMicroDollars > 0 && settings.maxMicroDollarsPerDay() > 0) {
            consumeUnbounded(keyScope, "cost-1d", Math.floorDiv(nowMs, DAY_MS), DAY_MS * 2L, extraMicroDollars);
        }
    }

    private Permit consume(String scope, String windowName, long bucketId, long ttlMs, long delta, long limit) {
        if (limit <= 0) {
            return Permit.ALLOWED;
        }
        if (redisTemplate != null) {
            long nowMs = clock.millis();
            long split = Math.max(1L, limit / clusterNodes);
            if (nowMs < redisOpenUntilMillis.get()) {
                return consumeLocal(scope, windowName, bucketId, delta, split);
            }
            try {
                String redisKey = ZeroTrustRedisKeys.llmBudgetCounter(scope, windowName, bucketId);
                List<?> result = RedisSupport.consume(redisTemplate, redisKey, delta, limit, ttlMs);
                if (result != null && result.size() >= 2) {
                    if (redisOpenUntilMillis.get() != 0L) {
                        redisOpenUntilMillis.set(0L);
                    }
                    boolean admitted = ((Number) result.get(0)).longValue() == 1L;
                    long usage = ((Number) result.get(1)).longValue();
                    return admitted ? new Permit(true, null, usage, limit)
                            : new Permit(false, windowName, usage, limit);
                }
            } catch (RuntimeException ex) {
                if (redisOutageCooldownMillis > 0L) {
                    redisOpenUntilMillis.set(nowMs + redisOutageCooldownMillis);
                }
                if (!StoreFailures.isReportedOutage(ex)) {
                    log.warn("[LlmBudgetGuard] Redis budget update failed; opening short-lived circuit and falling back locally: window={}",
                            windowName, ex);
                }
                return consumeLocal(scope, windowName, bucketId, delta, split);
            }
        }
        return consumeLocal(scope, windowName, bucketId, delta, limit);
    }

    private void consumeUnbounded(String scope, String windowName, long bucketId, long ttlMs, long delta) {
        if (redisTemplate != null && clock.millis() >= redisOpenUntilMillis.get()) {
            try {
                String redisKey = ZeroTrustRedisKeys.llmBudgetCounter(scope, windowName, bucketId);
                RedisSupport.consumeUnbounded(redisTemplate, redisKey, delta, ttlMs);
                return;
            } catch (RuntimeException ex) {
                if (redisOutageCooldownMillis > 0L) {
                    redisOpenUntilMillis.set(clock.millis() + redisOutageCooldownMillis);
                }
                if (!StoreFailures.isReportedOutage(ex)) {
                    log.warn("[LlmBudgetGuard] Redis actual delta failed; recording locally: window={}",
                            windowName, ex);
                }
            }
        }
        consumeLocal(scope, windowName, bucketId, delta, Long.MAX_VALUE);
    }

    private Permit consumeLocal(String scope, String windowName, long bucketId, long delta, long limit) {
        String key = scope + ":" + windowName;
        boolean[] admitted = new boolean[1];
        long[] usage = new long[1];
        localCounters.compute(key, (ignored, existing) -> {
            BucketCounter counter = existing != null ? existing : new BucketCounter();
            if (counter.bucketId != bucketId) {
                counter.bucketId = bucketId;
                counter.value = 0;
            }
            if (limit != Long.MAX_VALUE && counter.value > limit - delta) {
                admitted[0] = false;
                usage[0] = counter.value;
                return counter;
            }
            counter.value += delta;
            admitted[0] = true;
            usage[0] = counter.value;
            return counter;
        });
        return admitted[0] ? new Permit(true, null, usage[0], limit)
                : new Permit(false, windowName, usage[0], limit);
    }
}
