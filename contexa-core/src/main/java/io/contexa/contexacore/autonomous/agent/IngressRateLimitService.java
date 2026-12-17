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
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Deterministic, O(1) memory and CPU two-bucket sliding-window rate limiter protecting Contexa ahead of database,
 * store, and LLM layers against high-RPS swarm bursts (OWASP ASI08, ASI10). Uses Redis atomic Lua counters when a
 * {@link StringRedisTemplate} is supplied and splits the limit by {@code estimatedClusterNodes} on local fallback
 * during Redis outages.
 */
@Slf4j
public class IngressRateLimitService {

    /** Rate-limit enforcement tiers evaluated before expensive downstream work. */
    public enum Tier {
        GLOBAL,
        IP,
        DELEGATOR_SWARM,
        AGENT,
        DELEGATION,
        PERSON,
        SERVICE_CLIENT,
        CONFIRMATION_POLL,
        AUTHZEN
    }

    /** Per-tier limit settings; a limit {@code <= 0} disables that tier. */
    public record Settings(boolean enabled, Duration window, int estimatedClusterNodes, int maxLocalKeys,
                           Map<Tier, Integer> limits) {

        public static Settings defaults() {
            Map<Tier, Integer> defaults = new EnumMap<>(Tier.class);
            defaults.put(Tier.GLOBAL, 60_000);
            defaults.put(Tier.IP, 1_200);
            defaults.put(Tier.DELEGATOR_SWARM, 600);
            defaults.put(Tier.AGENT, 600);
            defaults.put(Tier.DELEGATION, 120);
            defaults.put(Tier.PERSON, 600);
            defaults.put(Tier.SERVICE_CLIENT, 1_200);
            defaults.put(Tier.CONFIRMATION_POLL, 120);
            defaults.put(Tier.AUTHZEN, 1_200);
            return new Settings(false, Duration.ofMinutes(1), 1, 100_000, Map.copyOf(defaults));
        }

        public int limitFor(Tier tier) {
            if (limits == null || tier == null) {
                return 0;
            }
            return limits.getOrDefault(tier, 0);
        }
    }

    /** Result of a single admission check. */
    public record Decision(boolean admitted, @Nullable Tier tier, long estimatedCount, int limit,
                           long retryAfterSeconds) {

        public static final Decision ALLOWED = new Decision(true, null, 0, 0, 0);
    }

    private static final class TwoBucket {
        long currentBucketId = Long.MIN_VALUE;
        long currentCount;
        long previousBucketId = Long.MIN_VALUE;
        long previousCount;
    }

    /**
     * Atomically evaluates the two-bucket weighted sliding-window estimate and increments the current bucket only when
     * the request fits inside {@code limit} (rejected excess requests never inflate the counter).
     */
    private static final class RedisSupport {

        @SuppressWarnings("rawtypes")
        private static final DefaultRedisScript<List> TRY_ADMIT_SCRIPT = new DefaultRedisScript<>(
                "local curKey = KEYS[1]\n"
                        + "local prevKey = KEYS[2]\n"
                        + "local limit = tonumber(ARGV[1])\n"
                        + "local prevWeightScaled = tonumber(ARGV[2])\n"
                        + "local ttlMs = tonumber(ARGV[3])\n"
                        + "local cur = tonumber(redis.call('GET', curKey) or '0')\n"
                        + "local prev = tonumber(redis.call('GET', prevKey) or '0')\n"
                        + "local est = math.floor((prev * prevWeightScaled) / 1000000) + cur\n"
                        + "if est >= limit then\n"
                        + "  return {0, est + 1}\n"
                        + "end\n"
                        + "local nextCur = redis.call('INCR', curKey)\n"
                        + "if nextCur == 1 then\n"
                        + "  redis.call('PEXPIRE', curKey, ttlMs)\n"
                        + "end\n"
                        + "return {1, est + 1}\n",
                List.class);

        static StringRedisTemplate requireTemplate(Object candidate) {
            if (candidate instanceof StringRedisTemplate template) {
                return template;
            }
            throw new IllegalArgumentException("Expected StringRedisTemplate but received " + candidate.getClass().getName());
        }

        @Nullable
        static List<?> tryAdmit(Object redisTemplate, String curKey, String prevKey,
                                int limit, long prevWeightScaled, long ttlMs) {
            return ((StringRedisTemplate) redisTemplate).execute(TRY_ADMIT_SCRIPT, List.of(curKey, prevKey),
                    Integer.toString(limit), Long.toString(prevWeightScaled), Long.toString(ttlMs));
        }
    }

    private static final long WEIGHT_SCALE = 1_000_000L;
    private static final long DEFAULT_REDIS_OUTAGE_COOLDOWN_MS = 5_000L;

    private final Settings settings;
    @Nullable
    private final Object redisTemplate;
    private final Clock clock;
    private final Cache<String, TwoBucket> localCache;
    private final Map<String, TwoBucket> localBuckets;
    private final long windowMs;
    private final int clusterNodes;
    private final AtomicLong redisOpenUntilMillis = new AtomicLong();
    private volatile long redisOutageCooldownMillis = DEFAULT_REDIS_OUTAGE_COOLDOWN_MS;

    public IngressRateLimitService(Settings settings) {
        this(settings, null, null);
    }

    /**
     * Accepts an optional {@link StringRedisTemplate} typed as {@link Object} so reflective inspection of constructors
     * on standalone classpaths without Spring Data Redis does not trigger {@link NoClassDefFoundError}.
     */
    public IngressRateLimitService(@Nullable Settings settings, @Nullable Object redisTemplate,
                                   @Nullable Clock clock) {
        this.settings = settings != null ? settings : Settings.defaults();
        this.redisTemplate = redisTemplate != null ? RedisSupport.requireTemplate(redisTemplate) : null;
        this.clock = clock != null ? clock : Clock.systemUTC();
        Duration window = this.settings.window() != null && this.settings.window().toMillis() >= 1000L
                ? this.settings.window() : Duration.ofMinutes(1);
        this.windowMs = window.toMillis();
        this.clusterNodes = Math.max(1, this.settings.estimatedClusterNodes());
        int capacity = Math.max(1_000, this.settings.maxLocalKeys());
        this.localCache = ContexaCaffeine.newBuilder().maximumSize(capacity).build();
        this.localBuckets = this.localCache.asMap();
    }

    public boolean isEnabled() {
        return settings.enabled();
    }

    /** Configures how long Redis calls are skipped after a failure before a half-open probe is attempted. */
    public void setRedisOutageCooldownMillis(long redisOutageCooldownMillis) {
        this.redisOutageCooldownMillis = Math.max(0L, redisOutageCooldownMillis);
    }

    /** Evaluates {@code tier} for {@code subjectKey} without mutating the counter when already at the limit. */
    public Decision tryAdmit(Tier tier, @Nullable String subjectKey) {
        if (!settings.enabled() || tier == null) {
            return Decision.ALLOWED;
        }
        int limit = settings.limitFor(tier);
        if (limit <= 0) {
            return Decision.ALLOWED;
        }
        String key = subjectKey != null && !subjectKey.isBlank() ? subjectKey.trim() : "global";
        long nowMs = clock.millis();
        long bucketId = Math.floorDiv(nowMs, windowMs);
        long elapsedMs = Math.floorMod(nowMs, windowMs);
        long prevWeightScaled = ((windowMs - elapsedMs) * WEIGHT_SCALE) / windowMs;
        long retryAfterSeconds = Math.max(1L, ((windowMs - elapsedMs) + 999L) / 1000L);

        if (redisTemplate != null) {
            int splitLimit = Math.max(1, limit / clusterNodes);
            if (nowMs < redisOpenUntilMillis.get()) {
                return tryAdmitLocal(tier, key, bucketId, prevWeightScaled, splitLimit, retryAfterSeconds);
            }
            try {
                String curKey = ZeroTrustRedisKeys.ingressRateLimitBucket(tier.name(), key, bucketId);
                String prevKey = ZeroTrustRedisKeys.ingressRateLimitBucket(tier.name(), key, bucketId - 1);
                List<?> result = RedisSupport.tryAdmit(redisTemplate, curKey, prevKey, limit,
                        prevWeightScaled, windowMs * 2L);
                if (result != null && result.size() >= 2) {
                    if (redisOpenUntilMillis.get() != 0L) {
                        redisOpenUntilMillis.set(0L);
                    }
                    boolean admitted = ((Number) result.get(0)).longValue() == 1L;
                    long count = ((Number) result.get(1)).longValue();
                    return admitted ? new Decision(true, tier, count, limit, 0)
                            : new Decision(false, tier, count, limit, retryAfterSeconds);
                }
            } catch (RuntimeException ex) {
                if (redisOutageCooldownMillis > 0L) {
                    redisOpenUntilMillis.set(nowMs + redisOutageCooldownMillis);
                }
                if (!StoreFailures.isReportedOutage(ex)) {
                    log.warn("[IngressRateLimit] Redis check failed; opening short-lived circuit and falling back locally with split limit: tier={}",
                            tier, ex);
                }
                return tryAdmitLocal(tier, key, bucketId, prevWeightScaled, splitLimit, retryAfterSeconds);
            }
        }
        return tryAdmitLocal(tier, key, bucketId, prevWeightScaled, limit, retryAfterSeconds);
    }

    /** Evaluates an ordered map of {@code (tier, subjectKey)} pairs and returns the first refusal, if any. */
    public Decision tryAdmitAll(Map<Tier, String> checks) {
        if (!settings.enabled() || checks == null || checks.isEmpty()) {
            return Decision.ALLOWED;
        }
        for (Map.Entry<Tier, String> entry : checks.entrySet()) {
            Decision decision = tryAdmit(entry.getKey(), entry.getValue());
            if (!decision.admitted()) {
                return decision;
            }
        }
        return Decision.ALLOWED;
    }

    public int trackedLocalKeys() {
        localCache.cleanUp();
        return localBuckets.size();
    }

    private Decision tryAdmitLocal(Tier tier, String key, long bucketId, long prevWeightScaled, int limit,
                                   long retryAfterSeconds) {
        String composite = tier.name() + ":" + key;
        boolean[] admitted = new boolean[1];
        long[] estimated = new long[1];
        localBuckets.compute(composite, (ignored, existing) -> {
            TwoBucket bucket = existing != null ? existing : new TwoBucket();
            if (bucket.currentBucketId != bucketId) {
                if (bucket.currentBucketId == bucketId - 1) {
                    bucket.previousBucketId = bucket.currentBucketId;
                    bucket.previousCount = bucket.currentCount;
                } else {
                    bucket.previousBucketId = bucketId - 1;
                    bucket.previousCount = 0;
                }
                bucket.currentBucketId = bucketId;
                bucket.currentCount = 0;
            }
            long prev = bucket.previousBucketId == bucketId - 1 ? bucket.previousCount : 0;
            long est = (prev * prevWeightScaled) / WEIGHT_SCALE + bucket.currentCount;
            if (est >= limit) {
                admitted[0] = false;
                estimated[0] = est + 1;
                return bucket;
            }
            bucket.currentCount++;
            admitted[0] = true;
            estimated[0] = est + 1;
            return bucket;
        });
        return admitted[0] ? new Decision(true, tier, estimated[0], limit, 0)
                : new Decision(false, tier, estimated[0], limit, retryAfterSeconds);
    }
}
