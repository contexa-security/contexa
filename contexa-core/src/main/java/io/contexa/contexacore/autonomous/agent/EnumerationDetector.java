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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Deterministic, bounded-memory detector for sequential IDOR / object enumeration bursts (OWASP ASI02, API1) without
 * invoking an LLM. Flags a subject when within a window it probes many distinct resource identifiers (especially with
 * a high 403/404 ratio or monotonically stepping numeric IDs). Shares state across nodes via Redis Lua when a
 * {@link StringRedisTemplate} is supplied and falls back locally during Redis outages.
 */
@Slf4j
public class EnumerationDetector {

    public record Settings(boolean enabled, Duration window, int distinctIdThreshold, int maxTrackedIdsPerSubject,
                           int maxTrackedSubjects, double minNotFoundOrDeniedRatio, int minSequentialSteps) {

        public static Settings defaults() {
            return new Settings(false, Duration.ofMinutes(1), 25, 256, 20_000, 0.4, 8);
        }
    }

    public record Assessment(boolean flagged, int distinctIds, int totalRequests, int deniedOrNotFound,
                             int sequentialStreak, @Nullable String reason) {

        public static final Assessment NORMAL = new Assessment(false, 0, 0, 0, 0, null);
    }

    private static final class SubjectWindow {
        long windowStartMs;
        final Set<String> distinctIds = new LinkedHashSet<>();
        int totalRequests;
        int deniedOrNotFound;
        Long lastNumericId;
        int sequentialStreak;
    }

    private static final long DEFAULT_REDIS_OUTAGE_COOLDOWN_MS = 5_000L;

    private static final class RedisSupport {

        @SuppressWarnings("rawtypes")
        private static final DefaultRedisScript<List> RECORD_SCRIPT = new DefaultRedisScript<>(
                "local stateKey = KEYS[1]\n"
                        + "local idsKey = KEYS[2]\n"
                        + "local resource = ARGV[1]\n"
                        + "local rejected = tonumber(ARGV[2])\n"
                        + "local hasNum = tonumber(ARGV[3])\n"
                        + "local numVal = tonumber(ARGV[4])\n"
                        + "local windowMs = tonumber(ARGV[5])\n"
                        + "local maxIds = tonumber(ARGV[6])\n"
                        + "local nowMs = tonumber(ARGV[7])\n"
                        + "local winStart = tonumber(redis.call('HGET', stateKey, 'ws') or '0')\n"
                        + "if winStart == 0 or (nowMs - winStart) >= windowMs then\n"
                        + "  redis.call('DEL', stateKey, idsKey)\n"
                        + "  redis.call('HSET', stateKey, 'ws', tostring(nowMs), 'tot', '0', 'den', '0', 'str', '0')\n"
                        + "  redis.call('PEXPIRE', stateKey, windowMs)\n"
                        + "end\n"
                        + "local tot = redis.call('HINCRBY', stateKey, 'tot', 1)\n"
                        + "local den = rejected == 1 and redis.call('HINCRBY', stateKey, 'den', 1) or tonumber(redis.call('HGET', stateKey, 'den') or '0')\n"
                        + "local isNew = 0\n"
                        + "local curSize = redis.call('SCARD', idsKey)\n"
                        + "if curSize < maxIds then\n"
                        + "  isNew = redis.call('SADD', idsKey, resource)\n"
                        + "  redis.call('PEXPIRE', idsKey, windowMs)\n"
                        + "  curSize = redis.call('SCARD', idsKey)\n"
                        + "elseif redis.call('SISMEMBER', idsKey, resource) == 0 then\n"
                        + "  isNew = 1\n"
                        + "end\n"
                        + "local streak = tonumber(redis.call('HGET', stateKey, 'str') or '0')\n"
                        + "if isNew == 1 and hasNum == 1 then\n"
                        + "  local lastStr = redis.call('HGET', stateKey, 'ln')\n"
                        + "  if lastStr and math.abs(numVal - tonumber(lastStr)) == 1 then\n"
                        + "    streak = streak + 1\n"
                        + "  else\n"
                        + "    streak = 1\n"
                        + "  end\n"
                        + "  redis.call('HSET', stateKey, 'ln', tostring(numVal), 'str', tostring(streak))\n"
                        + "end\n"
                        + "redis.call('PEXPIRE', stateKey, windowMs)\n"
                        + "return {curSize, tot, den, streak}\n",
                List.class);

        static StringRedisTemplate requireTemplate(Object candidate) {
            if (candidate instanceof StringRedisTemplate template) {
                return template;
            }
            throw new IllegalArgumentException("Expected StringRedisTemplate but received " + candidate.getClass().getName());
        }

        @Nullable
        static List<?> record(Object redisTemplate, String stateKey, String idsKey, String resource,
                              boolean rejected, @Nullable Long numeric, long windowMs, int maxIds, long nowMs) {
            return ((StringRedisTemplate) redisTemplate).execute(RECORD_SCRIPT, List.of(stateKey, idsKey),
                    resource, rejected ? "1" : "0", numeric != null ? "1" : "0",
                    numeric != null ? Long.toString(numeric) : "0",
                    Long.toString(windowMs), Integer.toString(maxIds), Long.toString(nowMs));
        }

        static void incrementDenied(Object redisTemplate, String stateKey, long windowMs) {
            StringRedisTemplate template = (StringRedisTemplate) redisTemplate;
            template.opsForHash().increment(stateKey, "den", 1L);
            template.expire(stateKey, Duration.ofMillis(windowMs));
        }
    }

    private final Settings settings;
    @Nullable
    private final Object redisTemplate;
    private final Clock clock;
    private final long windowMs;
    private final Map<String, SubjectWindow> windows;
    private final AtomicLong redisOpenUntilMillis = new AtomicLong();

    public EnumerationDetector(@Nullable Settings settings) {
        this(settings, null, null);
    }

    public EnumerationDetector(@Nullable Settings settings, @Nullable Clock clock) {
        this(settings, null, clock);
    }

    /**
     * Accepts an optional {@link StringRedisTemplate} typed as {@link Object} so reflective inspection of constructors
     * on standalone classpaths without Spring Data Redis does not trigger {@link NoClassDefFoundError}.
     */
    public EnumerationDetector(@Nullable Settings settings, @Nullable Object redisTemplate,
                               @Nullable Clock clock) {
        this.settings = settings != null ? settings : Settings.defaults();
        this.redisTemplate = redisTemplate != null ? RedisSupport.requireTemplate(redisTemplate) : null;
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.windowMs = this.settings.window() != null && this.settings.window().toMillis() >= 1000L
                ? this.settings.window().toMillis() : Duration.ofMinutes(1).toMillis();
        Cache<String, SubjectWindow> cache = ContexaCaffeine.newBuilder()
                .maximumSize(Math.max(1_000, this.settings.maxTrackedSubjects()))
                .build();
        this.windows = cache.asMap();
    }

    public boolean isEnabled() {
        return settings.enabled();
    }

    /**
     * Records one resource access outcome and reports whether it crosses the enumeration thresholds.
     *
     * @param subjectKey  normalized actor/delegation key
     * @param resourceKey resource identifier (for example {@code /orders/1042} or {@code 1042})
     * @param httpStatus  HTTP response status, or {@code 0} when evaluated pre-response
     */
    public Assessment record(@Nullable String subjectKey, @Nullable String resourceKey, int httpStatus) {
        if (!settings.enabled() || subjectKey == null || subjectKey.isBlank()
                || resourceKey == null || resourceKey.isBlank()) {
            return Assessment.NORMAL;
        }
        String key = subjectKey.trim();
        String resource = resourceKey.trim();
        long nowMs = clock.millis();
        boolean rejected = httpStatus == 403 || httpStatus == 404;
        Long numeric = trailingNumber(resource);

        if (redisTemplate != null && nowMs >= redisOpenUntilMillis.get()) {
            try {
                String stateKey = ZeroTrustRedisKeys.enumerationState(key);
                String idsKey = ZeroTrustRedisKeys.enumerationIds(key);
                List<?> res = RedisSupport.record(redisTemplate, stateKey, idsKey, resource, rejected, numeric,
                        windowMs, Math.max(1, settings.maxTrackedIdsPerSubject()), nowMs);
                if (res != null && res.size() >= 4) {
                    if (redisOpenUntilMillis.get() != 0L) {
                        redisOpenUntilMillis.set(0L);
                    }
                    int distinct = ((Number) res.get(0)).intValue();
                    int total = ((Number) res.get(1)).intValue();
                    int denied = ((Number) res.get(2)).intValue();
                    int streak = ((Number) res.get(3)).intValue();
                    return assess(distinct, total, denied, streak);
                }
            } catch (RuntimeException ex) {
                redisOpenUntilMillis.set(nowMs + DEFAULT_REDIS_OUTAGE_COOLDOWN_MS);
                if (!StoreFailures.isReportedOutage(ex)) {
                    log.warn("[EnumerationDetector] Redis check failed; falling back locally: subject={}", key, ex);
                }
            }
        }

        Assessment[] out = new Assessment[1];
        windows.compute(key, (ignored, existing) -> {
            SubjectWindow win = existing != null ? existing : new SubjectWindow();
            if (nowMs - win.windowStartMs >= windowMs) {
                win.windowStartMs = nowMs;
                win.distinctIds.clear();
                win.totalRequests = 0;
                win.deniedOrNotFound = 0;
                win.lastNumericId = null;
                win.sequentialStreak = 0;
            }
            win.totalRequests++;
            if (rejected) {
                win.deniedOrNotFound++;
            }
            boolean isNew = win.distinctIds.add(resource);
            if (win.distinctIds.size() > settings.maxTrackedIdsPerSubject()) {
                var it = win.distinctIds.iterator();
                if (it.hasNext()) {
                    it.next();
                    it.remove();
                }
            }
            if (isNew && numeric != null) {
                if (win.lastNumericId != null && Math.abs(numeric - win.lastNumericId) == 1L) {
                    win.sequentialStreak++;
                } else {
                    win.sequentialStreak = 1;
                }
                win.lastNumericId = numeric;
            }
            out[0] = assess(win.distinctIds.size(), win.totalRequests, win.deniedOrNotFound, win.sequentialStreak);
            return win;
        });
        return out[0];
    }

    /** Records only a post-response 403/404 status without double-counting the request recorded pre-response. */
    public void recordOutcome(@Nullable String subjectKey, int httpStatus) {
        if (!settings.enabled() || (httpStatus != 403 && httpStatus != 404)
                || subjectKey == null || subjectKey.isBlank()) {
            return;
        }
        String key = subjectKey.trim();
        long nowMs = clock.millis();
        if (redisTemplate != null && nowMs >= redisOpenUntilMillis.get()) {
            try {
                String stateKey = ZeroTrustRedisKeys.enumerationState(key);
                RedisSupport.incrementDenied(redisTemplate, stateKey, windowMs);
                return;
            } catch (RuntimeException ex) {
                redisOpenUntilMillis.set(nowMs + DEFAULT_REDIS_OUTAGE_COOLDOWN_MS);
                if (!StoreFailures.isReportedOutage(ex)) {
                    log.warn("[EnumerationDetector] Redis outcome update failed; falling back locally", ex);
                }
            }
        }
        windows.computeIfPresent(key, (ignored, win) -> {
            if (nowMs - win.windowStartMs < windowMs) {
                win.deniedOrNotFound++;
            }
            return win;
        });
    }

    private Assessment assess(int distinctIds, int totalRequests, int deniedOrNotFound, int sequentialStreak) {
        double ratio = totalRequests > 0 ? (double) deniedOrNotFound / totalRequests : 0.0;
        boolean highVolumeWithDenials = distinctIds >= settings.distinctIdThreshold()
                && (settings.minNotFoundOrDeniedRatio() <= 0.0 || ratio >= settings.minNotFoundOrDeniedRatio());
        boolean sequentialBurst = settings.minSequentialSteps() > 0
                && sequentialStreak >= settings.minSequentialSteps();
        if (sequentialBurst || highVolumeWithDenials) {
            String reason = sequentialBurst ? "SEQUENTIAL_ID_ENUMERATION" : "DISTINCT_RESOURCE_BURST";
            return new Assessment(true, distinctIds, totalRequests, deniedOrNotFound, sequentialStreak, reason);
        }
        return new Assessment(false, distinctIds, totalRequests, deniedOrNotFound, sequentialStreak, null);
    }

    @Nullable
    private static Long trailingNumber(String resource) {
        int end = resource.length() - 1;
        while (end >= 0 && resource.charAt(end) == '/') {
            end--;
        }
        int start = end;
        while (start >= 0 && Character.isDigit(resource.charAt(start))) {
            start--;
        }
        if (start == end) {
            return null;
        }
        try {
            return Long.parseLong(resource.substring(start + 1, end + 1));
        } catch (NumberFormatException overflow) {
            return null;
        }
    }
}
