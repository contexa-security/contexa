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

import io.contexa.contexacommon.store.StoreFailures;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Redis-backed {@link AgentCallGuardStore} that shares per-delegation/per-agent call rates, denial-rate windows, and
 * report cooldowns across nodes in distributed mode. Falls back to a local in-memory store when Redis is unavailable.
 */
@Slf4j
public class RedisAgentCallGuardStore implements AgentCallGuardStore {

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> RECORD_CALL_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local nowMs = tonumber(ARGV[1])\n"
                    + "local sinceMs = tonumber(ARGV[2])\n"
                    + "local limit = tonumber(ARGV[3])\n"
                    + "local windowMs = tonumber(ARGV[4])\n"
                    + "local member = ARGV[5]\n"
                    + "redis.call('ZREMRANGEBYSCORE', key, '-inf', sinceMs)\n"
                    + "local existing = redis.call('ZCARD', key)\n"
                    + "if existing >= limit then\n"
                    + "  local idx = existing - limit\n"
                    + "  local entry = redis.call('ZRANGE', key, idx, idx, 'WITHSCORES')\n"
                    + "  local retry = 1\n"
                    + "  if entry and entry[2] then\n"
                    + "    local oldestMs = tonumber(entry[2])\n"
                    + "    local diffMs = (oldestMs + windowMs) - nowMs\n"
                    + "    local secs = math.floor(diffMs / 1000)\n"
                    + "    retry = math.max(1, secs + 1)\n"
                    + "  end\n"
                    + "  return {existing + 1, retry}\n"
                    + "end\n"
                    + "redis.call('ZADD', key, nowMs, member)\n"
                    + "redis.call('PEXPIRE', key, windowMs)\n"
                    + "return {existing + 1, 0}\n",
            List.class);

    private static final DefaultRedisScript<Long> RECENT_CALLS_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local sinceMs = ARGV[1]\n"
                    + "return redis.call('ZCOUNT', key, '(' .. sinceMs, '+inf')\n",
            Long.class);

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> RECORD_OUTCOME_SCRIPT = new DefaultRedisScript<>(
            "local totalKey = KEYS[1]\n"
                    + "local refusedKey = KEYS[2]\n"
                    + "local nowMs = tonumber(ARGV[1])\n"
                    + "local sinceMs = tonumber(ARGV[2])\n"
                    + "local windowMs = tonumber(ARGV[3])\n"
                    + "local member = ARGV[4]\n"
                    + "local denied = tonumber(ARGV[5])\n"
                    + "redis.call('ZREMRANGEBYSCORE', totalKey, '-inf', sinceMs)\n"
                    + "redis.call('ZADD', totalKey, nowMs, member)\n"
                    + "redis.call('PEXPIRE', totalKey, windowMs)\n"
                    + "redis.call('ZREMRANGEBYSCORE', refusedKey, '-inf', sinceMs)\n"
                    + "if denied == 1 then\n"
                    + "  redis.call('ZADD', refusedKey, nowMs, member)\n"
                    + "end\n"
                    + "if redis.call('ZCARD', refusedKey) > 0 then\n"
                    + "  redis.call('PEXPIRE', refusedKey, windowMs)\n"
                    + "end\n"
                    + "return {redis.call('ZCARD', totalKey), redis.call('ZCARD', refusedKey)}\n",
            List.class);

    private static final DefaultRedisScript<Long> REPORT_DUE_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local nowMs = tonumber(ARGV[1])\n"
                    + "local everyMs = tonumber(ARGV[2])\n"
                    + "local prev = redis.call('GET', key)\n"
                    + "if prev and (tonumber(prev) + everyMs > nowMs) then\n"
                    + "  return 0\n"
                    + "end\n"
                    + "redis.call('SET', key, tostring(nowMs), 'PX', everyMs)\n"
                    + "return 1\n",
            Long.class);

    private final StringRedisTemplate stringRedisTemplate;
    private final AgentCallGuardStore fallback;
    private final int estimatedClusterNodes;
    private final String instancePrefix = UUID.randomUUID().toString();
    private final AtomicLong sequence = new AtomicLong();

    public RedisAgentCallGuardStore(StringRedisTemplate stringRedisTemplate) {
        this(stringRedisTemplate, 1);
    }

    public RedisAgentCallGuardStore(StringRedisTemplate stringRedisTemplate, int estimatedClusterNodes) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate");
        this.estimatedClusterNodes = Math.max(1, estimatedClusterNodes);
        this.fallback = AgentCallGuard.inMemoryStore(Duration.ofMinutes(5));
    }

    @Override
    public CallCount recordCall(String key, int limit, Instant now) {
        long nowMs = now.toEpochMilli();
        long windowMs = AgentCallGuard.MINUTE.toMillis();
        long sinceMs = nowMs - windowMs;
        String member = nowMs + ":" + instancePrefix + ":" + sequence.incrementAndGet();
        String redisKey = ZeroTrustRedisKeys.agentCallGuardCalls(key);
        try {
            List<?> result = stringRedisTemplate.execute(RECORD_CALL_SCRIPT, List.of(redisKey),
                    Long.toString(nowMs), Long.toString(sinceMs), Integer.toString(limit),
                    Long.toString(windowMs), member);
            if (result != null && result.size() >= 2) {
                int count = ((Number) result.get(0)).intValue();
                long retryAfter = ((Number) result.get(1)).longValue();
                return new CallCount(count, retryAfter);
            }
            return new CallCount(1, 0);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentCallGuard] Distributed call limit failed; falling back locally: key={}", key, e);
            }
            int fallbackLimit = limit <= 0 ? 0 : Math.max(1, limit / estimatedClusterNodes);
            CallCount local = fallback.recordCall(key, fallbackLimit, now);
            if (limit > 0 && local.count() > fallbackLimit) {
                return new CallCount(limit + 1, local.retryAfterSeconds());
            }
            return local;
        }
    }

    @Override
    public int recentCalls(String key, Instant now) {
        long sinceMs = now.minus(AgentCallGuard.MINUTE).toEpochMilli();
        String redisKey = ZeroTrustRedisKeys.agentCallGuardCalls(key);
        try {
            Long count = stringRedisTemplate.execute(RECENT_CALLS_SCRIPT, List.of(redisKey), Long.toString(sinceMs));
            return count != null ? count.intValue() : 0;
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentCallGuard] Distributed recentCalls failed; falling back locally: key={}", key, e);
            }
            return fallback.recentCalls(key, now);
        }
    }

    @Override
    public OutcomeCounts recordOutcome(String key, boolean denied, Duration window, Instant now) {
        long nowMs = now.toEpochMilli();
        long windowMs = Math.max(1000L, window.toMillis());
        long sinceMs = nowMs - windowMs;
        String member = (denied ? "1:" : "0:") + nowMs + ":" + instancePrefix + ":" + sequence.incrementAndGet();
        String redisKey = ZeroTrustRedisKeys.agentCallGuardOutcomes(key);
        String refusedKey = ZeroTrustRedisKeys.agentCallGuardRefusedOutcomes(key);
        try {
            List<?> result = stringRedisTemplate.execute(RECORD_OUTCOME_SCRIPT, List.of(redisKey, refusedKey),
                    Long.toString(nowMs), Long.toString(sinceMs), Long.toString(windowMs), member,
                    denied ? "1" : "0");
            if (result != null && result.size() >= 2) {
                return new OutcomeCounts(((Number) result.get(0)).intValue(), ((Number) result.get(1)).intValue());
            }
            return new OutcomeCounts(1, denied ? 1 : 0);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentCallGuard] Distributed denial outcome failed; falling back locally: key={}", key, e);
            }
            return fallback.recordOutcome(key, denied, window, now);
        }
    }

    @Override
    public boolean reportDue(String key, Instant now, Duration every) {
        long nowMs = now.toEpochMilli();
        long everyMs = Math.max(1000L, every.toMillis());
        String redisKey = ZeroTrustRedisKeys.agentCallGuardReport(key);
        try {
            Long result = stringRedisTemplate.execute(REPORT_DUE_SCRIPT, List.of(redisKey),
                    Long.toString(nowMs), Long.toString(everyMs));
            return Long.valueOf(1L).equals(result);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentCallGuard] Distributed report cooldown failed; falling back locally: key={}", key, e);
            }
            return fallback.reportDue(key, now, every);
        }
    }
}
