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

import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Redis-backed {@link NewContextDecisionLimitStore} that shares the sliding window and report cooldown across nodes
 * in distributed mode. Each operation executes atomically on Redis via Lua; when Redis is unavailable, operations fall
 * back to a local in-memory window so the node remains bounded.
 */
@Slf4j
public class RedisNewContextDecisionLimitStore implements NewContextDecisionLimitStore {

    private static final DefaultRedisScript<Long> TAKE_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local nowMs = tonumber(ARGV[1])\n"
                    + "local sinceMs = tonumber(ARGV[2])\n"
                    + "local limit = tonumber(ARGV[3])\n"
                    + "local windowMs = tonumber(ARGV[4])\n"
                    + "local member = ARGV[5]\n"
                    + "redis.call('ZREMRANGEBYSCORE', key, '-inf', sinceMs)\n"
                    + "local count = redis.call('ZCARD', key)\n"
                    + "if count >= limit then\n"
                    + "  local newest = redis.call('ZRANGE', key, -1, -1, 'WITHSCORES')\n"
                    + "  if newest and newest[2] then\n"
                    + "    local ttl = (tonumber(newest[2]) + windowMs) - nowMs\n"
                    + "    if ttl > 0 then redis.call('PEXPIRE', key, ttl) end\n"
                    + "  end\n"
                    + "  return 0\n"
                    + "end\n"
                    + "redis.call('ZADD', key, nowMs, member)\n"
                    + "redis.call('PEXPIRE', key, windowMs)\n"
                    + "return 1\n",
            Long.class);

    private static final DefaultRedisScript<Long> REPORT_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local nowMs = tonumber(ARGV[1])\n"
                    + "local intervalMs = tonumber(ARGV[2])\n"
                    + "local prev = redis.call('GET', key)\n"
                    + "if prev and (tonumber(prev) + intervalMs > nowMs) then\n"
                    + "  return 0\n"
                    + "end\n"
                    + "redis.call('SET', key, tostring(nowMs), 'PX', intervalMs)\n"
                    + "return 1\n",
            Long.class);

    private final StringRedisTemplate stringRedisTemplate;
    private final NewContextDecisionLimitStore fallback;
    private final String instancePrefix = UUID.randomUUID().toString();
    private final AtomicLong sequence = new AtomicLong();

    public RedisNewContextDecisionLimitStore(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate");
        this.fallback = NewContextDecisionLimit.inMemoryStore(null, NewContextDecisionLimit.DEFAULT_WINDOW);
    }

    @Override
    public boolean tryTake(String key, int maxDecisions, long windowMs, long nowMs) {
        String redisKey = ZeroTrustRedisKeys.newContextDecisionLimit(key);
        long sinceMs = nowMs - windowMs;
        String member = nowMs + ":" + instancePrefix + ":" + sequence.incrementAndGet();
        try {
            Long result = stringRedisTemplate.execute(TAKE_SCRIPT, List.of(redisKey),
                    Long.toString(nowMs), Long.toString(sinceMs), Integer.toString(maxDecisions),
                    Long.toString(windowMs), member);
            return Long.valueOf(1L).equals(result);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[ZeroTrust] Distributed new-context decision limit failed; falling back to local window: key={}",
                        key, e);
            }
            return fallback.tryTake(key, maxDecisions, windowMs, nowMs);
        }
    }

    @Override
    public boolean markReported(String key, long intervalMs, long nowMs) {
        String redisKey = ZeroTrustRedisKeys.newContextDecisionLimitReport(key);
        try {
            Long result = stringRedisTemplate.execute(REPORT_SCRIPT, List.of(redisKey),
                    Long.toString(nowMs), Long.toString(intervalMs));
            return Long.valueOf(1L).equals(result);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[ZeroTrust] Distributed new-context report cooldown failed; falling back locally: key={}",
                        key, e);
            }
            return fallback.markReported(key, intervalMs, nowMs);
        }
    }
}
