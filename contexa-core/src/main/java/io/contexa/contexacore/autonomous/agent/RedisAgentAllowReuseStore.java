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
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.lang.Nullable;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Redis-backed {@link AgentAllowReuseStore} that shares ALLOW reuse anchors across nodes in distributed mode using a
 * single Redis hash per {@code (AnchorKind, subjectKey)} and atomic Lua scripts. Falls back to a local in-memory store
 * when Redis is unavailable.
 */
@Slf4j
public class RedisAgentAllowReuseStore implements AgentAllowReuseStore {

    private static final DefaultRedisScript<Long> RECORD_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "local ctx = ARGV[1]\n"
                    + "local op = ARGV[2]\n"
                    + "local hasRes = ARGV[3]\n"
                    + "local res = ARGV[4]\n"
                    + "local ttlMs = tonumber(ARGV[5])\n"
                    + "redis.call('DEL', key)\n"
                    + "redis.call('HSET', key, '__ctx', ctx, '__op', op, '__req', '1', '__rc', hasRes, '__cc', '0')\n"
                    + "if hasRes == '1' then\n"
                    + "  redis.call('HSET', key, 'r:' .. res, '1')\n"
                    + "end\n"
                    + "redis.call('PEXPIRE', key, ttlMs)\n"
                    + "return 1\n",
            Long.class);

    private static final DefaultRedisScript<Long> ANSWER_SAME_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "if redis.call('EXISTS', key) == 0 then return 0 end\n"
                    + "local ctx = redis.call('HGET', key, '__ctx')\n"
                    + "local op = redis.call('HGET', key, '__op')\n"
                    + "local req = tonumber(redis.call('HGET', key, '__req') or '0')\n"
                    + "if ctx ~= ARGV[1] or op ~= ARGV[2] then return 0 end\n"
                    + "local counted = ARGV[8] == '1'\n"
                    + "if counted and req >= tonumber(ARGV[5]) then return 0 end\n"
                    + "local rc = tonumber(redis.call('HGET', key, '__rc') or '0')\n"
                    + "if ARGV[7] == '1' and rc == 0 then return 0 end\n"
                    + "local distinctLimit = tonumber(ARGV[6])\n"
                    + "local added = false\n"
                    + "if ARGV[3] == '1' then\n"
                    + "  local rField = 'r:' .. ARGV[4]\n"
                    + "  if redis.call('HEXISTS', key, rField) == 0 then\n"
                    + "    if rc + 1 > distinctLimit then return 0 end\n"
                    + "    added = true\n"
                    + "  end\n"
                    + "else\n"
                    + "  if rc > distinctLimit then return 0 end\n"
                    + "end\n"
                    + "if added then\n"
                    + "  redis.call('HSET', key, 'r:' .. ARGV[4], '1')\n"
                    + "  redis.call('HINCRBY', key, '__rc', 1)\n"
                    + "end\n"
                    + "if counted then\n"
                    + "  redis.call('HINCRBY', key, '__req', 1)\n"
                    + "end\n"
                    + "return 1\n",
            Long.class);

    private static final DefaultRedisScript<Long> ANSWER_COVERED_SCRIPT = new DefaultRedisScript<>(
            "local key = KEYS[1]\n"
                    + "if redis.call('EXISTS', key) == 0 then return 0 end\n"
                    + "local ctx = redis.call('HGET', key, '__ctx')\n"
                    + "local op = redis.call('HGET', key, '__op')\n"
                    + "local req = tonumber(redis.call('HGET', key, '__req') or '0')\n"
                    + "if ctx ~= ARGV[1] or op ~= ARGV[2] then return 0 end\n"
                    + "local counted = ARGV[7] == '1'\n"
                    + "if counted and req >= tonumber(ARGV[5]) then return 0 end\n"
                    + "local cc = tonumber(redis.call('HGET', key, '__cc') or '0')\n"
                    + "local distinctLimit = tonumber(ARGV[6])\n"
                    + "local added = false\n"
                    + "if ARGV[3] == '1' then\n"
                    + "  local cField = 'c:' .. ARGV[4]\n"
                    + "  if redis.call('HEXISTS', key, cField) == 0 then\n"
                    + "    if cc + 1 > distinctLimit then return 0 end\n"
                    + "    added = true\n"
                    + "  end\n"
                    + "else\n"
                    + "  if cc > distinctLimit then return 0 end\n"
                    + "end\n"
                    + "if added then\n"
                    + "  redis.call('HSET', key, 'c:' .. ARGV[4], '1')\n"
                    + "  redis.call('HINCRBY', key, '__cc', 1)\n"
                    + "end\n"
                    + "if counted then\n"
                    + "  redis.call('HINCRBY', key, '__req', 1)\n"
                    + "end\n"
                    + "return 1\n",
            Long.class);

    private final StringRedisTemplate stringRedisTemplate;
    private final AgentAllowReuseStore fallback = AgentAllowReuse.inMemoryStore();

    public RedisAgentAllowReuseStore(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate");
    }

    @Override
    public void record(AnchorKind kind, String subjectKey, @Nullable String contextHash, ActionFamily operation,
                       @Nullable String resource, Duration ttl, Instant now) {
        String redisKey = ZeroTrustRedisKeys.agentAllowReuseAnchor(kind.keySegment(), subjectKey);
        long ttlMs = Math.max(1000L, ttl.toMillis());
        try {
            stringRedisTemplate.execute(RECORD_SCRIPT, List.of(redisKey),
                    encodeContext(contextHash), encodeOperation(operation),
                    resource != null ? "1" : "0", resource != null ? resource : "",
                    Long.toString(ttlMs));
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentAllowReuse] Distributed anchor record failed; falling back locally: subject={}",
                        subjectKey, e);
            }
            fallback.record(kind, subjectKey, contextHash, operation, resource, ttl, now);
        }
    }

    @Override
    public boolean answerSame(AnchorKind kind, String subjectKey, @Nullable String contextHash, ActionFamily operation,
                              @Nullable String resource, int maxRequests, int distinctLimit,
                              boolean needsNamedResource, boolean counted) {
        String redisKey = ZeroTrustRedisKeys.agentAllowReuseAnchor(kind.keySegment(), subjectKey);
        try {
            Long result = stringRedisTemplate.execute(ANSWER_SAME_SCRIPT, List.of(redisKey),
                    encodeContext(contextHash), encodeOperation(operation),
                    resource != null ? "1" : "0", resource != null ? resource : "",
                    Integer.toString(maxRequests), Integer.toString(distinctLimit),
                    needsNamedResource ? "1" : "0", counted ? "1" : "0");
            return Long.valueOf(1L).equals(result);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentAllowReuse] Distributed anchor lookup failed; falling back locally: subject={}",
                        subjectKey, e);
            }
            return fallback.answerSame(kind, subjectKey, contextHash, operation, resource, maxRequests, distinctLimit,
                    needsNamedResource, counted);
        }
    }

    @Override
    public boolean answerGeneralBySensitive(String subjectKey, @Nullable String contextHash, ActionFamily operation,
                                            @Nullable String resource, int maxRequests, int maxDistinctResources,
                                            boolean counted) {
        String redisKey = ZeroTrustRedisKeys.agentAllowReuseAnchor(AnchorKind.SENSITIVE.keySegment(), subjectKey);
        try {
            Long result = stringRedisTemplate.execute(ANSWER_COVERED_SCRIPT, List.of(redisKey),
                    encodeContext(contextHash), encodeOperation(operation),
                    resource != null ? "1" : "0", resource != null ? resource : "",
                    Integer.toString(maxRequests), Integer.toString(maxDistinctResources),
                    counted ? "1" : "0");
            return Long.valueOf(1L).equals(result);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentAllowReuse] Distributed covered anchor lookup failed; falling back locally: subject={}",
                        subjectKey, e);
            }
            return fallback.answerGeneralBySensitive(subjectKey, contextHash, operation, resource, maxRequests,
                    maxDistinctResources, counted);
        }
    }

    private static String encodeContext(@Nullable String contextHash) {
        return contextHash == null ? "" : "v:" + contextHash;
    }

    private static String encodeOperation(@Nullable ActionFamily operation) {
        return operation == null ? "" : operation.name();
    }
}
