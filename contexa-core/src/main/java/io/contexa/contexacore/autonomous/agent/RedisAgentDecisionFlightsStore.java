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
import org.springframework.lang.Nullable;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

/**
 * Redis-backed {@link AgentDecisionFlightsStore} using hash-tagged keys per subject so all Lua scripts remain
 * single-slot and compatible with Redis Cluster.
 */
@Slf4j
public class RedisAgentDecisionFlightsStore implements AgentDecisionFlightsStore {

    private static final String KEEP_LONGER_TTL_LUA =
            "local function keepLongerTtl(key, ttlMs)\n"
                    + "  local desired = math.max(1000, ttlMs)\n"
                    + "  local current = redis.call('PTTL', key)\n"
                    + "  if current < desired then\n"
                    + "    redis.call('PEXPIRE', key, desired)\n"
                    + "  end\n"
                    + "end\n";

    private static final String CLEAN_EXPIRED_ACTIVE_LUA =
            "local allActive = redis.call('HGETALL', activeKey)\n"
                    + "local activeCount = 0\n"
                    + "local sensitiveCount = 0\n"
                    + "for i = 1, #allActive, 2 do\n"
                    + "  local fKey = allActive[i]\n"
                    + "  local fVal = allActive[i + 1]\n"
                    + "  local mode, sens, tok, expStr, startStr = string.match(fVal, '^([^|]+)|([^|]+)|([^|]+)|([^|]+)|([^|]+)|')\n"
                    + "  local exp = tonumber(expStr or '0')\n"
                    + "  if exp <= nowMs then\n"
                    + "    redis.call('HDEL', activeKey, fKey)\n"
                    + "  else\n"
                    + "    activeCount = activeCount + 1\n"
                    + "    if sens == 'S' then sensitiveCount = sensitiveCount + 1 end\n"
                    + "  end\n"
                    + "end\n";

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> ACQUIRE_SCRIPT = new DefaultRedisScript<>(
            "local activeKey = KEYS[1]\n"
                    + "local queueKey = KEYS[2]\n"
                    + "local followersKey = KEYS[3]\n"
                    + "local flightKey = ARGV[1]\n"
                    + "local sensFlag = ARGV[2]\n"
                    + "local maxInFlight = tonumber(ARGV[3])\n"
                    + "local queueCap = tonumber(ARGV[4])\n"
                    + "local ticketId = ARGV[5]\n"
                    + "local newToken = ARGV[6]\n"
                    + "local nowMs = tonumber(ARGV[7])\n"
                    + "local leaseMs = tonumber(ARGV[8])\n"
                    + "local queueDeadlineMs = tonumber(ARGV[9])\n"
                    + "local resEncoded = ARGV[10]\n"
                    + "local maxFollowers = tonumber(ARGV[11] or '0')\n"
                    + KEEP_LONGER_TTL_LUA
                    + CLEAN_EXPIRED_ACTIVE_LUA
                    + "redis.call('ZREMRANGEBYSCORE', queueKey, '-inf', nowMs)\n"
                    + "redis.call('ZREMRANGEBYSCORE', followersKey, '-inf', nowMs)\n"
                    + "local existing = redis.call('HGET', activeKey, flightKey)\n"
                    + "if existing then\n"
                    + "  redis.call('ZREM', queueKey, ticketId)\n"
                    + "  local mode, sens, tok, expStr, startStr, res = string.match(existing, '^([^|]+)|([^|]+)|([^|]+)|([^|]+)|([^|]+)|(.*)$')\n"
                    + "  if maxFollowers > 0 then\n"
                    + "    local member = tok .. '|' .. ticketId\n"
                    + "    if not redis.call('ZSCORE', followersKey, member) then\n"
                    + "      local prefix = tok .. '|'\n"
                    + "      local pLen = string.len(prefix)\n"
                    + "      local fCount = 0\n"
                    + "      for _, m in ipairs(redis.call('ZRANGE', followersKey, 0, -1)) do\n"
                    + "        if string.sub(m, 1, pLen) == prefix then fCount = fCount + 1 end\n"
                    + "      end\n"
                    + "      if fCount >= maxFollowers then\n"
                    + "        return {'BUSY', '', '', '0', ''}\n"
                    + "      end\n"
                    + "      redis.call('ZADD', followersKey, queueDeadlineMs, member)\n"
                    + "      local fTtl = math.max(1000, (queueDeadlineMs - nowMs) + 10000)\n"
                    + "      keepLongerTtl(followersKey, fTtl)\n"
                    + "    end\n"
                    + "  end\n"
                    + "  return {'FOLLOW', tok, mode, startStr, res}\n"
                    + "end\n"
                    + "if activeCount < maxInFlight then\n"
                    + "  redis.call('ZREM', queueKey, ticketId)\n"
                    + "  local expAt = nowMs + leaseMs\n"
                    + "  local val = 'F|' .. sensFlag .. '|' .. newToken .. '|' .. tostring(expAt) .. '|' .. tostring(nowMs) .. '|' .. resEncoded\n"
                    + "  redis.call('HSET', activeKey, flightKey, val)\n"
                    + "  keepLongerTtl(activeKey, leaseMs + 60000)\n"
                    + "  return {'LEAD', newToken, 'F', tostring(nowMs), resEncoded}\n"
                    + "end\n"
                    + "if redis.call('ZSCORE', queueKey, ticketId) then\n"
                    + "  return {'WAIT', '', '', '0', ''}\n"
                    + "end\n"
                    + "local queued = redis.call('ZCARD', queueKey)\n"
                    + "if queued >= queueCap then\n"
                    + "  return {'BUSY', '', '', '0', ''}\n"
                    + "end\n"
                    + "redis.call('ZADD', queueKey, queueDeadlineMs, ticketId)\n"
                    + "local qTtl = math.max(1000, (queueDeadlineMs - nowMs) + 10000)\n"
                    + "keepLongerTtl(queueKey, qTtl)\n"
                    + "return {'WAIT', '', '', '0', ''}\n",
            List.class);

    private static final DefaultRedisScript<Long> END_FLIGHT_SCRIPT = new DefaultRedisScript<>(
            "local activeKey = KEYS[1]\n"
                    + "local failKey = KEYS[2]\n"
                    + "local flightKey = ARGV[1]\n"
                    + "local token = ARGV[2]\n"
                    + "local hasFailure = ARGV[3]\n"
                    + "local failMsg = ARGV[4]\n"
                    + "local failTtlMs = tonumber(ARGV[5])\n"
                    + "local existing = redis.call('HGET', activeKey, flightKey)\n"
                    + "if existing then\n"
                    + "  local _, _, tok = string.match(existing, '^([^|]+)|([^|]+)|([^|]+)|')\n"
                    + "  if tok == token then\n"
                    + "    redis.call('HDEL', activeKey, flightKey)\n"
                    + "  end\n"
                    + "end\n"
                    + "if hasFailure == '1' then\n"
                    + "  redis.call('HSET', failKey, token, failMsg)\n"
                    + "  local desired = math.max(1000, failTtlMs)\n"
                    + "  if redis.call('PTTL', failKey) < desired then\n"
                    + "    redis.call('PEXPIRE', failKey, desired)\n"
                    + "  end\n"
                    + "end\n"
                    + "return 1\n",
            Long.class);

    @SuppressWarnings("rawtypes")
    private static final DefaultRedisScript<List> INSPECT_SCRIPT = new DefaultRedisScript<>(
            "local activeKey = KEYS[1]\n"
                    + "local failKey = KEYS[2]\n"
                    + "local flightKey = ARGV[1]\n"
                    + "local token = ARGV[2]\n"
                    + "local nowMs = tonumber(ARGV[3])\n"
                    + "local existing = redis.call('HGET', activeKey, flightKey)\n"
                    + "if existing then\n"
                    + "  local _, _, tok, expStr = string.match(existing, '^([^|]+)|([^|]+)|([^|]+)|([^|]+)|')\n"
                    + "  if tok == token then\n"
                    + "    if tonumber(expStr or '0') > nowMs then\n"
                    + "      return {'ALIVE', ''}\n"
                    + "    else\n"
                    + "      redis.call('HDEL', activeKey, flightKey)\n"
                    + "    end\n"
                    + "  end\n"
                    + "end\n"
                    + "local failMsg = redis.call('HGET', failKey, token)\n"
                    + "if failMsg then\n"
                    + "  return {'FAILED', failMsg}\n"
                    + "end\n"
                    + "return {'ENDED', ''}\n",
            List.class);

    private static final DefaultRedisScript<String> TRY_PASS_SCRIPT = new DefaultRedisScript<>(
            "local activeKey = KEYS[1]\n"
                    + "local passesKey = KEYS[2]\n"
                    + "local flightKey = ARGV[1]\n"
                    + "local passBudget = tonumber(ARGV[2])\n"
                    + "local maxInFlight = tonumber(ARGV[3])\n"
                    + "local passWindowMs = tonumber(ARGV[4])\n"
                    + "local nowMs = tonumber(ARGV[5])\n"
                    + "local leaseMs = tonumber(ARGV[6])\n"
                    + "local newToken = ARGV[7]\n"
                    + "local resEncoded = ARGV[8]\n"
                    + KEEP_LONGER_TTL_LUA
                    + CLEAN_EXPIRED_ACTIVE_LUA
                    + "if sensitiveCount > 0 then\n"
                    + "  return 'NONE'\n"
                    + "end\n"
                    + "local passes = tonumber(redis.call('HGET', passesKey, 'count') or '0')\n"
                    + "local passesSince = tonumber(redis.call('HGET', passesKey, 'since') or '0')\n"
                    + "if passes > 0 and (nowMs - passesSince) > passWindowMs then\n"
                    + "  passes = 0\n"
                    + "end\n"
                    + "if passes >= passBudget then\n"
                    + "  return 'NONE'\n"
                    + "end\n"
                    + "local existing = redis.call('HGET', activeKey, flightKey)\n"
                    + "if not existing and activeCount >= maxInFlight then\n"
                    + "  return 'NONE'\n"
                    + "end\n"
                    + "passes = passes + 1\n"
                    + "redis.call('HSET', passesKey, 'count', tostring(passes))\n"
                    + "if passes == 1 then\n"
                    + "  redis.call('HSET', passesKey, 'since', tostring(nowMs))\n"
                    + "end\n"
                    + "keepLongerTtl(passesKey, passWindowMs + 10000)\n"
                    + "if not existing then\n"
                    + "  local expAt = nowMs + leaseMs\n"
                    + "  local val = 'B|N|' .. newToken .. '|' .. tostring(expAt) .. '|' .. tostring(nowMs) .. '|' .. resEncoded\n"
                    + "  redis.call('HSET', activeKey, flightKey, val)\n"
                    + "  keepLongerTtl(activeKey, leaseMs + 60000)\n"
                    + "  return 'LEAD'\n"
                    + "end\n"
                    + "return 'FOLLOW'\n",
            String.class);

    private static final DefaultRedisScript<Long> CLAIM_ANCHOR_SCRIPT = new DefaultRedisScript<>(
            "local anchorsKey = KEYS[1]\n"
                    + "local token = ARGV[1]\n"
                    + "local ttlMs = tonumber(ARGV[2])\n"
                    + "local claimed = redis.call('HSETNX', anchorsKey, token, '1')\n"
                    + "local desired = math.max(1000, ttlMs)\n"
                    + "if redis.call('PTTL', anchorsKey) < desired then\n"
                    + "  redis.call('PEXPIRE', anchorsKey, desired)\n"
                    + "end\n"
                    + "return claimed\n",
            Long.class);

    private static final DefaultRedisScript<Long> VERDICT_SEEN_SCRIPT = new DefaultRedisScript<>(
            "local activeKey = KEYS[1]\n"
                    + "local passesKey = KEYS[2]\n"
                    + "redis.call('DEL', passesKey)\n"
                    + "local allActive = redis.call('HGETALL', activeKey)\n"
                    + "for i = 1, #allActive, 2 do\n"
                    + "  local fKey = allActive[i]\n"
                    + "  local fVal = allActive[i + 1]\n"
                    + "  if string.sub(fVal, 1, 2) == 'B|' then\n"
                    + "    redis.call('HDEL', activeKey, fKey)\n"
                    + "  end\n"
                    + "end\n"
                    + "return 1\n",
            Long.class);

    private final StringRedisTemplate stringRedisTemplate;

    public RedisAgentDecisionFlightsStore(StringRedisTemplate stringRedisTemplate) {
        this.stringRedisTemplate = Objects.requireNonNull(stringRedisTemplate, "stringRedisTemplate");
    }

    @Override
    public AcquireResult acquireOrJoin(String subjectKey, String flightKey, boolean sensitive, @Nullable String resource,
                                       int maxInFlight, int queueCapacity, String ticketId,
                                       long nowMs, long leaseMs, long queueDeadlineMs) {
        return acquireOrJoin(subjectKey, flightKey, sensitive, resource, maxInFlight, queueCapacity,
                AgentDecisionFlights.DEFAULT_MAX_FOLLOWERS_PER_FLIGHT, ticketId, nowMs, leaseMs, queueDeadlineMs);
    }

    @Override
    public AcquireResult acquireOrJoin(String subjectKey, String flightKey, boolean sensitive, @Nullable String resource,
                                       int maxInFlight, int queueCapacity, int maxFollowers, String ticketId,
                                       long nowMs, long leaseMs, long queueDeadlineMs) {
        String activeKey = ZeroTrustRedisKeys.agentFlightsActive(subjectKey);
        String queueKey = ZeroTrustRedisKeys.agentFlightsQueue(subjectKey);
        String followersKey = ZeroTrustRedisKeys.agentFlightsFollowers(subjectKey);
        String newToken = UUID.randomUUID().toString();
        try {
            List<?> raw = stringRedisTemplate.execute(ACQUIRE_SCRIPT, List.of(activeKey, queueKey, followersKey),
                    flightKey, sensitive ? "S" : "N", Integer.toString(maxInFlight), Integer.toString(queueCapacity),
                    ticketId, newToken, Long.toString(nowMs), Long.toString(leaseMs),
                    Long.toString(queueDeadlineMs), encodeResource(resource),
                    Integer.toString(Math.max(0, maxFollowers)));
            if (raw == null || raw.size() < 5) {
                throw new IllegalStateException("Unexpected empty response from flights acquire script");
            }
            AcquireOutcome outcome = AcquireOutcome.valueOf(String.valueOf(raw.get(0)));
            String token = emptyToNull(String.valueOf(raw.get(1)));
            boolean background = "B".equals(String.valueOf(raw.get(2)));
            long startedAtMs = Long.parseLong(String.valueOf(raw.get(3)));
            String leaderResource = decodeResource(String.valueOf(raw.get(4)));
            return new AcquireResult(outcome, token, background, startedAtMs, leaderResource);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis acquireOrJoin failed: subject={}", subjectKey, e);
            }
            throw e;
        }
    }

    @Override
    public void endFlight(String subjectKey, String flightKey, String token, @Nullable String failureMessage,
                          long failureTtlMs) {
        String activeKey = ZeroTrustRedisKeys.agentFlightsActive(subjectKey);
        String failKey = ZeroTrustRedisKeys.agentFlightsFailures(subjectKey);
        try {
            stringRedisTemplate.execute(END_FLIGHT_SCRIPT, List.of(activeKey, failKey),
                    flightKey, token, failureMessage != null ? "1" : "0",
                    failureMessage != null ? failureMessage : "", Long.toString(failureTtlMs));
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis endFlight failed: subject={}", subjectKey, e);
            }
        }
    }

    @Override
    public void leaveQueue(String subjectKey, String ticketId) {
        String queueKey = ZeroTrustRedisKeys.agentFlightsQueue(subjectKey);
        try {
            stringRedisTemplate.opsForZSet().remove(queueKey, ticketId);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis leaveQueue failed: subject={}", subjectKey, e);
            }
        }
    }

    @Override
    public void leaveFollower(String subjectKey, @Nullable String token, String ticketId) {
        if (token == null || token.isEmpty()) {
            return;
        }
        String followersKey = ZeroTrustRedisKeys.agentFlightsFollowers(subjectKey);
        try {
            stringRedisTemplate.opsForZSet().remove(followersKey, token + "|" + ticketId);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis leaveFollower failed: subject={}", subjectKey, e);
            }
        }
    }

    @Override
    public FlightStatus inspectFlight(String subjectKey, String flightKey, String token, long nowMs) {
        String activeKey = ZeroTrustRedisKeys.agentFlightsActive(subjectKey);
        String failKey = ZeroTrustRedisKeys.agentFlightsFailures(subjectKey);
        try {
            List<?> raw = stringRedisTemplate.execute(INSPECT_SCRIPT, List.of(activeKey, failKey),
                    flightKey, token, Long.toString(nowMs));
            if (raw == null || raw.isEmpty()) {
                return FlightStatus.ended();
            }
            FlightStatusKind kind = FlightStatusKind.valueOf(String.valueOf(raw.get(0)));
            if (kind == FlightStatusKind.FAILED) {
                String message = raw.size() > 1 ? String.valueOf(raw.get(1)) : "Remote leader failed";
                return FlightStatus.failed(message);
            }
            return kind == FlightStatusKind.ALIVE ? FlightStatus.alive() : FlightStatus.ended();
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis inspectFlight failed: subject={}", subjectKey, e);
            }
            throw e;
        }
    }

    @Override
    public AgentDecisionFlights.Pass tryPass(String subjectKey, String flightKey, @Nullable String resource,
                                             int passBudget, int maxInFlight, long passWindowMs,
                                             long nowMs, long leaseMs) {
        String activeKey = ZeroTrustRedisKeys.agentFlightsActive(subjectKey);
        String passesKey = ZeroTrustRedisKeys.agentFlightsPasses(subjectKey);
        String newToken = UUID.randomUUID().toString();
        try {
            String result = stringRedisTemplate.execute(TRY_PASS_SCRIPT, List.of(activeKey, passesKey),
                    flightKey, Integer.toString(passBudget), Integer.toString(maxInFlight),
                    Long.toString(passWindowMs), Long.toString(nowMs), Long.toString(leaseMs),
                    newToken, encodeResource(resource));
            return result != null ? AgentDecisionFlights.Pass.valueOf(result) : AgentDecisionFlights.Pass.NONE;
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis tryPass failed: subject={}", subjectKey, e);
            }
            throw e;
        }
    }

    @Override
    public boolean claimBackgroundAnchor(String subjectKey, String token, long ttlMs) {
        String anchorsKey = ZeroTrustRedisKeys.agentFlightsAnchors(subjectKey);
        try {
            Long claimed = stringRedisTemplate.execute(CLAIM_ANCHOR_SCRIPT, List.of(anchorsKey),
                    token, Long.toString(ttlMs));
            return Long.valueOf(1L).equals(claimed);
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis claimBackgroundAnchor failed: subject={}", subjectKey, e);
            }
            return false;
        }
    }

    @Override
    public void verdictSeen(String subjectKey) {
        String activeKey = ZeroTrustRedisKeys.agentFlightsActive(subjectKey);
        String passesKey = ZeroTrustRedisKeys.agentFlightsPasses(subjectKey);
        try {
            stringRedisTemplate.execute(VERDICT_SEEN_SCRIPT, List.of(activeKey, passesKey));
        } catch (RuntimeException e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[AgentDecisionFlights] Redis verdictSeen failed: subject={}", subjectKey, e);
            }
        }
    }

    private static String encodeResource(@Nullable String resource) {
        return resource == null ? "" : "v:" + resource;
    }

    @Nullable
    private static String decodeResource(@Nullable String encoded) {
        if (encoded == null || encoded.isEmpty()) {
            return null;
        }
        return encoded.startsWith("v:") ? encoded.substring(2) : encoded;
    }

    @Nullable
    private static String emptyToNull(@Nullable String value) {
        return value == null || value.isEmpty() ? null : value;
    }
}
