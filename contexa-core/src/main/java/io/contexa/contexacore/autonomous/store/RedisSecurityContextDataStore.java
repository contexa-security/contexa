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
package io.contexa.contexacore.autonomous.store;

import java.time.Instant;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.store.ApplicationNamespace;
import io.contexa.contexacommon.store.StoreFailures;
import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionPrecedence;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.utils.ErrorLogThrottle;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.Cursor;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.ScanOptions;
import org.springframework.data.redis.core.SessionCallback;
import org.springframework.data.redis.core.script.DefaultRedisScript;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.stream.Collectors;

@Slf4j
@RequiredArgsConstructor
public class RedisSecurityContextDataStore implements SecurityContextDataStore, AutoCloseable {

    private final RedisTemplate<String, Object> redisTemplate;
    private volatile DefaultRedisScript<Long> verifyStoppedRequestsScript =
            verifyStoppedRequestsScript(ZeroTrustAction.ALLOW.getDefaultTtl());
    /**
     * A request a filter stopped waits for the step-up while the challenge that stopped it is in force, as
     * long as an installation lets a CHALLENGE last.
     */
    private volatile Duration stoppedRequestTtl = ZeroTrustAction.CHALLENGE.getDefaultTtl();
    private volatile DefaultRedisScript<Long> holdStoppedRequestScript =
            holdStoppedRequestScript(ZeroTrustAction.CHALLENGE.getDefaultTtl());

    private static final int MAX_SESSION_ACTIONS = 100;
    private static final int MAX_PREVIOUS_SESSION_IDS = 20;
    private static final int MAX_PERMISSION_CHANGE_OBSERVATIONS = 200;
    private static final Duration SESSION_ACTIONS_TTL = Duration.ofHours(24);
    /** A passed step-up is told for as long as the challenge it answered: the session's decisions hold that one. */
    private static final Duration CHALLENGE_VERIFIED_TTL = SESSION_ACTIONS_TTL;
    /**
     * When the session started, the client it first came from and the ids it had before: a decision reads them beside
     * the session's earlier decisions, so they are kept as long as those.
     */
    private static final Duration SESSION_FACTS_TTL = SESSION_ACTIONS_TTL;
    private static final Duration SESSION_RISK_TTL = Duration.ofHours(1);
    private static final Duration ACTIVITY_TTL = Duration.ofMinutes(10);
    private static final Duration SESSION_NARRATIVE_TTL = ACTIVITY_TTL;
    /** A block can wait days for an administrator, so the facts of a stopped request are kept for a month. */
    private static final Duration VERIFICATION_LEARNING_TTL = Duration.ofDays(30);
    /** The record of a stopped request is stored moments after its decision; a day covers a delayed store. */
    private static final Duration VERIFICATION_OUTCOME_TTL = Duration.ofDays(1);
    private static final Duration PROMOTION_LEARNING_TTL = Duration.ofDays(30);
    /** A verified stopped request is sent again under the ALLOW the step-up writes. */
    private static final int MAX_STOPPED_REQUESTS = 20;
    /** The member that marks a user's stopped requests verified; a request member is serialized text. */
    private static final String STOPPED_REQUESTS_VERIFIED = "@verified";
    private static final Duration WORK_PROFILE_TTL = Duration.ofDays(30);
    /** The scopes whose learning an operator quarantined. */
    private static final String LEARNING_QUARANTINE_NAME = "security:autonomous:learning:quarantine";

    private static String learningQuarantineKey() {
        return ApplicationNamespace.key(LEARNING_QUARANTINE_NAME);
    }
    private static final Duration ROLE_SCOPE_TTL = Duration.ofDays(30);
    private static final Duration PERMISSION_CHANGE_TTL = Duration.ofDays(30);
    private static final Duration AUTHORIZATION_SCOPE_STATE_TTL = Duration.ofDays(30);
    private static final Duration EVENT_PROCESSED_TTL = Duration.ofHours(24);
    private static final Duration EVENT_PROCESSING_TTL = Duration.ofMinutes(30);
    private static final DefaultRedisScript<Long> MARK_EVENT_PROCESSED_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then "
                    + "redis.call('psetex', KEYS[2], " + EVENT_PROCESSED_TTL.toMillis() + ", ARGV[1]); "
                    + "redis.call('del', KEYS[1]); return 1 else return 0 end",
            Long.class);
    private static final DefaultRedisScript<Long> RELEASE_EVENT_PROCESSING_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then "
                    + "return redis.call('del', KEYS[1]) else return 0 end",
            Long.class);
    private static final DefaultRedisScript<Long> TAKE_OVER_ORPHAN_PROCESSING_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('get', KEYS[1]) == ARGV[1] then "
                    + "redis.call('psetex', KEYS[1], " + EVENT_PROCESSING_TTL.toMillis() + ", ARGV[2]); "
                    + "return 1 else return 0 end",
            Long.class);
    /** Atomically appends to a bounded Redis list, trims to the newest maxSize entries, and refreshes its TTL in 1 RTT. */
    private static final DefaultRedisScript<Long> PUSH_BOUNDED_LIST_SCRIPT = new DefaultRedisScript<>(
            "redis.call('rpush', KEYS[1], ARGV[1]) "
                    + "local maxSize = tonumber(string.match(ARGV[2], '%d+')) "
                    + "local ttlMs = tonumber(string.match(ARGV[3], '%d+')) "
                    + "if maxSize and maxSize > 0 then redis.call('ltrim', KEYS[1], -maxSize, -1) end "
                    + "if ttlMs and ttlMs > 0 then redis.call('pexpire', KEYS[1], ttlMs) end "
                    + "return 1",
            Long.class);
    /** Sets session startedAt only when absent while still sliding the TTL on an existing key, in 1 RTT. */
    private static final DefaultRedisScript<Long> SET_SESSION_STARTED_AT_IF_ABSENT_SCRIPT = new DefaultRedisScript<>(
            "local ttlMs = tonumber(string.match(ARGV[2], '%d+')) "
                    + "if redis.call('exists', KEYS[1]) == 1 then "
                    + "if ttlMs and ttlMs > 0 then redis.call('pexpire', KEYS[1], ttlMs) end "
                    + "return 0 end "
                    + "redis.call('psetex', KEYS[1], ttlMs, ARGV[1]) "
                    + "return 1",
            Long.class);
    /**
     * Records a session's last request (KEYS[1] its time, KEYS[2] when given its path) unless a later request is
     * already recorded; the stored time is read as the number it holds.
     */
    private static final DefaultRedisScript<Long> RECORD_SESSION_LAST_REQUEST_SCRIPT = new DefaultRedisScript<>(
            "local current = redis.call('get', KEYS[1]) "
                    + "if current then "
                    + "local recorded = tonumber(string.match(current, '%-?%d+')) "
                    + "local candidate = tonumber(string.match(ARGV[1], '%-?%d+')) "
                    + "if recorded and candidate and recorded > candidate then return 0 end "
                    + "end "
                    + "redis.call('psetex', KEYS[1], " + SESSION_NARRATIVE_TTL.toMillis() + ", ARGV[1]) "
                    + "if #KEYS > 1 then redis.call('psetex', KEYS[2], " + SESSION_NARRATIVE_TTL.toMillis()
                    + ", ARGV[2]) end "
                    + "return 1",
            Long.class);
    /**
     * Atomically records an unanalysed request's session narrative step, session decision history entry, and tracked
     * user-session index entry in a single round-trip while computing the request interval inside Redis.
     */
    private static final String INTERVAL_PLACEHOLDER = "__INTERVAL__";
    private static final DefaultRedisScript<Long> RECORD_UNANALYSED_SESSION_STEP_SCRIPT = new DefaultRedisScript<>(
            "local narrativeTtl = " + SESSION_NARRATIVE_TTL.toMillis() + " "
                    + "local factsTtl = " + SESSION_FACTS_TTL.toMillis() + " "
                    + "local decisionsTtl = " + SESSION_ACTIONS_TTL.toMillis() + " "
                    + "local userSessionsTtl = " + Duration.ofDays(7).toMillis() + " "
                    + "local maxActions = " + MAX_SESSION_ACTIONS + " "
                    + "local flags = string.match(ARGV[2], '[01]+') or '' "
                    + "if redis.call('exists', KEYS[1]) == 1 then "
                    + "redis.call('pexpire', KEYS[1], factsTtl) "
                    + "else redis.call('psetex', KEYS[1], factsTtl, ARGV[1]) end "
                    + "if string.sub(flags, 1, 1) == '1' then "
                    + "local prevRaw = redis.call('get', KEYS[2]) "
                    + "local candidate = tonumber(string.match(ARGV[1], '%-?%d+')) "
                    + "local recorded = prevRaw and tonumber(string.match(prevRaw, '%-?%d+')) or nil "
                    + "if recorded and candidate and candidate >= recorded then "
                    + "local interval = candidate - recorded "
                    + "local encodedInterval = string.gsub(ARGV[5], '" + INTERVAL_PLACEHOLDER + "', tostring(interval), 1) "
                    + "redis.call('rpush', KEYS[6], encodedInterval) "
                    + "redis.call('ltrim', KEYS[6], -maxActions, -1) "
                    + "redis.call('pexpire', KEYS[6], narrativeTtl) "
                    + "end "
                    + "if string.sub(flags, 2, 2) == '1' then "
                    + "redis.call('rpush', KEYS[4], ARGV[3]) "
                    + "redis.call('ltrim', KEYS[4], -maxActions, -1) "
                    + "redis.call('pexpire', KEYS[4], narrativeTtl) "
                    + "end "
                    + "if string.sub(flags, 3, 3) == '1' then "
                    + "redis.call('rpush', KEYS[5], ARGV[4]) "
                    + "redis.call('ltrim', KEYS[5], -maxActions, -1) "
                    + "redis.call('pexpire', KEYS[5], narrativeTtl) "
                    + "end "
                    + "if string.sub(flags, 5, 5) == '1' then "
                    + "if redis.call('exists', KEYS[7]) == 1 then "
                    + "redis.call('pexpire', KEYS[7], factsTtl) "
                    + "else redis.call('psetex', KEYS[7], factsTtl, ARGV[7]) end "
                    + "end "
                    + "if not (recorded and candidate and recorded > candidate) then "
                    + "redis.call('psetex', KEYS[2], narrativeTtl, ARGV[1]) "
                    + "if string.sub(flags, 4, 4) == '1' then "
                    + "redis.call('psetex', KEYS[3], narrativeTtl, ARGV[6]) "
                    + "end "
                    + "end "
                    + "end "
                    + "if string.sub(flags, 6, 6) == '1' then "
                    + "redis.call('rpush', KEYS[8], ARGV[8]) "
                    + "redis.call('ltrim', KEYS[8], -maxActions, -1) "
                    + "redis.call('pexpire', KEYS[8], decisionsTtl) "
                    + "end "
                    + "if string.sub(flags, 7, 7) == '1' and #KEYS >= 9 then "
                    + "redis.call('sadd', KEYS[9], ARGV[9]) "
                    + "redis.call('pexpire', KEYS[9], userSessionsTtl) "
                    + "end "
                    + "return 1",
            Long.class);
    /**
     * Keeps a request a filter stopped under the user's challenge: a stop after a verification keeps the
     * stopped requests anew, the first stop sets how long they are kept, and only the first distinct ones are kept.
     */
    private static DefaultRedisScript<Long> holdStoppedRequestScript(Duration stoppedRequestTtl) {
        return new DefaultRedisScript<>(
                "if redis.call('sismember', KEYS[1], '" + STOPPED_REQUESTS_VERIFIED + "') == 1 then "
                        + "redis.call('del', KEYS[1]) end "
                        + "local size = redis.call('scard', KEYS[1]) "
                        + "if size == 0 then "
                        + "redis.call('sadd', KEYS[1], ARGV[1]) "
                        + "redis.call('pexpire', KEYS[1], " + stoppedRequestTtl.toMillis() + ") "
                        + "elseif size < " + MAX_STOPPED_REQUESTS + " then "
                        + "redis.call('sadd', KEYS[1], ARGV[1]) "
                        + "end "
                        + "return 1",
                Long.class);
    }
    /**
     * Marks the user's stopped requests verified while the ALLOW the step-up writes is in force, leaving out ARGV[1]
     * when given; requests already verified stay as they are.
     */
    private static DefaultRedisScript<Long> verifyStoppedRequestsScript(Duration verifiedTtl) {
        return new DefaultRedisScript<>(
                "if redis.call('sismember', KEYS[1], '" + STOPPED_REQUESTS_VERIFIED + "') == 1 then return 0 end "
                        + "if #ARGV > 0 then redis.call('srem', KEYS[1], ARGV[1]) end "
                        + "if redis.call('scard', KEYS[1]) == 0 then return 0 end "
                        + "redis.call('sadd', KEYS[1], '" + STOPPED_REQUESTS_VERIFIED + "') "
                        + "redis.call('pexpire', KEYS[1], " + verifiedTtl.toMillis() + ") "
                        + "return 1",
                Long.class);
    }

    /** Takes the user's verified stopped requests when the request is one of them, once per verification. */
    private static final DefaultRedisScript<Long> TAKE_VERIFIED_STOPPED_REQUEST_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('sismember', KEYS[1], '" + STOPPED_REQUESTS_VERIFIED + "') == 1 "
                    + "and redis.call('sismember', KEYS[1], ARGV[1]) == 1 then "
                    + "redis.call('del', KEYS[1]) return 1 end "
                    + "return 0",
            Long.class);
    private static final String PROCESS_NODE_ID = resolveProcessNodeId();
    private static final long PROCESS_PID = ProcessHandle.current().pid();
    /**
     * How often a process that holds event claims says it lives, and how many of those beats what it said lasts: a late
     * beat costs it nothing, and a process that stops is seen gone within that time.
     */
    private static final Duration DEFAULT_ALIVE_BEAT = Duration.ofSeconds(5);
    private static final int ALIVE_BEATS_IT_LASTS = 3;
    private static final String ALIVE_THREAD = "contexa-process-alive";
    private static final Duration ALIVE_FAILURE_LOG_INTERVAL = Duration.ofMinutes(1);
    private static final int OWNER_TOKEN_PARTS = 4;
    private static final Duration SOAR_TTL = Duration.ofDays(7);
    private static final Duration USER_SESSIONS_TTL = Duration.ofDays(7);
    private static final Duration LOGIN_FAILURE_MINIMUM_RETENTION = Duration.ofMinutes(5);
    private static final Duration LOGIN_FAILURE_EXPIRY_MARGIN = Duration.ofMinutes(5);
    /**
     * Keeps a failed sign-in under KEYS[1] within the limits of every store: the failures of the retention (ARGV[3]), the
     * latest of them, and a number of keys. KEYS[2] orders the keys by their last failure on this server's clock (ARGV[5]);
     * past the bound the keys written the longest ago go, as from the in-memory store, and KEYS[3] then says for the
     * retention that a name without a record may have lost it. 1 when a key went.
     */
    private static final DefaultRedisScript<Long> RECORD_LOGIN_FAILURE_SCRIPT = new DefaultRedisScript<>(
            "local failedAt = tonumber(string.match(ARGV[1], '%-?%d+')) "
                    + "local retention = tonumber(string.match(ARGV[3], '%d+')) "
                    + "local expiry = tonumber(string.match(ARGV[4], '%d+')) "
                    + "local now = tonumber(string.match(ARGV[5], '%d+')) "
                    + "redis.call('zadd', KEYS[1], failedAt, ARGV[2]) "
                    + "redis.call('zremrangebyscore', KEYS[1], 0, failedAt - retention) "
                    + "local over = redis.call('zcard', KEYS[1]) - " + LoginFailureRecording.MAX_PER_KEY + " "
                    + "if over > 0 then redis.call('zremrangebyrank', KEYS[1], 0, over - 1) end "
                    + "redis.call('pexpire', KEYS[1], expiry) "
                    + "redis.call('zadd', KEYS[2], now, KEYS[1]) "
                    + "redis.call('zremrangebyscore', KEYS[2], 0, now - expiry) "
                    + "redis.call('pexpire', KEYS[2], expiry) "
                    + "local excess = redis.call('zcard', KEYS[2]) - " + LoginFailureRecording.MAX_KEYS + " "
                    + "if excess <= 0 then return 0 end "
                    + "for _, key in ipairs(redis.call('zrange', KEYS[2], 0, excess - 1)) do "
                    + "redis.call('del', key) end "
                    + "redis.call('zremrangebyrank', KEYS[2], 0, excess - 1) "
                    + "redis.call('psetex', KEYS[3], retention, now) "
                    + "return 1",
            Long.class);
    /** Removes the failures under KEYS[1] and their place in the order of the keys, KEYS[2]. */
    private static final DefaultRedisScript<Long> FORGET_LOGIN_FAILURES_SCRIPT = new DefaultRedisScript<>(
            "redis.call('zrem', KEYS[2], KEYS[1]) return redis.call('del', KEYS[1])", Long.class);
    /**
     * Adds the members of the quarantine kept under the earlier key (KEYS[1]) to the application's own (KEYS[2]), once: a
     * mark (KEYS[3]) says it was done, so that a scope released afterwards is not added again. Nothing is marked while
     * there is nothing earlier. The members are copied as they are stored. The number of scopes added.
     */
    private static final DefaultRedisScript<Long> CARRY_OVER_QUARANTINE_SCRIPT = new DefaultRedisScript<>(
            "if redis.call('exists', KEYS[3]) == 1 then return 0 end "
                    + "local members = redis.call('smembers', KEYS[1]) "
                    + "if #members == 0 then return 0 end "
                    + "local added = 0 "
                    + "for _, member in ipairs(members) do added = added + redis.call('sadd', KEYS[2], member) end "
                    + "redis.call('set', KEYS[3], '1') "
                    + "return added",
            Long.class);
    private static final String CHALLENGE_VERIFIED_VALUE_SEPARATOR = ":";
    private static final Duration MFA_VERIFIED_TTL = Duration.ofHours(1);
    private final AtomicLong authenticationEventSequence = new AtomicLong();
    /** This process among those of the store: a host name and a PID say nothing once containers restart as PID 1. */
    private final String processInstance = UUID.randomUUID().toString();
    private final ErrorLogThrottle aliveFailureLog = new ErrorLogThrottle(ALIVE_FAILURE_LOG_INTERVAL);
    private volatile Duration aliveBeat = DEFAULT_ALIVE_BEAT;
    private volatile ScheduledExecutorService aliveTimer;
    private boolean closed;
    /** Guards the sign-of-life timer and the closed mark; a reentrant lock, since the first beat is a Redis write. */
    private final ReentrantLock aliveLock = new ReentrantLock();
    private volatile Duration loginFailureRetention = LOGIN_FAILURE_MINIMUM_RETENTION;
    /** How many work profile and role scope observations each scope keeps. */
    private volatile int observationCapacity = DEFAULT_OBSERVATION_CAPACITY;

    @Override
    public void addSessionAction(String sessionId, String action) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionActions(sessionId), action, SESSION_ACTIONS_TTL,
                    MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session action: sessionId={}", sessionId, e);
        }
    }

    @Override
    public List<String> getRecentSessionActions(String sessionId, int count) {
        try {
            String key = ZeroTrustRedisKeys.sessionActions(sessionId);
            return readStringList(key, count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session actions: sessionId={}", sessionId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void addSessionDecision(String sessionId, String decisionRecord) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionDecisions(sessionId), decisionRecord, SESSION_ACTIONS_TTL,
                    MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session decision: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void removeSessionDecision(String sessionId, String decisionRecord) {
        if (sessionId == null || decisionRecord == null) {
            return;
        }
        try {
            redisTemplate.opsForList().remove(ZeroTrustRedisKeys.sessionDecisions(sessionId), -1, decisionRecord);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to take back a session decision: sessionId={}", sessionId, e);
        }
    }

    @Override
    public List<String> getRecentSessionDecisions(String sessionId, int count) {
        try {
            return readStringList(ZeroTrustRedisKeys.sessionDecisions(sessionId), count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session decisions: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    public void moveSessionRecords(String fromSessionId, String toSessionId) {
        if (fromSessionId == null || toSessionId == null || fromSessionId.equals(toSessionId)) {
            return;
        }
        try {
            moveList(ZeroTrustRedisKeys.sessionActions(fromSessionId), ZeroTrustRedisKeys.sessionActions(toSessionId),
                    SESSION_ACTIONS_TTL);
            moveList(ZeroTrustRedisKeys.sessionDecisions(fromSessionId), ZeroTrustRedisKeys.sessionDecisions(toSessionId),
                    SESSION_ACTIONS_TTL);
            moveList(ZeroTrustRedisKeys.sessionNarrativeActions(fromSessionId),
                    ZeroTrustRedisKeys.sessionNarrativeActions(toSessionId), SESSION_NARRATIVE_TTL);
            moveList(ZeroTrustRedisKeys.sessionProtectableAccesses(fromSessionId),
                    ZeroTrustRedisKeys.sessionProtectableAccesses(toSessionId), SESSION_NARRATIVE_TTL);
            moveList(ZeroTrustRedisKeys.sessionRequestIntervals(fromSessionId),
                    ZeroTrustRedisKeys.sessionRequestIntervals(toSessionId), SESSION_NARRATIVE_TTL);
            moveValue(ZeroTrustRedisKeys.sessionStartedAt(fromSessionId), ZeroTrustRedisKeys.sessionStartedAt(toSessionId),
                    SESSION_FACTS_TTL);
            moveValue(ZeroTrustRedisKeys.sessionLastRequestTime(fromSessionId),
                    ZeroTrustRedisKeys.sessionLastRequestTime(toSessionId), SESSION_NARRATIVE_TTL);
            moveValue(ZeroTrustRedisKeys.sessionPreviousPath(fromSessionId),
                    ZeroTrustRedisKeys.sessionPreviousPath(toSessionId), SESSION_NARRATIVE_TTL);
            moveValue(ZeroTrustRedisKeys.sessionRisk(fromSessionId), ZeroTrustRedisKeys.sessionRisk(toSessionId),
                    SESSION_RISK_TTL);
            moveValue(ZeroTrustRedisKeys.sessionFirstClient(fromSessionId),
                    ZeroTrustRedisKeys.sessionFirstClient(toSessionId), SESSION_FACTS_TTL);
            // The new id remembers the ids the session had, newest first.
            String previousIds = ZeroTrustRedisKeys.sessionPreviousIds(toSessionId);
            moveList(ZeroTrustRedisKeys.sessionPreviousIds(fromSessionId), previousIds, SESSION_FACTS_TTL);
            redisTemplate.opsForList().leftPush(previousIds, fromSessionId);
            redisTemplate.opsForList().trim(previousIds, 0, MAX_PREVIOUS_SESSION_IDS - 1);
            redisTemplate.expire(previousIds, SESSION_FACTS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to move session records to the new session id", e);
        }
    }

    /** The old id's list goes before what the new id already holds, within the same bound. */
    private void moveList(String fromKey, String toKey, Duration ttl) {
        List<Object> moved = redisTemplate.opsForList().range(fromKey, 0, -1);
        if (moved == null || moved.isEmpty()) {
            return;
        }
        List<Object> pushOrder = new ArrayList<>(moved);
        Collections.reverse(pushOrder);
        redisTemplate.opsForList().leftPushAll(toKey, pushOrder);
        redisTemplate.opsForList().trim(toKey, -MAX_SESSION_ACTIONS, -1);
        redisTemplate.expire(toKey, ttl);
        redisTemplate.delete(fromKey);
    }

    @Override
    public List<String> getSessionPreviousIds(String sessionId) {
        if (sessionId == null || sessionId.isBlank()) {
            return List.of();
        }
        try {
            List<Object> ids = redisTemplate.opsForList().range(ZeroTrustRedisKeys.sessionPreviousIds(sessionId), 0,
                    MAX_PREVIOUS_SESSION_IDS - 1);
            return ids == null ? List.of() : ids.stream().filter(id -> id != null).map(Object::toString).toList();
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get the previous ids of a session", e);
            return List.of();
        }
    }

    /** A single value moves when the new id holds none; a value the new id already holds is the more recent one. */
    private void moveValue(String fromKey, String toKey, Duration ttl) {
        Object moved = redisTemplate.opsForValue().get(fromKey);
        if (moved == null) {
            return;
        }
        redisTemplate.opsForValue().setIfAbsent(toKey, moved, ttl);
        redisTemplate.delete(fromKey);
    }

    @Override
    public void addSessionNarrativeActionFamily(String sessionId, String actionFamily) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionNarrativeActions(sessionId), actionFamily, SESSION_NARRATIVE_TTL, MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session narrative action family: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void addSessionNarrativeActionFamily(String sessionId, String actionFamily, long requestTimestamp) {
        addSessionNarrativeActionFamily(sessionId, SessionNarrativeEntries.encode(requestTimestamp, actionFamily));
    }

    @Override
    public List<String> getRecentSessionNarrativeActionFamilies(String sessionId, int count) {
        try {
            return SessionNarrativeEntries.recentInRequestOrder(
                    readWholeList(ZeroTrustRedisKeys.sessionNarrativeActions(sessionId)), count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session narrative action families: sessionId={}", sessionId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void addSessionProtectableAccess(String sessionId, String resourcePath) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionProtectableAccesses(sessionId), resourcePath, SESSION_NARRATIVE_TTL, MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session protectable access: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void addSessionProtectableAccess(String sessionId, String resourcePath, long requestTimestamp) {
        addSessionProtectableAccess(sessionId, SessionNarrativeEntries.encode(requestTimestamp, resourcePath));
    }

    @Override
    public List<String> getRecentSessionProtectableAccesses(String sessionId, int count) {
        try {
            return SessionNarrativeEntries.recentInRequestOrder(
                    readWholeList(ZeroTrustRedisKeys.sessionProtectableAccesses(sessionId)), count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session protectable accesses: sessionId={}", sessionId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void addSessionRequestInterval(String sessionId, long intervalMs) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionRequestIntervals(sessionId), intervalMs, SESSION_NARRATIVE_TTL, MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session request interval: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void addSessionRequestInterval(String sessionId, long intervalMs, long requestTimestamp) {
        try {
            pushBoundedList(ZeroTrustRedisKeys.sessionRequestIntervals(sessionId),
                    SessionNarrativeEntries.encode(requestTimestamp, Long.toString(intervalMs)), SESSION_NARRATIVE_TTL,
                    MAX_SESSION_ACTIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add session request interval: sessionId={}", sessionId, e);
        }
    }

    @Override
    public List<Long> getRecentSessionRequestIntervals(String sessionId, int count) {
        try {
            return SessionNarrativeEntries.recentIntervalsInRequestOrder(
                    readWholeList(ZeroTrustRedisKeys.sessionRequestIntervals(sessionId)), count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session request intervals: sessionId={}", sessionId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void setSessionStartedAt(String sessionId, long timestamp) {
        try {
            redisTemplate.opsForValue().set(
                    ZeroTrustRedisKeys.sessionStartedAt(sessionId),
                    Long.toString(timestamp),
                    SESSION_FACTS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session startedAt: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void setSessionStartedAtIfAbsent(String sessionId, long timestamp) {
        try {
            redisTemplate.execute(
                    SET_SESSION_STARTED_AT_IF_ABSENT_SCRIPT,
                    List.of(ZeroTrustRedisKeys.sessionStartedAt(sessionId)),
                    Long.toString(timestamp),
                    Long.toString(SESSION_FACTS_TTL.toMillis()));
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session startedAt if absent: sessionId={}", sessionId, e);
        }
    }

    @Override
    public Long getSessionStartedAt(String sessionId) {
        try {
            return readLongValueAndTouch(ZeroTrustRedisKeys.sessionStartedAt(sessionId), SESSION_FACTS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session startedAt: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    public void setSessionLastRequestTime(String sessionId, long timestamp) {
        try {
            redisTemplate.opsForValue().set(
                    ZeroTrustRedisKeys.sessionLastRequestTime(sessionId),
                    Long.toString(timestamp),
                    SESSION_NARRATIVE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session last request time: sessionId={}", sessionId, e);
        }
    }

    @Override
    public Long getSessionLastRequestTime(String sessionId) {
        try {
            return readLongValueAndTouch(ZeroTrustRedisKeys.sessionLastRequestTime(sessionId), SESSION_NARRATIVE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session last request time: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    public Long peekSessionLastRequestTime(String sessionId) {
        try {
            Object value = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.sessionLastRequestTime(sessionId));
            return value == null ? null : Long.parseLong(value.toString());
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to peek session last request time: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    public void setSessionPreviousPath(String sessionId, String path) {
        try {
            redisTemplate.opsForValue().set(
                    ZeroTrustRedisKeys.sessionPreviousPath(sessionId),
                    path,
                    SESSION_NARRATIVE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session previous path: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void setSessionFirstClientIfAbsent(String sessionId, String firstClient) {
        if (firstClient == null) {
            return;
        }
        try {
            redisTemplate.opsForValue().setIfAbsent(ZeroTrustRedisKeys.sessionFirstClient(sessionId), firstClient,
                    SESSION_FACTS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session first client: sessionId={}", sessionId, e);
        }
    }

    @Override
    public String getSessionFirstClient(String sessionId) {
        try {
            return readStringValueAndTouch(ZeroTrustRedisKeys.sessionFirstClient(sessionId), SESSION_FACTS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session first client: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    public String getSessionPreviousPath(String sessionId) {
        try {
            return readStringValueAndTouch(ZeroTrustRedisKeys.sessionPreviousPath(sessionId), SESSION_NARRATIVE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get session previous path: sessionId={}", sessionId, e);
            return null;
        }
    }

    @Override
    @SuppressWarnings("unchecked")
    public void recordSessionNarrativeStep(
            String sessionId,
            long requestTimestamp,
            String actionFamily,
            String protectablePath,
            Long intervalMs,
            String currentPath,
            String firstClientEncoded) {
        try {
            String startedAtKey = ZeroTrustRedisKeys.sessionStartedAt(sessionId);
            String actionsKey = (actionFamily != null && !actionFamily.isBlank())
                    ? ZeroTrustRedisKeys.sessionNarrativeActions(sessionId) : null;
            String protectableKey = protectablePath != null
                    ? ZeroTrustRedisKeys.sessionProtectableAccesses(sessionId) : null;
            String intervalsKey = intervalMs != null
                    ? ZeroTrustRedisKeys.sessionRequestIntervals(sessionId) : null;
            String firstClientKey = firstClientEncoded != null
                    ? ZeroTrustRedisKeys.sessionFirstClient(sessionId) : null;
            redisTemplate.executePipelined(new SessionCallback<Object>() {
                @Override
                public Object execute(RedisOperations operations) {
                    operations.opsForValue().setIfAbsent(startedAtKey, Long.toString(requestTimestamp),
                            SESSION_FACTS_TTL);
                    operations.expire(startedAtKey, SESSION_FACTS_TTL);
                    if (actionsKey != null) {
                        operations.opsForList().rightPush(actionsKey,
                                SessionNarrativeEntries.encode(requestTimestamp, actionFamily));
                        operations.opsForList().trim(actionsKey, -MAX_SESSION_ACTIONS, -1);
                        operations.expire(actionsKey, SESSION_NARRATIVE_TTL);
                    }
                    if (protectableKey != null) {
                        operations.opsForList().rightPush(protectableKey,
                                SessionNarrativeEntries.encode(requestTimestamp, protectablePath));
                        operations.opsForList().trim(protectableKey, -MAX_SESSION_ACTIONS, -1);
                        operations.expire(protectableKey, SESSION_NARRATIVE_TTL);
                    }
                    if (intervalsKey != null) {
                        operations.opsForList().rightPush(intervalsKey,
                                SessionNarrativeEntries.encode(requestTimestamp, Long.toString(intervalMs)));
                        operations.opsForList().trim(intervalsKey, -MAX_SESSION_ACTIONS, -1);
                        operations.expire(intervalsKey, SESSION_NARRATIVE_TTL);
                    }
                    if (firstClientKey != null) {
                        operations.opsForValue().setIfAbsent(firstClientKey, firstClientEncoded,
                                SESSION_FACTS_TTL);
                        operations.expire(firstClientKey, SESSION_FACTS_TTL);
                    }
                    return null;
                }
            });
            recordSessionLastRequest(sessionId, requestTimestamp, currentPath);
        } catch (UnsupportedOperationException e) {
            recordSessionNarrativeStepIndividually(sessionId, requestTimestamp, actionFamily,
                    protectablePath, intervalMs, currentPath, firstClientEncoded);
        } catch (Exception e) {
            if (isCrossSlotOrClusterPipelineUnsupported(e)) {
                recordSessionNarrativeStepIndividually(sessionId, requestTimestamp, actionFamily,
                        protectablePath, intervalMs, currentPath, firstClientEncoded);
                return;
            }
            log.error("[SecurityContextDataStore] Failed to record session narrative step: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void recordUnanalysedSessionStep(
            String sessionId,
            long requestTimestamp,
            boolean promptRelevantPath,
            String actionFamily,
            String protectablePath,
            String currentPath,
            String firstClientEncoded,
            String decisionRecord,
            String trackedUserId) {
        if (!hasText(sessionId)) {
            return;
        }
        boolean hasAction = promptRelevantPath && hasText(actionFamily);
        boolean hasProtectable = promptRelevantPath && hasText(protectablePath);
        boolean hasPath = promptRelevantPath && hasText(currentPath);
        boolean hasFirstClient = promptRelevantPath && firstClientEncoded != null;
        boolean hasDecision = decisionRecord != null;
        boolean hasTrack = hasText(trackedUserId);
        List<String> keys = new ArrayList<>(hasTrack ? 9 : 8);
        keys.add(ZeroTrustRedisKeys.sessionStartedAt(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionLastRequestTime(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionPreviousPath(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionNarrativeActions(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionProtectableAccesses(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionRequestIntervals(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionFirstClient(sessionId));
        keys.add(ZeroTrustRedisKeys.sessionDecisions(sessionId));
        if (hasTrack) {
            keys.add(ZeroTrustRedisKeys.userSessions(trackedUserId));
        }
        String flags = (promptRelevantPath ? "1" : "0")
                + (hasAction ? "1" : "0")
                + (hasProtectable ? "1" : "0")
                + (hasPath ? "1" : "0")
                + (hasFirstClient ? "1" : "0")
                + (hasDecision ? "1" : "0")
                + (hasTrack ? "1" : "0");
        try {
            redisTemplate.execute(
                    RECORD_UNANALYSED_SESSION_STEP_SCRIPT,
                    keys,
                    Long.toString(requestTimestamp),
                    flags,
                    hasAction ? SessionNarrativeEntries.encode(requestTimestamp, actionFamily) : "",
                    hasProtectable ? SessionNarrativeEntries.encode(requestTimestamp, protectablePath) : "",
                    SessionNarrativeEntries.encode(requestTimestamp, INTERVAL_PLACEHOLDER),
                    hasPath ? currentPath : "",
                    hasFirstClient ? firstClientEncoded : "",
                    hasDecision ? decisionRecord : "",
                    hasTrack ? sessionId : "");
        } catch (UnsupportedOperationException e) {
            SecurityContextDataStore.super.recordUnanalysedSessionStep(
                    sessionId, requestTimestamp, promptRelevantPath, actionFamily, protectablePath,
                    currentPath, firstClientEncoded, decisionRecord, trackedUserId);
        } catch (Exception e) {
            if (isCrossSlotOrClusterPipelineUnsupported(e)) {
                SecurityContextDataStore.super.recordUnanalysedSessionStep(
                        sessionId, requestTimestamp, promptRelevantPath, actionFamily, protectablePath,
                        currentPath, firstClientEncoded, decisionRecord, trackedUserId);
                return;
            }
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to record unanalysed session step: sessionId={}",
                        sessionId, e);
            }
        }
    }

    private void recordSessionNarrativeStepIndividually(
            String sessionId,
            long requestTimestamp,
            String actionFamily,
            String protectablePath,
            Long intervalMs,
            String currentPath,
            String firstClientEncoded) {
        SecurityContextDataStore.super.recordSessionNarrativeStep(
                sessionId, requestTimestamp, actionFamily, protectablePath, intervalMs, currentPath, firstClientEncoded);
        if (firstClientEncoded != null) {
            try {
                redisTemplate.expire(ZeroTrustRedisKeys.sessionFirstClient(sessionId), SESSION_FACTS_TTL);
            } catch (Exception ignored) {
                // Best-effort TTL touch in individual fallback mode.
            }
        }
    }

    private static boolean isCrossSlotOrClusterPipelineUnsupported(Throwable throwable) {
        Throwable cursor = throwable;
        int depth = 0;
        while (cursor != null && depth++ < 8) {
            if (cursor instanceof UnsupportedOperationException) {
                return true;
            }
            String message = cursor.getMessage();
            if (message != null && (message.contains("CROSSSLOT") || message.contains("pipelining is not supported"))) {
                return true;
            }
            cursor = cursor.getCause();
        }
        return false;
    }

    @Override
    public void recordSessionLastRequest(String sessionId, long timestamp, String path) {
        try {
            List<String> keys = path != null
                    ? List.of(ZeroTrustRedisKeys.sessionLastRequestTime(sessionId),
                    ZeroTrustRedisKeys.sessionPreviousPath(sessionId))
                    : List.of(ZeroTrustRedisKeys.sessionLastRequestTime(sessionId));
            Object[] values = path != null ? new Object[]{Long.toString(timestamp), path}
                    : new Object[]{Long.toString(timestamp)};
            redisTemplate.execute(RECORD_SESSION_LAST_REQUEST_SCRIPT, keys, values);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to record session last request: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void setSessionRisk(String sessionId, double riskScore) {
        try {
            String key = ZeroTrustRedisKeys.sessionRisk(sessionId);
            redisTemplate.opsForValue().set(key, riskScore, SESSION_RISK_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set session risk: sessionId={}", sessionId, e);
        }
    }

    @Override
    public void addWorkProfileObservation(String tenantId, String userId, String observation) {
        try {
            pushBoundedList(
                    ZeroTrustRedisKeys.userWorkProfileObservations(composeWorkProfileScopeKey(tenantId, userId)),
                    observation,
                    WORK_PROFILE_TTL,
                    observationCapacity);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add work profile observation: tenantId={}, userId={}", tenantId, userId, e);
        }
    }

    @Override
    public void removeWorkProfileObservation(String tenantId, String userId, String observation) {
        if (observation == null) {
            return;
        }
        try {
            redisTemplate.opsForList().remove(
                    ZeroTrustRedisKeys.userWorkProfileObservations(composeWorkProfileScopeKey(tenantId, userId)), -1,
                    observation);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to take back a work profile observation: tenantId={}, userId={}", tenantId, userId, e);
        }
    }

    @Override
    public List<String> getRecentWorkProfileObservations(String tenantId, String userId, int count) {
        try {
            return readStringList(
                    ZeroTrustRedisKeys.userWorkProfileObservations(composeWorkProfileScopeKey(tenantId, userId)),
                    count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get work profile observations: tenantId={}, userId={}", tenantId, userId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void addRoleScopeObservation(String tenantId, String scopeKey, String observation) {
        try {
            pushBoundedList(
                    ZeroTrustRedisKeys.roleScopeObservations(composeTenantScopedKey(tenantId, scopeKey)),
                    observation,
                    ROLE_SCOPE_TTL,
                    observationCapacity);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add role scope observation: tenantId={}, scopeKey={}", tenantId, scopeKey, e);
        }
    }

    @Override
    public void removeRoleScopeObservation(String tenantId, String scopeKey, String observation) {
        if (observation == null) {
            return;
        }
        try {
            redisTemplate.opsForList().remove(
                    ZeroTrustRedisKeys.roleScopeObservations(composeTenantScopedKey(tenantId, scopeKey)), -1,
                    observation);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to take back a role scope observation: tenantId={}, scopeKey={}", tenantId, scopeKey, e);
        }
    }

    @Override
    public List<String> getRecentRoleScopeObservations(String tenantId, String scopeKey, int count) {
        try {
            return readStringList(
                    ZeroTrustRedisKeys.roleScopeObservations(composeTenantScopedKey(tenantId, scopeKey)),
                    count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get role scope observations: tenantId={}, scopeKey={}", tenantId, scopeKey, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void addPermissionChangeObservation(String tenantId, String userId, String observation) {
        try {
            pushBoundedList(
                    ZeroTrustRedisKeys.userPermissionChangeObservations(composeTenantScopedKey(tenantId, userId)),
                    observation,
                    PERMISSION_CHANGE_TTL,
                    MAX_PERMISSION_CHANGE_OBSERVATIONS);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to add permission change observation: tenantId={}, userId={}", tenantId, userId, e);
        }
    }

    @Override
    public List<String> getRecentPermissionChangeObservations(String tenantId, String userId, int count) {
        try {
            return readStringList(
                    ZeroTrustRedisKeys.userPermissionChangeObservations(composeTenantScopedKey(tenantId, userId)),
                    count);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get permission change observations: tenantId={}, userId={}", tenantId, userId, e);
            return Collections.emptyList();
        }
    }

    @Override
    public void setAuthorizationScopeState(String tenantId, String userId, String state) {
        try {
            redisTemplate.opsForValue().set(
                    ZeroTrustRedisKeys.userAuthorizationScopeState(composeTenantScopedKey(tenantId, userId)),
                    state,
                    AUTHORIZATION_SCOPE_STATE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set authorization scope state: tenantId={}, userId={}", tenantId, userId, e);
        }
    }

    @Override
    public String getAuthorizationScopeState(String tenantId, String userId) {
        try {
            return readStringValueAndTouch(
                    ZeroTrustRedisKeys.userAuthorizationScopeState(composeTenantScopedKey(tenantId, userId)),
                    AUTHORIZATION_SCOPE_STATE_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get authorization scope state: tenantId={}, userId={}", tenantId, userId, e);
            return null;
        }
    }

    @Override
    public String peekAuthorizationScopeState(String tenantId, String userId) {
        Object value = redisTemplate.opsForValue().get(
                ZeroTrustRedisKeys.userAuthorizationScopeState(composeTenantScopedKey(tenantId, userId)));
        return value == null ? null : value.toString();
    }

    @Override
    public void setLastRequestTime(String userId, long timestamp) {
        try {
            String key = ZeroTrustRedisKeys.userLastRequestTime(userId);
            redisTemplate.opsForValue().set(key, Long.toString(timestamp), ACTIVITY_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set last request time: userId={}", userId, e);
        }
    }

    @Override
    public Long getLastRequestTime(String userId) {
        try {
            String key = ZeroTrustRedisKeys.userLastRequestTime(userId);
            Object value = redisTemplate.opsForValue().get(key);
            if (value != null) {
                return Long.parseLong(value.toString());
            }
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get last request time: userId={}", userId, e);
        }
        return null;
    }

    @Override
    public void setPreviousPath(String userId, String path) {
        try {
            String key = ZeroTrustRedisKeys.userPreviousPath(userId);
            redisTemplate.opsForValue().set(key, path, ACTIVITY_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to set previous path: userId={}", userId, e);
        }
    }

    @Override
    public String getPreviousPath(String userId) {
        try {
            String key = ZeroTrustRedisKeys.userPreviousPath(userId);
            Object value = redisTemplate.opsForValue().get(key);
            return value != null ? value.toString() : null;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to get previous path: userId={}", userId, e);
        }
        return null;
    }

    @Override
    public void recordLoginFailure(String userId, String clientIp, long currentTimeMs) {
        if (hasText(userId)) {
            recordLoginFailureCounter(loginFailureKey(userId), currentTimeMs);
        }
        if (hasText(clientIp)) {
            recordLoginFailureCounter(
                    ZeroTrustRedisKeys.authenticationLoginFailuresByIp(clientIp.trim()), currentTimeMs);
        }
    }

    @Override
    public int getRecentLoginFailureCount(
            String userId, String clientIp, long windowStartMs, long currentTimeMs) {
        int userCount = hasText(userId)
                ? countLoginFailures(loginFailureKey(userId), windowStartMs, currentTimeMs)
                : 0;
        int ipCount = hasText(clientIp)
                ? countLoginFailures(
                        ZeroTrustRedisKeys.authenticationLoginFailuresByIp(clientIp.trim()),
                        windowStartMs,
                        currentTimeMs)
                : 0;
        return Math.max(userCount, ipCount);
    }

    @Override
    public boolean isMfaVerified(String userId) {
        try {
            return Boolean.TRUE.equals(redisTemplate.hasKey(
                    ZeroTrustRedisKeys.authenticationMfaVerified(userId)));
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to check MFA verification: userId={}", userId, e);
            return false;
        }
    }

    @Override
    public void markMfaVerified(String userId) {
        markMfaVerified(userId, null);
    }

    @Override
    public void markMfaVerified(String userId, Instant verifiedAt) {
        try {
            // The value is the time of the MFA on the request clock, so that a request can say when the user last
            // completed it.
            long verifiedAtMs = verifiedAt != null ? verifiedAt.toEpochMilli() : System.currentTimeMillis();
            redisTemplate.opsForValue().set(
                    ZeroTrustRedisKeys.authenticationMfaVerified(userId),
                    String.valueOf(verifiedAtMs), MFA_VERIFIED_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to mark MFA verified: userId={}", userId, e);
        }
    }

    @Override
    public Instant getLastMfaVerifiedAt(String userId) {
        try {
            Object value = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.authenticationMfaVerified(userId));
            return parseLastMfaVerifiedAt(value);
        } catch (Exception e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to read MFA verification time: userId={}", userId, e);
            }
            return null;
        }
    }

    private static Instant parseLastMfaVerifiedAt(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().replace("\"", "").trim();
        return text.chars().allMatch(Character::isDigit) && !text.isEmpty()
                ? Instant.ofEpochMilli(Long.parseLong(text))
                : null;
    }

    @Override
    public void markChallengeVerified(String userId, String contextBindingHash, Instant verifiedAt) {
        if (userId == null || contextBindingHash == null || contextBindingHash.isBlank()) {
            return;
        }
        try {
            String key = ZeroTrustRedisKeys.authenticationChallengeVerified(userId);
            long now = System.currentTimeMillis();
            // Each context ends on its own, as an in-memory entry does: the key lasts as long as the latest of them.
            redisTemplate.opsForHash().put(key, contextBindingHash, (now + CHALLENGE_VERIFIED_TTL.toMillis())
                    + CHALLENGE_VERIFIED_VALUE_SEPARATOR + (verifiedAt != null ? verifiedAt.toEpochMilli() : now));
            redisTemplate.expire(key, CHALLENGE_VERIFIED_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to keep a passed step-up: userId={}", userId, e);
        }
    }

    @Override
    public Instant getChallengeVerifiedAt(String userId, String contextBindingHash) {
        if (userId == null || contextBindingHash == null || contextBindingHash.isBlank()) {
            return null;
        }
        try {
            Object value = redisTemplate.opsForHash()
                    .get(ZeroTrustRedisKeys.authenticationChallengeVerified(userId), contextBindingHash);
            return parseChallengeVerifiedAt(value);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to read a passed step-up: userId={}", userId, e);
            return null;
        }
    }

    private static Instant parseChallengeVerifiedAt(Object value) {
        if (value == null) {
            return null;
        }
        String[] parts = value.toString().replace("\"", "").trim().split(CHALLENGE_VERIFIED_VALUE_SEPARATOR);
        return parts.length == 2 && System.currentTimeMillis() < Long.parseLong(parts[0])
                ? Instant.ofEpochMilli(Long.parseLong(parts[1]))
                : null;
    }

    @Override
    @SuppressWarnings("unchecked")
    public StoredSecurityContextRead readStoredSecurityContext(
            String userId,
            String contextBindingHash,
            boolean readLastMfaIfNoStepUp,
            boolean readFailures,
            long failureWindowStartMs,
            long failureWindowEndMs) {
        if (!hasText(userId)) {
            return new StoredSecurityContextRead(null, false, null, false, null);
        }
        boolean readStepUp = hasText(contextBindingHash);
        boolean readLastMfa = readLastMfaIfNoStepUp;
        if (!readStepUp && !readLastMfa && !readFailures) {
            return new StoredSecurityContextRead(null, false, null, false, null);
        }
        String challengeKey = readStepUp ? ZeroTrustRedisKeys.authenticationChallengeVerified(userId) : null;
        String mfaKey = readLastMfa ? ZeroTrustRedisKeys.authenticationMfaVerified(userId) : null;
        String failureKey = readFailures ? loginFailureKey(userId) : null;
        String failuresLostKey = readFailures ? ZeroTrustRedisKeys.authenticationLoginFailuresLost() : null;
        int cursor = 0;
        int stepUpIdx = readStepUp ? cursor++ : -1;
        int lastMfaIdx = readLastMfa ? cursor++ : -1;
        int failCountIdx = readFailures ? cursor++ : -1;
        int failLostIdx = readFailures ? cursor++ : -1;
        int failKeyIdx = readFailures ? cursor++ : -1;
        int expectedSize = cursor;
        try {
            List<Object> results = redisTemplate.executePipelined(new SessionCallback<Object>() {
                @Override
                public Object execute(RedisOperations operations) {
                    if (challengeKey != null) {
                        operations.opsForHash().get(challengeKey, contextBindingHash);
                    }
                    if (mfaKey != null) {
                        operations.opsForValue().get(mfaKey);
                    }
                    if (failureKey != null) {
                        operations.opsForZSet().count(failureKey, failureWindowStartMs, failureWindowEndMs);
                        operations.hasKey(failuresLostKey);
                        operations.hasKey(failureKey);
                    }
                    return null;
                }
            });
            if (results == null || results.size() != expectedSize) {
                return SecurityContextDataStore.super.readStoredSecurityContext(
                        userId, contextBindingHash, readLastMfaIfNoStepUp, readFailures,
                        failureWindowStartMs, failureWindowEndMs);
            }
            Instant stepUpPassedAt = stepUpIdx >= 0 ? parseChallengeVerifiedAt(results.get(stepUpIdx)) : null;
            boolean lastMfaChecked = readLastMfa && stepUpPassedAt == null;
            Instant lastMfaElsewhere = (lastMfaChecked && lastMfaIdx >= 0)
                    ? parseLastMfaVerifiedAt(results.get(lastMfaIdx))
                    : null;
            Integer failures = null;
            if (readFailures) {
                Object rawCount = results.get(failCountIdx);
                Long count = rawCount instanceof Number n ? n.longValue() : null;
                if (count != null) {
                    boolean lost = count == 0L
                            && Boolean.TRUE.equals(results.get(failLostIdx))
                            && !Boolean.TRUE.equals(results.get(failKeyIdx));
                    failures = lost ? null : count.intValue();
                }
            }
            return new StoredSecurityContextRead(
                    stepUpPassedAt, lastMfaChecked, lastMfaElsewhere, readFailures, failures);
        } catch (UnsupportedOperationException e) {
            return SecurityContextDataStore.super.readStoredSecurityContext(
                    userId, contextBindingHash, readLastMfaIfNoStepUp, readFailures,
                    failureWindowStartMs, failureWindowEndMs);
        } catch (Exception e) {
            if (isCrossSlotOrClusterPipelineUnsupported(e)) {
                return SecurityContextDataStore.super.readStoredSecurityContext(
                        userId, contextBindingHash, readLastMfaIfNoStepUp, readFailures,
                        failureWindowStartMs, failureWindowEndMs);
            }
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to read stored security context in batch: userId={}",
                        userId, e);
            }
            return new StoredSecurityContextRead(null, false, null, false, null);
        }
    }

    @Override
    public EventProcessingClaim claimEventProcessing(String eventId) {
        return claimEventProcessingLease(eventId).claim();
    }

    @Override
    public EventProcessingLease claimEventProcessingLease(String eventId) {
        try {
            String processedKey = ZeroTrustRedisKeys.eventProcessed(eventId);
            if (redisTemplate.opsForValue().get(processedKey) != null) {
                return new EventProcessingLease(EventProcessingClaim.PROCESSED, null);
            }
            keepSayingAlive();
            String ownerToken = newOwnerToken();
            String processingKey = ZeroTrustRedisKeys.eventProcessing(eventId);
            Boolean acquired = redisTemplate.opsForValue().setIfAbsent(
                    processingKey, ownerToken, EVENT_PROCESSING_TTL);
            if (Boolean.TRUE.equals(acquired)) {
                return new EventProcessingLease(EventProcessingClaim.ACQUIRED, ownerToken);
            }
            Object existingOwner = redisTemplate.opsForValue().get(processingKey);
            if (existingOwner != null && ownerIsGone(existingOwner.toString())) {
                Long replaced = redisTemplate.execute(
                        TAKE_OVER_ORPHAN_PROCESSING_SCRIPT,
                        List.of(processingKey),
                        existingOwner.toString(),
                        ownerToken);
                if (replaced != null && replaced == 1L) {
                    log.warn("[SecurityContextDataStore] Reclaimed orphan processing lease: eventId={}", eventId);
                    return new EventProcessingLease(EventProcessingClaim.ACQUIRED, ownerToken);
                }
            }
            return new EventProcessingLease(EventProcessingClaim.IN_FLIGHT, null);
        } catch (Exception e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to claim event processing: eventId={}", eventId, e);
            }
            return new EventProcessingLease(EventProcessingClaim.IN_FLIGHT, null);
        }
    }

    @Override
    public boolean isEventProcessingOwner(String eventId, String ownerToken) {
        if (ownerToken == null || ownerToken.isBlank()) {
            return false;
        }
        try {
            Object activeOwner = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.eventProcessing(eventId));
            if (ownerToken.equals(activeOwner != null ? activeOwner.toString() : null)) {
                return true;
            }
            Object completedOwner = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.eventProcessed(eventId));
            return ownerToken.equals(completedOwner != null ? completedOwner.toString() : null);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to verify event processing owner: eventId={}", eventId, e);
            return false;
        }
    }

    @Override
    public void markEventProcessed(String eventId) {
        try {
            Object owner = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.eventProcessing(eventId));
            if (owner != null) {
                markEventProcessed(eventId, owner.toString());
                return;
            }
            redisTemplate.opsForValue().set(ZeroTrustRedisKeys.eventProcessed(eventId), "legacy", EVENT_PROCESSED_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to mark event as processed: eventId={}", eventId, e);
        }
    }

    @Override
    public boolean markEventProcessed(String eventId, String ownerToken) {
        if (ownerToken == null || ownerToken.isBlank()) {
            return false;
        }
        try {
            Long updated = redisTemplate.execute(
                    MARK_EVENT_PROCESSED_SCRIPT,
                    List.of(ZeroTrustRedisKeys.eventProcessing(eventId), ZeroTrustRedisKeys.eventProcessed(eventId)),
                    ownerToken);
            return updated != null && updated == 1L;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to mark owned event: eventId={}", eventId, e);
            return false;
        }
    }

    @Override
    public void releaseEventProcessing(String eventId) {
        try {
            redisTemplate.delete(ZeroTrustRedisKeys.eventProcessing(eventId));
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to release event processing claim: eventId={}", eventId, e);
        }
    }

    @Override
    public boolean releaseEventProcessing(String eventId, String ownerToken) {
        if (ownerToken == null || ownerToken.isBlank()) {
            return false;
        }
        try {
            Long deleted = redisTemplate.execute(
                    RELEASE_EVENT_PROCESSING_SCRIPT,
                    List.of(ZeroTrustRedisKeys.eventProcessing(eventId)),
                    ownerToken);
            return deleted != null && deleted == 1L;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to release owned event: eventId={}", eventId, e);
            return false;
        }
    }

    /** How often this process says it lives; set before its first claim. */
    void setAliveBeat(Duration aliveBeat) {
        this.aliveBeat = aliveBeat;
    }

    /** Stops saying this process lives: what it holds is the next process's at once. */
    @Override
    public void close() {
        ScheduledExecutorService timer;
        aliveLock.lock();
        try {
            closed = true;
            timer = aliveTimer;
            aliveTimer = null;
        } finally {
            aliveLock.unlock();
        }
        if (timer == null) {
            return;
        }
        timer.shutdownNow();
        try {
            redisTemplate.delete(ZeroTrustRedisKeys.processAlive(processInstance));
        } catch (RuntimeException failure) {
            log.warn("[SecurityContextDataStore] The sign of life of a stopping process stays until it runs out: {}",
                    failure.getMessage());
        }
    }

    private void keepSayingAlive() {
        if (aliveTimer != null) {
            return;
        }
        aliveLock.lock();
        try {
            if (aliveTimer != null || closed) {
                return;
            }
            sayAlive();
            ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(task -> {
                Thread thread = new Thread(task, ALIVE_THREAD);
                thread.setDaemon(true);
                return thread;
            });
            long beatMs = aliveBeat.toMillis();
            timer.scheduleWithFixedDelay(this::beat, beatMs, beatMs, TimeUnit.MILLISECONDS);
            aliveTimer = timer;
        } finally {
            aliveLock.unlock();
        }
    }

    private void sayAlive() {
        redisTemplate.opsForValue().set(ZeroTrustRedisKeys.processAlive(processInstance), Boolean.TRUE.toString(),
                aliveBeat.multipliedBy(ALIVE_BEATS_IT_LASTS));
    }

    private void beat() {
        try {
            sayAlive();
        } catch (RuntimeException failure) {
            long notLogged = aliveFailureLog.tryAcquire();
            if (notLogged != ErrorLogThrottle.SUPPRESSED) {
                log.error("[SecurityContextDataStore] This process could not say it lives: another may take over its "
                        + "analyses, and its results are then discarded. Failures since the last report: {}", notLogged, failure);
            }
        }
    }

    private String newOwnerToken() {
        return PROCESS_NODE_ID + ":" + PROCESS_PID + ":" + processInstance + ":" + UUID.randomUUID();
    }

    /**
     * Whether the process of a claim stopped saying it lives. A claim without an instance was made by an older version,
     * of which nothing can be said: it ends with its time.
     */
    private boolean ownerIsGone(String ownerToken) {
        String[] parts = ownerToken.split(":", OWNER_TOKEN_PARTS);
        return parts.length == OWNER_TOKEN_PARTS && !processInstance.equals(parts[2])
                && Boolean.FALSE.equals(redisTemplate.hasKey(ZeroTrustRedisKeys.processAlive(parts[2])));
    }

    private static String resolveProcessNodeId() {
        String configured = System.getenv("HOSTNAME");
        if (configured == null || configured.isBlank()) {
            configured = System.getenv("COMPUTERNAME");
        }
        String normalized = configured == null ? "local" : configured.trim();
        return normalized.replaceAll("[^A-Za-z0-9._-]", "_");
    }

    @Override
    public void storeSoarExecution(String eventId, Object data) {
        try {
            String key = ZeroTrustRedisKeys.soarExecution(eventId);
            redisTemplate.opsForValue().set(key, data, SOAR_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to store SOAR execution: eventId={}", eventId, e);
        }
    }

    @Override
    public void holdVerificationLearning(String userId, String requestId, String record) {
        if (userId == null || userId.isBlank() || requestId == null || record == null) {
            return;
        }
        try {
            String key = ZeroTrustRedisKeys.verificationLearning(userId);
            redisTemplate.opsForHash().put(key, requestId, record);
            redisTemplate.expire(key, VERIFICATION_LEARNING_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to hold a request for learning after verification: userId={}",
                    userId, e);
        }
    }

    @Override
    public String takeVerificationLearning(String userId, String requestId) {
        if (userId == null || userId.isBlank() || requestId == null) {
            return null;
        }
        try {
            String key = ZeroTrustRedisKeys.verificationLearning(userId);
            Object record = redisTemplate.opsForHash().get(key, requestId);
            if (record == null || redisTemplate.opsForHash().delete(key, requestId) == 0) {
                return null;
            }
            return record.toString();
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to take a request held for learning after verification: "
                    + "userId={}", userId, e);
            return null;
        }
    }

    @Override
    public void holdStoppedRequest(String userId, String requestSignature) {
        if (userId == null || userId.isBlank() || requestSignature == null) {
            return;
        }
        try {
            redisTemplate.execute(holdStoppedRequestScript, List.of(ZeroTrustRedisKeys.stoppedRequests(userId)),
                    requestSignature);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to keep a request a filter stopped: userId={}", userId, e);
        }
    }

    @Override
    public void verifyStoppedRequests(String userId, String learnedRequestSignature) {
        if (userId == null || userId.isBlank()) {
            return;
        }
        try {
            Object[] leftOut = learnedRequestSignature != null ? new Object[]{learnedRequestSignature} : new Object[0];
            redisTemplate.execute(verifyStoppedRequestsScript, List.of(ZeroTrustRedisKeys.stoppedRequests(userId)),
                    leftOut);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to verify the stopped requests: userId={}", userId, e);
        }
    }

    @Override
    public boolean takeVerifiedStoppedRequest(String userId, String requestSignature) {
        if (userId == null || userId.isBlank() || requestSignature == null) {
            return false;
        }
        try {
            Long taken = redisTemplate.execute(TAKE_VERIFIED_STOPPED_REQUEST_SCRIPT,
                    List.of(ZeroTrustRedisKeys.stoppedRequests(userId)), requestSignature);
            return taken != null && taken == 1L;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to take a verified stopped request: userId={}", userId, e);
            return false;
        }
    }

    @Override
    public void recordVerificationOutcome(String eventId, String outcome) {
        if (eventId == null || eventId.isBlank() || outcome == null) {
            return;
        }
        try {
            redisTemplate.opsForValue().set(ZeroTrustRedisKeys.verificationOutcome(eventId), outcome,
                    VERIFICATION_OUTCOME_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to keep the outcome of a verification: eventId={}", eventId, e);
        }
    }

    @Override
    public String verificationOutcome(String eventId) {
        if (eventId == null || eventId.isBlank()) {
            return null;
        }
        try {
            Object outcome = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.verificationOutcome(eventId));
            return outcome != null ? outcome.toString() : null;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to read the outcome of a verification: eventId={}", eventId, e);
            return null;
        }
    }

    @Override
    public void recordAccountDeletion(String userId, Instant deletedAt, Duration retention) {
        if (userId == null || userId.isBlank() || deletedAt == null || retention == null) {
            return;
        }
        // Not caught: the purge reports a deletion it could not mark.
        redisTemplate.opsForValue().set(ZeroTrustRedisKeys.accountDeletion(userId),
                Long.toString(deletedAt.toEpochMilli()), retention);
    }

    @Override
    public Instant accountDeletedAt(String userId) {
        if (userId == null || userId.isBlank()) {
            return null;
        }
        try {
            Object deletedAt = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.accountDeletion(userId));
            return deletedAt != null ? Instant.ofEpochMilli(Long.parseLong(deletedAt.toString())) : null;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to read an account deletion: userId={}", userId, e);
            return null;
        }
    }

    @Override
    public void holdPromotionLearning(String userId, String requestId, String record) {
        if (userId == null || userId.isBlank() || requestId == null || record == null) {
            return;
        }
        try {
            String key = ZeroTrustRedisKeys.promotionLearning(userId);
            redisTemplate.opsForHash().put(key, requestId, record);
            redisTemplate.expire(key, PROMOTION_LEARNING_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to hold a request for promotion: userId={}", userId, e);
        }
    }

    @Override
    public Map<String, String> promotionLearning(String userId) {
        if (userId == null || userId.isBlank()) {
            return Map.of();
        }
        try {
            Map<String, String> held = new LinkedHashMap<>();
            redisTemplate.opsForHash().entries(ZeroTrustRedisKeys.promotionLearning(userId))
                    .forEach((requestId, record) -> held.put(requestId.toString(), record.toString()));
            return held;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to read the requests held for promotion: userId={}",
                    userId, e);
            return Map.of();
        }
    }

    @Override
    public void removePromotionLearning(String userId, Collection<String> requestIds) {
        if (userId == null || userId.isBlank() || requestIds == null || requestIds.isEmpty()) {
            return;
        }
        try {
            redisTemplate.opsForHash().delete(ZeroTrustRedisKeys.promotionLearning(userId), requestIds.toArray());
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to remove promoted requests: userId={}", userId, e);
        }
    }

    @Override
    public void setLearningQuarantined(String scope, boolean quarantined) {
        if (scope == null || scope.isBlank()) {
            return;
        }
        if (quarantined) {
            redisTemplate.opsForSet().add(learningQuarantineKey(), scope);
        } else {
            redisTemplate.opsForSet().remove(learningQuarantineKey(), scope);
        }
    }

    @Override
    public boolean learningQuarantined(String scope) {
        if (scope == null || scope.isBlank()) {
            return false;
        }
        return Boolean.TRUE.equals(redisTemplate.opsForSet().isMember(learningQuarantineKey(), scope));
    }

    @Override
    public Set<String> learningQuarantineScopes() {
        Set<Object> scopes = redisTemplate.opsForSet().members(learningQuarantineKey());
        if (scopes == null) {
            return Set.of();
        }
        return scopes.stream().filter(Objects::nonNull).map(String::valueOf).collect(Collectors.toUnmodifiableSet());
    }

    /**
     * A quarantine has no expiry, so the one kept under the key an application had before it was given a name is added to
     * the application's own, once (see {@link #CARRY_OVER_QUARANTINE_SCRIPT}). An application without a name has no
     * earlier key. A failure reaches the caller: a quarantine not carried is a learning read that an operator stopped.
     */
    @Override
    public int carryOverLearningQuarantine() {
        if (!ApplicationNamespace.isNamed()) {
            return 0;
        }
        Long added = redisTemplate.execute(CARRY_OVER_QUARANTINE_SCRIPT, List.of(
                ApplicationNamespace.withoutName(LEARNING_QUARANTINE_NAME), learningQuarantineKey(),
                learningQuarantineCarriedKey()));
        return added != null ? added.intValue() : 0;
    }

    private static String learningQuarantineCarriedKey() {
        return ApplicationNamespace.key(LEARNING_QUARANTINE_NAME + ":carried");
    }

    @Override
    public int deleteAgentLearning(String agentId) {
        if (agentId == null || agentId.isBlank()) {
            return 0;
        }
        List<String> keys = scanKeys(ZeroTrustRedisKeys.userWorkProfileObservations(
                "*" + LearningSubject.AGENT_KEY + ZeroTrustRedisKeys.globLiteral(agentId)));
        if (!keys.isEmpty()) {
            redisTemplate.delete(keys);
        }
        return keys.size();
    }

    @Override
    public void deleteUserData(String userId) {
        if (userId == null || userId.isBlank()) {
            return;
        }
        // What is learned and verified is kept under the user's key, the rest under the name as it came.
        String userKey = ZeroTrustUserKey.person(userId);
        List<String> keys = new ArrayList<>(List.of(
                ZeroTrustRedisKeys.verificationLearning(userId),
                ZeroTrustRedisKeys.promotionLearning(userKey),
                ZeroTrustRedisKeys.stoppedRequests(userId),
                ZeroTrustRedisKeys.userLastRequestTime(userId),
                ZeroTrustRedisKeys.userPreviousPath(userId),
                ZeroTrustRedisKeys.authenticationMfaVerified(userKey),
                ZeroTrustRedisKeys.authenticationChallengeVerified(userKey),
                ZeroTrustRedisKeys.userSessions(userId),
                // The session ids Zero Trust tracks for the user, which used to share the list above.
                ZeroTrustRedisKeys.userSessionDeadlines(userId),
                ZeroTrustRedisKeys.userUntimedSessions(userId),
                ZeroTrustRedisKeys.userWorkProfileObservations(userKey),
                ZeroTrustRedisKeys.userPermissionChangeObservations(userKey),
                ZeroTrustRedisKeys.userAuthorizationScopeState(userKey)));
        String anyTenantScope = "*::" + ZeroTrustRedisKeys.globLiteral(userKey);
        keys.addAll(usersKeysOfTenants(ZeroTrustRedisKeys.userWorkProfileObservations(anyTenantScope), userKey));
        keys.addAll(usersKeysOfTenants(ZeroTrustRedisKeys.userPermissionChangeObservations(anyTenantScope), userKey));
        keys.addAll(usersKeysOfTenants(ZeroTrustRedisKeys.userAuthorizationScopeState(anyTenantScope), userKey));
        // The user's held requests are kept within each tenant.
        keys.addAll(usersKeysOfTenants(ZeroTrustRedisKeys.promotionLearning(anyTenantScope), userKey));
        // What the agents acting for the user learned, under their learning keys in every tenant.
        String agentKeys = ZeroTrustRedisKeys.globLiteral(userKey) + LearningSubject.AGENT_KEY + "*";
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userWorkProfileObservations(agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userWorkProfileObservations("*::" + agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.promotionLearning(agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.promotionLearning("*::" + agentKeys)));
        // And the authorization state the agents' requests are compared with.
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userPermissionChangeObservations(agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userPermissionChangeObservations("*::" + agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userAuthorizationScopeState(agentKeys)));
        keys.addAll(scanKeys(ZeroTrustRedisKeys.userAuthorizationScopeState("*::" + agentKeys)));
        redisTemplate.delete(keys);
        redisTemplate.execute(FORGET_LOGIN_FAILURES_SCRIPT,
                List.of(loginFailureKey(userKey), ZeroTrustRedisKeys.authenticationLoginFailureKeys()));
    }

    /** The user's keys in every tenant: an agent that bears the user's name ends the same way and is left alone. */
    private List<String> usersKeysOfTenants(String pattern, String userKey) {
        String agentOfThatName = LearningSubject.AGENT_KEY + userKey;
        return scanKeys(pattern).stream().filter(key -> !key.endsWith(agentOfThatName)).toList();
    }

    private List<String> scanKeys(String pattern) {
        List<String> keys = new ArrayList<>();
        try (Cursor<String> cursor = redisTemplate.scan(ScanOptions.scanOptions().match(pattern).count(500).build())) {
            cursor.forEachRemaining(keys::add);
        }
        return keys;
    }

    /** A failure reaches the caller: a version that cannot be read says nothing about the session. */
    @Override
    public long authoritiesVersion() {
        Object version = redisTemplate.opsForValue().get(ZeroTrustRedisKeys.authoritiesVersion());
        return version != null ? Long.parseLong(version.toString()) : 0L;
    }

    @Override
    public void advanceAuthoritiesVersion() {
        redisTemplate.opsForValue().increment(ZeroTrustRedisKeys.authoritiesVersion());
    }

    @Override
    public void trackUserSession(String userId, String sessionId) {
        try {
            String key = ZeroTrustRedisKeys.userSessions(userId);
            redisTemplate.opsForSet().add(key, sessionId);
            redisTemplate.expire(key, USER_SESSIONS_TTL);
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to track user session: userId={}", userId, e);
        }
    }

    @Override
    public Set<String> getUserSessions(String userId) {
        try {
            Set<Object> members = redisTemplate.opsForSet().members(ZeroTrustRedisKeys.userSessions(userId));
            Set<String> sessions = new TreeSet<>();
            if (members != null) {
                for (Object member : members) {
                    if (member != null) {
                        sessions.add(member.toString());
                    }
                }
            }
            return sessions;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to read user sessions: userId={}", userId, e);
            return null;
        }
    }

    private void pushBoundedList(String key, Object value, Duration ttl, int maxSize) {
        redisTemplate.execute(
                PUSH_BOUNDED_LIST_SCRIPT,
                List.of(key),
                value,
                Integer.toString(maxSize),
                Long.toString(ttl.toMillis()));
    }

    /**
     * How many work profile and role scope observations each scope keeps, at least one;
     * {@link #DEFAULT_OBSERVATION_CAPACITY} unless set.
     */
    public void setObservationCapacity(int capacity) {
        this.observationCapacity = Math.max(1, capacity);
    }

    @Override
    public int observationCapacity() {
        return observationCapacity;
    }

    /**
     * Sets how long login failures stay countable: the longest window any reader queries, at least five minutes. Older
     * failures are trimmed when a new one arrives, and the key outlives the window by a margin.
     */
    /** A verified stopped request is sent again under the ALLOW the step-up writes, so it lasts as long. */
    public void setAllowValidity(Duration allowValidity) {
        this.verifyStoppedRequestsScript = verifyStoppedRequestsScript(ZeroTrustAction.allowValidity(allowValidity));
    }

    /** A stopped request waits as long as the CHALLENGE that stopped it lasts. */
    public void setChallengeValidity(Duration challengeValidity) {
        Duration ttl = ZeroTrustActionPrecedence.validity(challengeValidity, ZeroTrustAction.CHALLENGE.getDefaultTtl());
        this.stoppedRequestTtl = ttl;
        this.holdStoppedRequestScript = holdStoppedRequestScript(ttl);
    }

    public Duration stoppedRequestTtl() {
        return stoppedRequestTtl;
    }

    public void setLoginFailureRetention(Duration retention) {
        if (retention != null && retention.compareTo(LOGIN_FAILURE_MINIMUM_RETENTION) > 0) {
            loginFailureRetention = retention;
        }
    }

    @Override
    public Integer findRecentLoginFailures(String userId, long windowStartMs, long currentTimeMs) {
        if (!hasText(userId)) {
            return null;
        }
        try {
            String key = loginFailureKey(userId);
            Long count = redisTemplate.opsForZSet().count(key, windowStartMs, currentTimeMs);
            if (count == null) {
                return null;
            }
            boolean lost = count == 0
                    && Boolean.TRUE.equals(redisTemplate.hasKey(ZeroTrustRedisKeys.authenticationLoginFailuresLost()))
                    && !Boolean.TRUE.equals(redisTemplate.hasKey(key));
            return lost ? null : count.intValue();
        } catch (Exception e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to count login failures: userId={}", userId, e);
            }
            return null;
        }
    }

    private static String loginFailureKey(String userId) {
        return ZeroTrustRedisKeys.authenticationLoginFailuresByUser(LoginFailureRecording.subject(userId));
    }

    private void recordLoginFailureCounter(String key, long currentTimeMs) {
        try {
            Duration retention = loginFailureRetention;
            long now = System.currentTimeMillis();
            Long lost = redisTemplate.execute(RECORD_LOGIN_FAILURE_SCRIPT,
                    List.of(key, ZeroTrustRedisKeys.authenticationLoginFailureKeys(),
                            ZeroTrustRedisKeys.authenticationLoginFailuresLost()),
                    Long.toString(currentTimeMs),
                    currentTimeMs + ":" + authenticationEventSequence.incrementAndGet(),
                    Long.toString(retention.toMillis()),
                    Long.toString(retention.plus(LOGIN_FAILURE_EXPIRY_MARGIN).toMillis()),
                    Long.toString(now));
            if (lost != null && lost == 1L) {
                LoginFailureRecording.reportLoss(now, retention);
            }
        } catch (Exception e) {
            if (!StoreFailures.isReportedOutage(e)) {
                log.error("[SecurityContextDataStore] Failed to record login failure: key={}", key, e);
            }
        }
    }

    private int countLoginFailures(String key, long windowStartMs, long currentTimeMs) {
        try {
            Long count = redisTemplate.opsForZSet().count(key, windowStartMs, currentTimeMs);
            return count != null ? count.intValue() : 0;
        } catch (Exception e) {
            log.error("[SecurityContextDataStore] Failed to count login failures: key={}", key, e);
            return 0;
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.trim().isEmpty();
    }

    /** A session narrative list whole (at most {@link #MAX_SESSION_ACTIONS} entries), to be read in request order. */
    private List<Object> readWholeList(String key) {
        List<Object> values = redisTemplate.opsForList().range(key, 0, -1);
        return values == null ? List.of() : values;
    }

    private List<String> readStringList(String key, int count) {
        List<Object> values = redisTemplate.opsForList().range(key, -count, -1);
        if (values == null || values.isEmpty()) {
            return Collections.emptyList();
        }
        List<String> results = new ArrayList<>(values.size());
        for (Object value : values) {
            if (value != null) {
                results.add(value.toString());
            }
        }
        return results;
    }

    private Long readLongValueAndTouch(String key, Duration ttl) {
        Object value = redisTemplate.opsForValue().get(key);
        if (value == null) {
            return null;
        }
        redisTemplate.expire(key, ttl);
        return Long.parseLong(value.toString());
    }

    private String readStringValueAndTouch(String key, Duration ttl) {
        Object value = redisTemplate.opsForValue().get(key);
        if (value == null) {
            return null;
        }
        redisTemplate.expire(key, ttl);
        return value.toString();
    }

    private String composeWorkProfileScopeKey(String tenantId, String userId) {
        return composeTenantScopedKey(tenantId, userId);
    }

    private String composeTenantScopedKey(String tenantId, String key) {
        if (tenantId == null || tenantId.isBlank()) {
            return key;
        }
        return tenantId + "::" + key;
    }
}
