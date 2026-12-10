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
package io.contexa.contexacore.autonomous.utils;

import io.contexa.contexacommon.store.ContexaStores;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.SmartLifecycle;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.util.StringUtils;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Bootstraps and aligns the cluster-shared HMAC key for {@link RequestFactRedaction#queryReference(String)} across
 * distributed nodes via Redis {@code SETNX}, and re-synchronizes after Redis restarts/flushes so newly started or
 * recovering nodes converge on the exact same cluster key.
 */
@Slf4j
public class RedisQueryReferenceKeySynchronizer implements SmartLifecycle {

    private static final int KEY_BYTES = 32;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Duration DEFAULT_RESYNC_INTERVAL = Duration.ofSeconds(60);
    private static final String THREAD = "contexa-qref-key-sync";

    private final StringRedisTemplate redisTemplate;
    private final Duration resyncInterval;
    private volatile ContexaStores stores;
    private volatile boolean running;
    private volatile ScheduledThreadPoolExecutor executor;
    private volatile byte[] lastSyncedKey;

    public RedisQueryReferenceKeySynchronizer(StringRedisTemplate redisTemplate) {
        this(redisTemplate, DEFAULT_RESYNC_INTERVAL);
    }

    RedisQueryReferenceKeySynchronizer(StringRedisTemplate redisTemplate, Duration resyncInterval) {
        this.redisTemplate = Objects.requireNonNull(redisTemplate, "redisTemplate");
        this.resyncInterval = resyncInterval != null && !resyncInterval.isNegative() && !resyncInterval.isZero()
                ? resyncInterval : DEFAULT_RESYNC_INTERVAL;
    }

    /** Hooks Redis recovery notifications so a flushed or restarted Redis immediately re-converges the shared key. */
    public void setContexaStores(ContexaStores stores) {
        this.stores = stores;
        if (stores != null) {
            stores.redis().whenBack(this::redisAnswersAgain);
        }
    }

    /**
     * Synchronizes the shared query-reference key once unless an explicit property secret is already configured.
     *
     * @return {@code true} if a shared key is now active (explicitly configured or synchronized from Redis)
     */
    public boolean synchronize() {
        if (RequestFactRedaction.isQueryReferenceKeyConfigured()) {
            return true;
        }
        return alignWithRedis(false);
    }

    /**
     * Re-verifies the cluster key in Redis after an outage, flush, or periodic check. Explicit property secrets always
     * take precedence and are never overwritten. When Redis lost the key (flush/restart), the node re-seeds its last
     * synchronized key via {@code SETNX} and binds whichever key won in Redis so every node converges identically.
     *
     * @return {@code true} if a shared key is active and aligned with Redis
     */
    public boolean resynchronize() {
        if (RequestFactRedaction.isQueryReferenceKeyExplicitlyConfigured()) {
            return true;
        }
        if (RequestFactRedaction.isQueryReferenceKeyConfigured() && lastSyncedKey == null) {
            // Key was configured externally (outside this synchronizer), e.g., via property or explicit API call.
            return true;
        }
        return alignWithRedis(true);
    }

    private boolean alignWithRedis(boolean reseedExisting) {
        String redisKey = ZeroTrustRedisKeys.queryReferenceKey();
        try {
            String existingHex = redisTemplate.opsForValue().get(redisKey);
            if (!StringUtils.hasText(existingHex)) {
                byte[] candidate = (reseedExisting && lastSyncedKey != null)
                        ? lastSyncedKey.clone()
                        : randomKeyBytes();
                String candidateHex = HexFormat.of().formatHex(candidate);
                redisTemplate.opsForValue().setIfAbsent(redisKey, candidateHex);
                existingHex = redisTemplate.opsForValue().get(redisKey);
            }
            if (!StringUtils.hasText(existingHex)) {
                log.warn("[Contexa] Shared query-reference key at {} was empty; falling back to per-process key", redisKey);
                return false;
            }
            byte[] sharedKey = HexFormat.of().parseHex(existingHex.trim());
            if (sharedKey.length < 16) {
                log.warn("[Contexa] Shared query-reference key at {} was shorter than 16 bytes; falling back to per-process key", redisKey);
                return false;
            }
            boolean changed = lastSyncedKey == null || !Arrays.equals(lastSyncedKey, sharedKey);
            if (changed) {
                RequestFactRedaction.configureQueryReferenceKey(sharedKey);
                lastSyncedKey = sharedKey.clone();
                log.info("[Contexa] Synchronized cluster-shared query-reference HMAC key from {}", redisKey);
            }
            return true;
        } catch (RuntimeException e) {
            log.warn("[Contexa] Could not synchronize shared query-reference key from {}: {}; keeping current key",
                    redisKey, e.getMessage());
            return false;
        }
    }

    private static byte[] randomKeyBytes() {
        byte[] candidate = new byte[KEY_BYTES];
        RANDOM.nextBytes(candidate);
        return candidate;
    }

    private void redisAnswersAgain() {
        ScheduledThreadPoolExecutor own = executor;
        if (own != null && running) {
            try {
                own.execute(this::resynchronizeSafely);
                return;
            } catch (RejectedExecutionException ignored) {
                return;
            }
        }
        resynchronizeSafely();
    }

    private void resynchronizeSafely() {
        ContexaStores known = stores;
        if (known != null && known.redis().isDown()) {
            return;
        }
        try {
            resynchronize();
        } catch (RuntimeException e) {
            log.debug("[Contexa] Periodic query-reference key resync skipped: {}", e.getMessage());
        }
    }

    @Override
    public void start() {
        if (running) {
            return;
        }
        running = true;
        ScheduledThreadPoolExecutor own = new ScheduledThreadPoolExecutor(1, task -> {
            Thread thread = new Thread(task, THREAD);
            thread.setDaemon(true);
            return thread;
        });
        own.setRemoveOnCancelPolicy(true);
        executor = own;
        long intervalMs = resyncInterval.toMillis();
        own.scheduleWithFixedDelay(this::resynchronizeSafely, intervalMs, intervalMs, TimeUnit.MILLISECONDS);
    }

    @Override
    public void stop() {
        running = false;
        ScheduledThreadPoolExecutor own = executor;
        if (own != null) {
            own.shutdownNow();
        }
    }

    @Override
    public boolean isRunning() {
        return running;
    }
}
