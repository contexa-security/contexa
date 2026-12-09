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
package io.contexa.contexacore.autonomous.event.listener;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.event.SecurityEventCollector;
import io.contexa.contexacore.autonomous.event.SecurityEventListener;
import lombok.extern.slf4j.Slf4j;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory implementation of SecurityEventCollector for standalone mode.
 * Receives events directly from InMemorySecurityEventPublisher without Kafka.
 */
@Slf4j
public class InMemorySecurityEventCollector implements SecurityEventCollector {

    private static final int MAX_CACHE_SIZE = 10_000;
    private static final int EVICTION_BATCH = 1_000;

    private final List<SecurityEventListener> listeners = new CopyOnWriteArrayList<>();
    /**
     * The recent events by id, with when they happened: only their number is read. The events themselves are not
     * kept, since an analysed event holds its whole context.
     */
    private final Map<String, Instant> eventCache = new ConcurrentHashMap<>();
    private final AtomicLong eventCount = new AtomicLong(0);
    private final AtomicLong errorCount = new AtomicLong(0);
    private final AtomicBoolean evicting = new AtomicBoolean(false);

    @Override
    public void registerListener(SecurityEventListener listener) {
        if (listener != null && !listeners.contains(listener)) {
            listeners.add(listener);
        }
    }

    @Override
    public void unregisterListener(SecurityEventListener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    @Override
    public Map<String, Object> getStatistics() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("total_events", eventCount.get());
        stats.put("error_count", errorCount.get());
        stats.put("cache_size", eventCache.size());
        stats.put("listener_count", listeners.size());
        return stats;
    }

    /**
     * Dispatches a security event to all registered listeners.
     * Called by InMemorySecurityEventPublisher.
     */
    public void dispatchEvent(SecurityEvent event) {
        if (event == null) {
            return;
        }

        event.addMetadata("ingestAt", System.currentTimeMillis());
        eventCount.incrementAndGet();

        if (event.getEventId() != null) {
            if (eventCache.size() >= MAX_CACHE_SIZE) {
                evictOldEntries();
            }
            eventCache.put(event.getEventId(), event.getTimestamp() != null ? event.getTimestamp() : Instant.EPOCH);
        }

        RuntimeException listenerFailure = null;
        for (SecurityEventListener listener : listeners) {
            try {
                if (listener.isActive()) {
                    listener.onSecurityEvent(event);
                }
            } catch (Exception e) {
                errorCount.incrementAndGet();
                log.error("Failed to dispatch event to listener: {}", listener.getListenerName(), e);
                if (listenerFailure == null) {
                    listenerFailure = new IllegalStateException(
                            "Listener dispatch failed for event " + event.getEventId(), e);
                }
            }
        }

        if (listenerFailure != null) {
            throw listenerFailure;
        }
    }

    private void evictOldEntries() {
        if (!evicting.compareAndSet(false, true)) {
            return;
        }
        try {
            eventCache.entrySet().stream()
                    .sorted(Map.Entry.comparingByValue())
                    .limit(EVICTION_BATCH)
                    .map(Map.Entry::getKey)
                    .toList()
                    .forEach(eventCache::remove);
        } finally {
            evicting.set(false);
        }
    }
}
