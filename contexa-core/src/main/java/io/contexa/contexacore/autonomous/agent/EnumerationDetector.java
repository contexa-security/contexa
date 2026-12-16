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
import org.springframework.lang.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;

/**
 * Deterministic, bounded-memory detector for sequential IDOR / object enumeration bursts (OWASP ASI02, API1) without
 * invoking an LLM. Flags a subject when within a window it probes many distinct resource identifiers (especially with
 * a high 403/404 ratio or monotonically stepping numeric IDs).
 */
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

    private final Settings settings;
    private final Clock clock;
    private final long windowMs;
    private final Map<String, SubjectWindow> windows;

    public EnumerationDetector(@Nullable Settings settings) {
        this(settings, null);
    }

    public EnumerationDetector(@Nullable Settings settings, @Nullable Clock clock) {
        this.settings = settings != null ? settings : Settings.defaults();
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.windowMs = this.settings.window() != null && this.settings.window().toMillis() >= 1000L
                ? this.settings.window().toMillis() : Duration.ofMinutes(1).toMillis();
        Cache<String, SubjectWindow> cache = ContexaCaffeine.newBuilder()
                .maximumSize(Math.max(1_000, this.settings.maxTrackedSubjects()))
                .build();
        this.windows = cache.asMap();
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
            double ratio = win.totalRequests > 0 ? (double) win.deniedOrNotFound / win.totalRequests : 0.0;
            boolean highVolumeWithDenials = win.distinctIds.size() >= settings.distinctIdThreshold()
                    && (settings.minNotFoundOrDeniedRatio() <= 0.0 || ratio >= settings.minNotFoundOrDeniedRatio());
            boolean sequentialBurst = settings.minSequentialSteps() > 0
                    && win.sequentialStreak >= settings.minSequentialSteps();
            if (sequentialBurst || highVolumeWithDenials) {
                String reason = sequentialBurst ? "SEQUENTIAL_ID_ENUMERATION" : "DISTINCT_RESOURCE_BURST";
                out[0] = new Assessment(true, win.distinctIds.size(), win.totalRequests, win.deniedOrNotFound,
                        win.sequentialStreak, reason);
            } else {
                out[0] = new Assessment(false, win.distinctIds.size(), win.totalRequests, win.deniedOrNotFound,
                        win.sequentialStreak, null);
            }
            return win;
        });
        return out[0];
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
