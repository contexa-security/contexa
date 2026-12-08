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

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.store.ExpiringKeySpace;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;

import java.time.Clock;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * How many decisions of a new context one person may ask the model for in a short window: a call from another session,
 * address or browser than the person's decision was reached for. It asks the model before its answer counts (a call from
 * a changed context waits for its verdict), so without a limit whoever holds a password or a session buys a model call
 * with every new browser string. A person changes context a few times an hour; one whose context keeps changing within
 * a minute is the signal itself. Past the limit the model is not asked: the caller answers the call with a CHALLENGE for
 * itself alone. Nothing past the limit is let through for want of a decision.
 * <p>
 * The window slides and counts only the decisions it gave; a refusal takes no place in it. Standalone deployments keep
 * the count in memory; distributed deployments share the count and report cooldown across nodes via
 * {@link NewContextDecisionLimitStore} (Redis). Reaching the limit is logged and audited once a minute for the person.
 */
@Slf4j
public class NewContextDecisionLimit {

    /** What asks for the decision. */
    public enum Kind {
        /** A person's call from another session, address or browser than the decision on record. */
        CHANGED_CONTEXT
    }

    static final Duration DEFAULT_WINDOW = Duration.ofMinutes(1);
    static final Duration REPORT_INTERVAL = Duration.ofMinutes(1);
    /** The people counted at once; past it those whose window ends first are forgotten first. */
    static final int PEOPLE_KEPT = 100_000;

    private final int decisions;
    private final Duration window;
    private final CentralAuditFacade audit;
    private final Clock clock;
    private final NewContextDecisionLimitStore store;

    public NewContextDecisionLimit(@Nullable SecurityZeroTrustProperties.NewContextLimit settings,
                                   @Nullable CentralAuditFacade audit, @Nullable Clock clock) {
        this(settings, audit, clock, null);
    }

    public NewContextDecisionLimit(@Nullable SecurityZeroTrustProperties.NewContextLimit settings,
                                   @Nullable CentralAuditFacade audit, @Nullable Clock clock,
                                   @Nullable NewContextDecisionLimitStore store) {
        SecurityZeroTrustProperties.NewContextLimit given = settings != null
                ? settings : new SecurityZeroTrustProperties.NewContextLimit();
        Clock time = clock != null ? clock : Clock.systemUTC();
        this.clock = time;
        this.decisions = given.getDecisions();
        this.window = windowOf(given.getWindow());
        this.audit = audit;
        this.store = store != null ? store : inMemoryStore(time, this.window);
    }

    static NewContextDecisionLimitStore inMemoryStore(@Nullable Clock clock, Duration defaultWindow) {
        Clock time = clock != null ? clock : Clock.systemUTC();
        return new InMemoryStore(time, defaultWindow);
    }

    private static final class InMemoryStore implements NewContextDecisionLimitStore {

        /** The times of the decisions each person took in the window, oldest first. */
        private final ExpiringKeySpace<long[]> taken;
        private final ExpiringKeySpace<Long> reported;

        private InMemoryStore(Clock clock, Duration defaultWindow) {
            this.taken = ExpiringKeySpace.<long[]>builder(clock).ttl(defaultWindow).bound(PEOPLE_KEPT).build();
            this.reported = ExpiringKeySpace.<Long>builder(clock).ttl(REPORT_INTERVAL).bound(PEOPLE_KEPT).build();
        }

        @Override
        public boolean tryTake(String key, int maxDecisions, long windowMs, long nowMs) {
            Boolean granted = taken.atomically(key, slot -> {
                long since = nowMs - windowMs;
                long[] held = slot.value() != null ? slot.value() : new long[0];
                long[] inWindow = Arrays.stream(held).filter(at -> at > since).toArray();
                if (inWindow.length >= maxDecisions) {
                    if (inWindow.length != held.length) {
                        slot.setUntil(inWindow, inWindow[inWindow.length - 1] + windowMs);
                    }
                    return Boolean.FALSE;
                }
                long[] next = Arrays.copyOf(inWindow, inWindow.length + 1);
                next[inWindow.length] = nowMs;
                slot.setUntil(next, nowMs + windowMs);
                return Boolean.TRUE;
            });
            return Boolean.TRUE.equals(granted);
        }

        @Override
        public boolean markReported(String key, long intervalMs, long nowMs) {
            Boolean claimed = reported.atomically(key, slot -> {
                Long prev = slot.value();
                if (prev != null && prev + intervalMs > nowMs) {
                    return Boolean.FALSE;
                }
                slot.setUntil(nowMs, nowMs + intervalMs);
                return Boolean.TRUE;
            });
            return Boolean.TRUE.equals(claimed);
        }
    }

    private static Duration windowOf(@Nullable Duration configured) {
        if (configured != null && !configured.isZero() && !configured.isNegative()) {
            return configured;
        }
        log.error("[ZeroTrust] contexa.security.zerotrust.analysis.new-context-limit.window {} is not a positive time, "
                + "{} is used", configured, DEFAULT_WINDOW);
        return DEFAULT_WINDOW;
    }

    /** Whether a limit is set: decisions of 0 or less set none. */
    public boolean limits() {
        return decisions > 0;
    }

    /**
     * Takes one of the person's decisions of a new context: true when the window had one left, false, reported once a
     * minute for the person, when it had none.
     *
     * @param key the key the person's decisions are stored under
     */
    public boolean take(String key, Kind kind) {
        if (!limits() || key == null || key.isBlank()) {
            return true;
        }
        long nowMs = clock.millis();
        if (store.tryTake(key, decisions, window.toMillis(), nowMs)) {
            return true;
        }
        reportOnceAMinute(key, kind, nowMs);
        return false;
    }

    private void reportOnceAMinute(String key, Kind kind, long nowMs) {
        if (!store.markReported(key, REPORT_INTERVAL.toMillis(), nowMs)) {
            return;
        }
        String what = "a call from a changed context is refused with a CHALLENGE of its own";
        log.warn("[ZeroTrust] {} passed {} decisions of a new context in {}s: {}; the model is not asked until the "
                + "window has room (reported once a minute)", key, decisions, window.toSeconds(), what);
        if (audit == null) {
            return;
        }
        try {
            Map<String, Object> details = new LinkedHashMap<>();
            details.put("kind", kind.name());
            details.put("decisions", decisions);
            details.put("windowSeconds", window.toSeconds());
            audit.recordAsync(AuditRecord.builder()
                    .eventCategory(AuditEventCategory.DECISION_LIMIT_REACHED)
                    .principalName(key)
                    .resourceIdentifier(key)
                    .eventSource("CORE")
                    .action(AuditEventCategory.DECISION_LIMIT_REACHED.name())
                    .decision("CHALLENGE")
                    .outcome("MODEL_NOT_ASKED")
                    .reason("Passed " + decisions + " decisions of a new context in " + window.toSeconds()
                            + " seconds: " + what)
                    .details(details)
                    .build());
        } catch (RuntimeException e) {
            log.error("[ZeroTrust] The decision limit could not be audited: key={}", key, e);
        }
    }
}
