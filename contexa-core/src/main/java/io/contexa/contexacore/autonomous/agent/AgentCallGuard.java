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

import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;

import com.github.benmanes.caffeine.cache.Cache;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * The call limits and the denial alarm of agents (OWASP ASI02, ASI08; MCP rate limiting).
 * Every request of an agent is counted for its delegation (one person's work, the agent's decision key) and for the
 * agent across everyone it acts for, over the last minute. Past a limit the request is slowed down, or the agent is
 * stopped as a BLOCK stops it; within the limits, and for people, nothing changes. An agent whose requests are refused
 * unusually often raises an alarm: audited, and its accountable person told. Standalone deployments keep these counts
 * in memory; distributed deployments share them across nodes via {@link AgentCallGuardStore} (Redis).
 */
@Slf4j
public class AgentCallGuard {

    /** The answer to a request past a limit. */
    public static final String CALL_LIMIT = "AGENT_CALL_LIMIT";

    /** What a request of an agent may do under the limits. */
    public record Admission(boolean admitted, @Nullable String scope, int calls, int limit, long retryAfterSeconds) {

        static final Admission IN_LIMITS = new Admission(true, null, 0, 0, 0);
    }

    static final Duration MINUTE = Duration.ofMinutes(1);
    static final int CAPACITY = 20_000;
    /** How many keys of each count one call looks at for a count whose window has passed. */
    static final int FORGET_STEP = 4;

    private final SecurityZeroTrustProperties.CallLimit limits;
    private final SecurityZeroTrustProperties.DenialAlarm alarm;
    private final AgentNotices notices;
    private final AgentRegistry registry;
    private final CentralAuditFacade audit;
    private final Clock clock;
    private final AgentCallGuardStore store;
    private AgentContainmentService containment;
    private BooleanSupplier enforcing = () -> true;

    public AgentCallGuard(SecurityZeroTrustProperties.CallLimit limits, SecurityZeroTrustProperties.DenialAlarm alarm,
                          @Nullable AgentNotices notices, @Nullable AgentRegistry registry,
                          @Nullable CentralAuditFacade audit, @Nullable Clock clock) {
        this(limits, alarm, notices, registry, audit, clock, null);
    }

    public AgentCallGuard(SecurityZeroTrustProperties.CallLimit limits, SecurityZeroTrustProperties.DenialAlarm alarm,
                          @Nullable AgentNotices notices, @Nullable AgentRegistry registry,
                          @Nullable CentralAuditFacade audit, @Nullable Clock clock,
                          @Nullable AgentCallGuardStore store) {
        this.limits = limits != null ? limits : new SecurityZeroTrustProperties.CallLimit();
        this.alarm = alarm != null ? alarm : new SecurityZeroTrustProperties.DenialAlarm();
        this.notices = notices;
        this.registry = registry;
        this.audit = audit;
        this.clock = clock != null ? clock : Clock.systemUTC();
        this.store = store != null ? store : inMemoryStore(this.alarm.getWindow());
    }

    static AgentCallGuardStore inMemoryStore(Duration alarmWindow) {
        return new InMemoryStore(alarmWindow);
    }

    /**
     * Whether limits are enforced; in the report-only mode (SHADOW) a passed limit is recorded as
     * {@code OBSERVED} and the request goes on.
     */
    public void setEnforcing(BooleanSupplier enforcing) {
        this.enforcing = enforcing != null ? enforcing : () -> true;
    }

    /** What stops an agent past its limit when the limit stops ({@code on-exceed: STOP}). */
    public void setContainment(@Nullable AgentContainmentService containment) {
        this.containment = containment;
    }

    /**
     * Counts the agent's request and answers whether it is within the limits.
     *
     * @param clientId the agent's client as the request's credential names it, or null
     */
    public Admission admit(ZeroTrustSubject subject, @Nullable String clientId) {
        if (!limits.isEnabled() || subject == null || subject.agentId() == null) {
            return Admission.IN_LIMITS;
        }
        Instant now = clock.instant();
        AgentCallGuardStore.CallCount delegation = store.recordCall("delegation:" + subject.storageKey(),
                limits.getPerDelegationPerMinute(), now);
        Admission admission;
        if (delegation.count() > limits.getPerDelegationPerMinute()) {
            admission = new Admission(false, "DELEGATION", delegation.count(), limits.getPerDelegationPerMinute(),
                    Math.max(1, delegation.retryAfterSeconds()));
        } else {
            AgentCallGuardStore.CallCount agent = store.recordCall("agent:" + subject.agentId(),
                    limits.getPerAgentPerMinute(), now);
            if (agent.count() > limits.getPerAgentPerMinute()) {
                admission = new Admission(false, "AGENT", agent.count(), limits.getPerAgentPerMinute(),
                        Math.max(1, agent.retryAfterSeconds()));
            } else if (subject.delegatedAgent() && limits.getPerDelegatorPerMinute() > 0
                    && StringUtils.hasText(subject.userId())) {
                AgentCallGuardStore.CallCount delegator = store.recordCall("delegator:" + subject.userId(),
                        limits.getPerDelegatorPerMinute(), now);
                if (delegator.count() > limits.getPerDelegatorPerMinute()) {
                    admission = new Admission(false, "DELEGATOR", delegator.count(), limits.getPerDelegatorPerMinute(),
                            Math.max(1, delegator.retryAfterSeconds()));
                } else {
                    return new Admission(true, null, delegation.count(), limits.getPerDelegationPerMinute(), 0);
                }
            } else {
                return new Admission(true, null, delegation.count(), limits.getPerDelegationPerMinute(), 0);
            }
        }
        boolean enforced = enforcing.getAsBoolean();
        exceeded(subject, clientId, admission, now, enforced);
        return enforced ? admission
                : new Admission(true, admission.scope(), admission.calls(), admission.limit(), 0);
    }

    /** How many requests the subject's delegation made in the last minute, which a policy condition reads. */
    public int recentCalls(ZeroTrustSubject subject) {
        if (subject == null || subject.agentId() == null) {
            return 0;
        }
        return store.recentCalls("delegation:" + subject.storageKey(), clock.instant());
    }

    /** The answer the agent's request got: a refusal counts toward the denial alarm. */
    public void outcome(ZeroTrustSubject subject, boolean denied) {
        if (!alarm.isEnabled() || subject == null || subject.agentId() == null) {
            return;
        }
        Instant now = clock.instant();
        String key = subject.storageKey();
        AgentCallGuardStore.OutcomeCounts counted = store.recordOutcome(key, denied, alarm.getWindow(), now);
        int requests = counted.requests();
        int refused = counted.refused();
        if (requests >= alarm.getMinRequests() && (double) refused / requests >= alarm.getRate()
                && store.reportDue("alarm:" + key, now, alarm.getWindow())) {
            raiseAlarm(subject, requests, refused);
        }
    }

    private void exceeded(ZeroTrustSubject subject, @Nullable String clientId, Admission admission, Instant now,
                          boolean enforced) {
        boolean stop = enforced && limits.getOnExceed() == SecurityZeroTrustProperties.CallLimit.OnExceed.STOP;
        boolean stopDue = stop && containment != null
                && store.reportDue("stop:" + subject.storageKey(), now, MINUTE);
        boolean auditDue = store.reportDue("limit:" + subject.storageKey(), now, MINUTE);
        if (!stopDue && !auditDue) {
            return;
        }
        String why = "The agent made " + admission.calls() + " calls in a minute for its " + admission.scope()
                .toLowerCase(Locale.ROOT) + " (limit " + admission.limit() + ")";
        List<String> steps = List.of();
        if (stopDue) {
            steps = containment.onBlock(subject, clientId, null, why, null);
        }
        if (auditDue) {
            record(AuditEventCategory.AGENT_CALL_LIMIT_EXCEEDED, subject, !enforced ? "OBSERVED"
                            : stop ? "STOPPED" : "THROTTLED", why,
                    Map.of("scope", admission.scope(), "calls", String.valueOf(admission.calls()),
                            "limit", String.valueOf(admission.limit()), "steps", String.join(", ", steps)));
        }
    }

    private void raiseAlarm(ZeroTrustSubject subject, int requests, int refused) {
        String why = refused + " of the agent's " + requests + " requests in " + alarm.getWindow().toMinutes()
                + " minutes were refused";
        log.warn("[AgentCallGuard] Denial rate alarm: agentId={}, subject={}, {}", subject.agentId(),
                subject.storageKey(), why);
        // The person's notice and the audit record of the alarm name each other by it.
        String alarmId = UUID.randomUUID().toString();
        record(AuditEventCategory.AGENT_DENIAL_RATE_ALARM, subject, "ALARM", why,
                Map.of("requests", String.valueOf(requests), "refused", String.valueOf(refused),
                        "minutes", String.valueOf(alarm.getWindow().toMinutes())), alarmId);
        String recipient = accountable(subject);
        if (notices != null && recipient != null) {
            try {
                notices.notify(AgentNotice.DENIAL_RATE_ALARM, subject.tenantId(), recipient, subject.agentId(),
                        subject.delegationId(), "The agent " + subject.agentId() + " is refused unusually often",
                        "Contexa refused " + why.toLowerCase(Locale.ROOT) + ". Check what the agent is doing; "
                                + "report it from your confirmations to stop it.", null, alarmId);
            } catch (RuntimeException e) {
                log.error("Denial rate alarm notice failed: agentId={}", subject.agentId(), e);
            }
        }
    }

    @Nullable
    private String accountable(ZeroTrustSubject subject) {
        if (subject.delegatedAgent()) {
            return subject.userId();
        }
        if (registry == null) {
            return null;
        }
        try {
            return AgentRegistrations.find(registry, subject.tenantId(), subject.agentId())
                    .map(AgentRegistration::sponsorId).filter(StringUtils::hasText).orElse(null);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private void record(AuditEventCategory category, ZeroTrustSubject subject, String outcome, String reason,
                        Map<String, String> details) {
        record(category, subject, outcome, reason, details, null);
    }

    private void record(AuditEventCategory category, ZeroTrustSubject subject, String outcome, String reason,
                        Map<String, String> details, @Nullable String correlationId) {
        if (audit == null) {
            return;
        }
        try {
            audit.recordSync(AuditRecord.builder()
                    .eventCategory(category)
                    .principalName("contexa")
                    .resourceIdentifier(subject.agentId())
                    .eventSource("CORE")
                    .action(category.name())
                    .decision(outcome)
                    .outcome(outcome)
                    .reason(reason)
                    .subjectKind(subject.kind().name())
                    .agentId(subject.agentId())
                    .delegatorId(subject.delegatedAgent() ? subject.userId() : null)
                    .delegationId(subject.delegationId())
                    .tenantId(subject.tenantId())
                    .correlationId(correlationId)
                    .details(new LinkedHashMap<String, Object>(details))
                    .build());
        } catch (RuntimeException e) {
            log.error("Agent call guard audit failed: category={}", category, e);
        }
    }

    int trackedCallKeys() {
        return store instanceof InMemoryStore inMemory ? inMemory.trackedCallKeys() : 0;
    }

    int trackedOutcomeKeys() {
        return store instanceof InMemoryStore inMemory ? inMemory.trackedOutcomeKeys() : 0;
    }

    int trackedReportKeys() {
        return store instanceof InMemoryStore inMemory ? inMemory.trackedReportKeys() : 0;
    }

    private static final class InMemoryStore implements AgentCallGuardStore {

        private record Outcome(Instant at, boolean denied) {
        }

        private final Duration defaultAlarmWindow;
        private final Cache<String, Deque<Instant>> callsCache = ContexaCaffeine.newBuilder()
                .maximumSize(CAPACITY)
                .build();
        private final Cache<String, Deque<Outcome>> outcomesCache = ContexaCaffeine.newBuilder()
                .maximumSize(CAPACITY)
                .build();
        private final Cache<String, Instant> lastReportedCache = ContexaCaffeine.newBuilder()
                .maximumSize(CAPACITY)
                .build();
        private final Map<String, Deque<Instant>> calls = callsCache.asMap();
        private final Map<String, Deque<Outcome>> outcomes = outcomesCache.asMap();
        private final Map<String, Instant> lastReported = lastReportedCache.asMap();
        /** Where the forgetting of idle counts goes on; used by one call at a time. */
        private final ReentrantLock forgetting = new ReentrantLock();
        private Iterator<String> callKeys = Collections.emptyIterator();
        private Iterator<String> outcomeKeys = Collections.emptyIterator();
        private Iterator<String> reportKeys = Collections.emptyIterator();

        private InMemoryStore(Duration defaultAlarmWindow) {
            this.defaultAlarmWindow = defaultAlarmWindow != null ? defaultAlarmWindow : Duration.ofMinutes(5);
        }

        @Override
        public CallCount recordCall(String key, int limit, Instant now) {
            forgetIdle(now, defaultAlarmWindow);
            Instant since = now.minus(MINUTE);
            int[] counted = new int[1];
            long[] retry = new long[1];
            // Matches RedisAgentCallGuardStore: rejected excess calls are not appended to the window.
            calls.compute(key, (ignored, recent) -> {
                Deque<Instant> window = recent != null ? recent : new ArrayDeque<>();
                synchronized (window) {
                    while (!window.isEmpty() && !window.peekFirst().isAfter(since)) {
                        window.pollFirst();
                    }
                    int existing = window.size();
                    if (existing >= limit) {
                        counted[0] = existing + 1;
                        retry[0] = retryAfter(window, limit, now);
                        return window;
                    }
                    window.addLast(now);
                    counted[0] = existing + 1;
                }
                return window;
            });
            return new CallCount(counted[0], retry[0]);
        }

        @Override
        public int recentCalls(String key, Instant now) {
            Deque<Instant> recent = calls.get(key);
            if (recent == null) {
                return 0;
            }
            Instant since = now.minus(MINUTE);
            synchronized (recent) {
                return (int) recent.stream().filter(at -> at.isAfter(since)).count();
            }
        }

        @Override
        public OutcomeCounts recordOutcome(String key, boolean denied, Duration window, Instant now) {
            forgetIdle(now, window);
            int[] counted = new int[2];
            // Counted within the key's entry, so forgetting an idle key cannot drop this outcome.
            outcomes.compute(key, (ignored, recent) -> {
                Deque<Outcome> entries = recent != null ? recent : new ArrayDeque<>();
                synchronized (entries) {
                    entries.addLast(new Outcome(now, denied));
                    Instant since = now.minus(window);
                    while (!entries.isEmpty() && !entries.peekFirst().at().isAfter(since)) {
                        entries.pollFirst();
                    }
                    counted[0] = entries.size();
                    counted[1] = (int) entries.stream().filter(Outcome::denied).count();
                }
                return entries;
            });
            return new OutcomeCounts(counted[0], counted[1]);
        }

        @Override
        public boolean reportDue(String key, Instant now, Duration every) {
            boolean[] due = new boolean[1];
            lastReported.compute(key, (ignored, last) -> {
                if (last == null || !last.plus(every).isAfter(now)) {
                    due[0] = true;
                    return now;
                }
                return last;
            });
            return due[0];
        }

        private static long retryAfter(Deque<Instant> recent, int limit, Instant now) {
            if (limit <= 0) {
                return MINUTE.toSeconds();
            }
            int leaving = Math.max(1, recent.size() - limit + 1);
            Instant last = null;
            Iterator<Instant> oldestFirst = recent.iterator();
            for (int left = 0; left < leaving && oldestFirst.hasNext(); left++) {
                last = oldestFirst.next();
            }
            return last == null ? 1 : Math.max(1, Duration.between(now, last.plus(MINUTE)).toSeconds() + 1);
        }

        int trackedCallKeys() {
            callsCache.cleanUp();
            return calls.size();
        }

        int trackedOutcomeKeys() {
            outcomesCache.cleanUp();
            return outcomes.size();
        }

        int trackedReportKeys() {
            lastReportedCache.cleanUp();
            return lastReported.size();
        }

        private void forgetIdle(Instant now, Duration alarmWindow) {
            if (!forgetting.tryLock()) {
                return;
            }
            try {
                Instant callsSince = now.minus(MINUTE);
                Instant outcomesSince = now.minus(alarmWindow);
                callKeys = forgetStep(calls, callKeys, key -> forgetIfIdle(calls, key, Function.identity(), callsSince));
                outcomeKeys = forgetStep(outcomes, outcomeKeys, key -> forgetIfIdle(outcomes, key, Outcome::at,
                        outcomesSince));
                reportKeys = forgetStep(lastReported, reportKeys, key -> lastReported.computeIfPresent(key,
                        (ignored, last) -> last.plus(key.startsWith("alarm:") ? alarmWindow : MINUTE)
                                .isAfter(now) ? last : null));
            } finally {
                forgetting.unlock();
            }
        }

        private static Iterator<String> forgetStep(Map<String, ?> counts, Iterator<String> cursor,
                                                   Consumer<String> forget) {
            Iterator<String> keys = cursor.hasNext() ? cursor : counts.keySet().iterator();
            for (int looked = 0; looked < FORGET_STEP && keys.hasNext(); looked++) {
                forget.accept(keys.next());
            }
            return keys;
        }

        private static <T> void forgetIfIdle(Map<String, Deque<T>> counts, String key, Function<T, Instant> at,
                                             Instant since) {
            counts.computeIfPresent(key, (ignored, window) -> {
                synchronized (window) {
                    T last = window.peekLast();
                    return last == null || !at.apply(last).isAfter(since) ? null : window;
                }
            });
        }
    }
}
