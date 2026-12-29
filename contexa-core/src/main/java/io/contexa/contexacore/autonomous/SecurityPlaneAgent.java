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
package io.contexa.contexacore.autonomous;

import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacommon.enums.AuditEventCategory;
import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.SecurityEventContext;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.handler.handler.SecurityDecisionEnforcementHandler;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.impl.SecurityMonitoringService;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.telemetry.SecurityEventTelemetryContext;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.infra.ContexaVirtualThreads;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.time.Duration;
import java.time.LocalDateTime;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.PriorityBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.TimeUnit;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Queue;
import java.util.Set;
import java.util.function.IntSupplier;
import java.util.function.Supplier;
import lombok.extern.slf4j.Slf4j;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.env.Environment;


@RequiredArgsConstructor
@Slf4j
public class SecurityPlaneAgent implements CommandLineRunner, ISecurityPlaneAgent {

    private final SecurityMonitoringService securityMonitor;
    private final SecurityContextDataStore dataStore;
    private final CentralAuditFacade centralAuditFacade;
    private final SecurityEventProcessor securityEventProcessor;
    private final SecurityPlaneProperties securityPlaneProperties;
    private final Executor llmAnalysisExecutor;
    private Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier = () -> null;
    private ZeroTrustActionRepository zeroTrustActionRepository;
    private Environment environment;
    private Supplier<SecurityDecisionEnforcementHandler> decisionEnforcementHandlerSupplier = () -> null;

    private AgentState currentState;
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicLong processedEvents = new AtomicLong(0);
    private KeyedSerialExecutor actorSerialExecutor;
    private static final String PROCESSING_BUDGET_MS = "processingBudgetMs";
    private static final String PROCESSING_TIMEOUT_MS = "processingTimeoutMs";
    private static final String PROCESSING_QUEUE_TIMEOUT_MS = "processingQueueTimeoutMs";
    private static final String PROCESSING_QUEUE_TIMEOUT_AT = "processingQueueTimeoutAt";
    private static final String PROCESSING_TIMEOUT_AT = "processingTimeoutAt";
    private static final String PROCESSING_TIMEOUT_CANCELLATION_REQUESTED = "processingTimeoutCancellationRequested";
    private static final String LATE_PROCESSING_RESULT_DISCARDED = "lateProcessingResultDiscarded";
    private static final String LATE_PROCESSING_RESULT_DISCARDED_AT = "lateProcessingResultDiscardedAt";
    private static final String TIMEOUT_OBSERVATION_RECORDED = "timeoutObservationRecorded";
    private static final String TIMEOUT_OBSERVATION_ID = "timeoutObservationId";
    public static final String EVENT_PROCESSING_IDENTITY = "eventProcessingIdentity";
    public static final String EVENT_PROCESSING_OWNER_TOKEN = "eventProcessingOwnerToken";
    /**
     * Set by a handler that already reported the failure of the current attempt through a
     * throttled error log, so the agent does not log the same failure again for every event.
     */
    public static final String PROCESSING_FAILURE_REPORTED = "processingFailureReported";
    /**
     * Set when no processing strategy can analyze the event. The condition comes from the
     * application configuration, so deferring the event cannot change the outcome.
     */
    public static final String PROCESSING_STRATEGY_UNAVAILABLE = "processingStrategyUnavailable";

    /**
     * The analyses one user may hold at a time, whatever its sessions. A decision answers the requests behind it,
     * so more of them buy the user nothing and take a turn from another user.
     */
    static final int USER_SHARE = 8;
    /**
     * The chat calls one analysis makes at most: the first layer's first call, a correction of an answer outside the
     * contract and a longer retry, and the same again when the first layer hands the request to the second (three each).
     */
    public static final int CHAT_CALLS_PER_ANALYSIS = 6;
    /** How much of the event's budget the analyses in line at a gate may use: the rest covers a call slower than the average. */
    public static final double BUDGET_SAFETY = 1.5;
    /** How many sessions are remembered as decided, and for how long; a forgotten one is first in line again. */
    private static final int MAX_DECIDED_SESSIONS = 100_000;
    private static final Duration DECIDED_SESSION_TTL = Duration.ofHours(1);

    private static final int INITIAL_LINE_SIZE = 64;

    /**
     * The analyses accepted and not finished are kept within a twentieth of the maximum heap, an event being taken
     * at 16 KiB, at most what the monitoring queue holds and at least {@link #MIN_ANALYSIS_LINE}.
     */
    private static final int ANALYSIS_LINE_HEAP_SHARE_DIVISOR = 20;
    private static final long ANALYSIS_LINE_EVENT_BYTES = 16L * 1024;
    private static final int MIN_ANALYSIS_LINE = 1_000;
    private static final int DEFAULT_MONITOR_QUEUE = new SecurityPlaneProperties.MonitorSettings().getQueueSize();
    private static final long LINE_FULL_REPORT_INTERVAL_MS = Duration.ofMinutes(1).toMillis();

    /** How many times the model is asked again about a request whose analysis failed. */
    static final int JUDGE_AGAIN_TIMES = 3;
    /**
     * The pace of those questions. All of them fit in the 60 seconds of a CHALLENGE no model decided, so a model
     * that is back within that time frees the user before it is over.
     */
    private static final Duration DEFAULT_JUDGE_AGAIN_INTERVAL = Duration.ofSeconds(10);
    /** The requests kept to be asked again; past it their users wait for the CHALLENGE to end by itself. */
    private static final int MAX_WAITING_TO_JUDGE_AGAIN = 1024;
    private static final String JUDGED_AGAIN_TIMES = "judgedAgainTimes";
    private static final String JUDGED_AGAIN_EVENT = "judgedAgainEvent";
    private static final String EVENT_PROCESSING_IN_FLIGHT = "event_processing_in_flight";

    /**
     * Asked when a queued event's turn comes, before it is analysed. An event the stored decisions
     * now answer is recorded by the check and is not analysed.
     */
    @FunctionalInterface
    public interface QueuedEventRecheck {

        /** True when the stored decisions answer the event; the check has then recorded it. */
        boolean answeredWithoutAnalysis(SecurityEvent event);

        /** The event is past what its user may hold of the analysis and is not analysed. */
        default void leftOut(SecurityEvent event) {
        }

        /** True when the analysis its session has in line may not answer the event, so that it takes a turn of its own. */
        default boolean analysedOnItsOwn(SecurityEvent event) {
            return false;
        }
    }

    /**
     * The identity an attempt claimed its event's processing under, and the lease it got. The attempt marks and
     * releases the processing with these values, not with the copies written on the event's metadata for the handlers:
     * a read of that map while another thread writes it can miss them, and the attempt's own result would then be
     * discarded as stale.
     */
    private record ClaimedProcessing(String identity, SecurityContextDataStore.EventProcessingLease lease) {

        SecurityContextDataStore.EventProcessingClaim claim() {
            return lease.claim();
        }

        String ownerToken() {
            return lease.ownerToken();
        }
    }

    private volatile QueuedEventRecheck queuedEventRecheck;
    private volatile ZeroTrustCoverageCounter coverageCounter;
    private final Cache<String, Boolean> decidedSessions = ContexaCaffeine.newBuilder()
            .maximumSize(MAX_DECIDED_SESSIONS)
            .expireAfterWrite(DECIDED_SESSION_TTL)
            .build();
    private final ConcurrentMap<String, Integer> analysesOfUsers = new ConcurrentHashMap<>();
    /** The analyses in line or running for each session and context of a person's calls, which a repeat is not queued behind. */
    private final ConcurrentMap<String, Integer> analysesInContext = new ConcurrentHashMap<>();
    private final AtomicInteger analysesInProgress = new AtomicInteger();
    private volatile int analysisLineBound = Integer.MAX_VALUE;
    /** How many analyses the model servers serve at once, or null where nothing says (the analysis stripes then are the limit). */
    private volatile IntSupplier analysisCapacity;
    private final AtomicBoolean analysisCapacityFailureReported = new AtomicBoolean();
    private final AtomicLong analysesLeftOut = new AtomicLong();
    private final AtomicLong lineFullReportedAt = new AtomicLong();
    private volatile Duration judgeAgainInterval = DEFAULT_JUDGE_AGAIN_INTERVAL;
    private final Set<String> waitingToJudgeAgain = ConcurrentHashMap.newKeySet();
    private final AtomicInteger waitingForAnOwner = new AtomicInteger();
    private ScheduledExecutorService judgeAgainTimer;

    public void setQueuedEventRecheck(QueuedEventRecheck queuedEventRecheck) {
        this.queuedEventRecheck = queuedEventRecheck;
    }

    /** Counts the protected calls whose event the line settles without an analysis; null counts none. */
    public void setCoverageCounter(ZeroTrustCoverageCounter coverageCounter) {
        this.coverageCounter = coverageCounter;
    }

    /**
     * Counts how the event of a protected call was settled here without an analysis. Only the event of a protected call
     * counts (a sign-in, a session or a threat event is no protected call), and once: an event asked about again is a
     * copy of one that was analysed.
     */
    private void settledWithoutAnalysis(SecurityEvent event, String outcome) {
        ZeroTrustCoverageCounter counter = coverageCounter;
        Map<String, Object> metadata = event.getMetadata();
        if (counter == null || metadata == null || metadata.containsKey(JUDGED_AGAIN_EVENT)
                || !"AUTHORIZATION".equals(metadata.get("zerotrust.category"))) {
            return;
        }
        counter.settled(outcome);
    }

    public void setAiSecurityDecisionObservationWriterSupplier(
            Supplier<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterSupplier) {
        this.aiSecurityDecisionObservationWriterSupplier = aiSecurityDecisionObservationWriterSupplier != null
                ? aiSecurityDecisionObservationWriterSupplier
                : () -> null;
    }

    public void setZeroTrustActionRepository(ZeroTrustActionRepository zeroTrustActionRepository) {
        this.zeroTrustActionRepository = zeroTrustActionRepository;
    }

    /**
     * The application's environment: when it runs its blocking work on virtual threads, the actors do as well. With none
     * (null) the actors are platform threads. Set before {@link #initialize()}.
     */
    public void setEnvironment(Environment environment) {
        this.environment = environment;
    }

    /** How long the model is left alone before a request whose analysis failed is asked again. */
    void setJudgeAgainInterval(Duration judgeAgainInterval) {
        this.judgeAgainInterval = judgeAgainInterval;
    }

    /** How many analyses may be accepted and not finished. */
    void setAnalysisLineBound(int analysisLineBound) {
        this.analysisLineBound = analysisLineBound;
    }

    /** How many analyses may be accepted and not finished (the console's operations screen shows it). */
    public int analysisLineBound() {
        return analysisLineBound;
    }

    /** How many events found the line full, kept in their sessions and not analysed, since the start. */
    public long analysesLeftOut() {
        return analysesLeftOut.get();
    }

    /**
     * The default limit of the analyses in line for a maximum heap of {@code maxHeapBytes} and a monitoring queue of
     * {@code monitorQueueSize}. A 384 MiB heap gives 1,228 events, 2 GiB 6,553, and from about 3.1 GiB the monitoring
     * queue's size, by default 10,000.
     */
    static int defaultAnalysisLineBound(long maxHeapBytes, int monitorQueueSize) {
        long heapShare = maxHeapBytes / ANALYSIS_LINE_HEAP_SHARE_DIVISOR / ANALYSIS_LINE_EVENT_BYTES;
        return (int) Math.max(MIN_ANALYSIS_LINE, Math.min(monitorQueueSize, heapShare));
    }

    /**
     * Analyses the event on the analysis threads and tells the result through the future, so that the caller
     * decides how long it waits. An analysis the caller stopped waiting for goes on and stores its decision; one there
     * is no room for, past the user's share or on full threads, fails the future with a
     * {@link RejectedExecutionException}.
     */
    public CompletableFuture<SecurityEventContext> processSecurityEventOffThread(SecurityEvent event) {
        CompletableFuture<SecurityEventContext> decided = new CompletableFuture<>();
        String analysisKey = resolveAnalysisKey(event);
        boolean firstDecision = markFirstDecision(event, analysisKey);
        String share = shareOf(event);
        if (!takeAPlace(share)) {
            decided.completeExceptionally(new RejectedExecutionException("The user's share of the analysis is taken"));
            return decided;
        }
        try {
            llmAnalysisExecutor.execute(AnalysisTurn.of(() -> {
                try (SecurityEventTelemetryContext.Scope ignored = SecurityEventTelemetryContext.open(event)) {
                    SecurityEventContext context = processSecurityEvent(event);
                    rememberDecided(analysisKey, context);
                    decided.complete(context);
                } catch (Throwable failure) {
                    decided.completeExceptionally(failure);
                } finally {
                    leaveThePlace(share);
                }
            }, firstDecision));
        } catch (RejectedExecutionException noRoom) {
            leaveThePlace(share);
            decided.completeExceptionally(noRoom);
        }
        return decided;
    }

    public void setDecisionEnforcementHandlerSupplier(
            Supplier<SecurityDecisionEnforcementHandler> decisionEnforcementHandlerSupplier) {
        this.decisionEnforcementHandlerSupplier = decisionEnforcementHandlerSupplier != null
                ? decisionEnforcementHandlerSupplier : () -> null;
    }

    @PostConstruct
    public void initialize() {
        currentState = AgentState.INITIALIZING;
        securityMonitor.setBatchProcessor(this::processBatch);
        initializeStripedExecutors();
        SecurityPlaneProperties.MonitorSettings monitor = securityPlaneProperties.getMonitor();
        analysisLineBound = defaultAnalysisLineBound(Runtime.getRuntime().maxMemory(),
                monitor != null ? monitor.getQueueSize() : DEFAULT_MONITOR_QUEUE);
        judgeAgainTimer = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "contexa-security-plane-judge-again");
            thread.setDaemon(true);
            return thread;
        });
        // Here and not only in the runner, which comes after the web server and the Kafka listeners have opened: an
        // event of that moment was refused three times within milliseconds and dropped.
        startOnItsOwn();
    }

    /**
     * The analyses run at once follow the model servers: a call waits at a server's gate at most until the event's
     * budget, so no more analyses may run than the narrowest gate serves within it ({@code ModelServerGates}). What does
     * not run waits in the line, in its order and with its budget not started; the stripes stay the upper limit.
     */
    public void setAnalysisCapacity(IntSupplier analysisCapacity) {
        this.analysisCapacity = analysisCapacity;
        fitTheActorsToTheModelServers();
    }

    private void fitTheActorsToTheModelServers() {
        KeyedSerialExecutor executor = actorSerialExecutor;
        IntSupplier capacity = analysisCapacity;
        if (executor == null || capacity == null) {
            return;
        }
        try {
            int stripes = Math.max(1, securityPlaneProperties.getAgent().getAnalysisStripes());
            executor.resize(Math.max(1, Math.min(stripes, capacity.getAsInt())));
            analysisCapacityFailureReported.set(false);
        } catch (RuntimeException unreadable) {
            // The capacity only tunes how many analyses run at once: what cannot be read keeps the last one, and no
            // batch fails because of it. It is told once, not for every batch.
            if (analysisCapacityFailureReported.compareAndSet(false, true)) {
                log.error("[SecurityPlaneAgent] The analysis capacity could not be read; the last one stays", unreadable);
            }
        }
    }

    private void processBatch(List<SecurityEvent> events) {
        if (events == null || events.isEmpty()) {
            return;
        }
        fitTheActorsToTheModelServers();

        if (!running.get()) {
            throw new IllegalStateException("SecurityPlaneAgent is not running");
        }

        for (SecurityEvent event : events) {
            String analysisKey = resolveAnalysisKey(event);
            int stripeId = resolveStripeId(analysisKey);
            event.addMetadata("analysisKey", recordedAnalysisKey(event));
            event.addMetadata("stripeId", stripeId);
            event.addMetadata("analysisQueuedAt", System.currentTimeMillis());
            boolean firstDecision = markFirstDecision(event, analysisKey);
            String share = shareOf(event);
            String inLine = share != null ? lineKeyOf(analysisKey, event) : null;
            if (inLine != null && !comesBack(event) && analysesInContext.containsKey(inLine) && !analysedOnItsOwn(event)) {
                // What waits behind a decision costs that decision and no turn of its own: the session has an
                // analysis of this context in line or running, so this request is kept in its session without a place
                // in the line, and the places go to the first decisions of other sessions. A decision is bound to its
                // context, so a request of another context is no repeat of it and is analysed, and so is an event that
                // comes back to be tried again. A high-risk call is no repeat either: an ALLOW of the analysis in line
                // would not answer it. If that analysis decides nothing, the session stays without a decision
                // and its next request is published and analysed again.
                event.addMetadata("analysisSkipped", "SESSION_ALREADY_IN_LINE");
                settledWithoutAnalysis(event, ZeroTrustCoverageCounter.SESSION_ALREADY_IN_LINE);
                leftOut(event);
                continue;
            }
            if (!takeAPlace(share)) {
                event.addMetadata("analysisSkipped", "PAST_THE_USERS_SHARE");
                settledWithoutAnalysis(event, ZeroTrustCoverageCounter.PAST_THE_USERS_SHARE);
                leftOut(event);
                continue;
            }
            if (analysesInProgress.get() > analysisLineBound) {
                leaveThePlace(share);
                lineIsFull(event);
                continue;
            }

            if (inLine != null) {
                analysesInContext.merge(inLine, 1, Integer::sum);
            }
            Runnable analysis = AnalysisTurn.of(() -> {
                boolean over = false;
                try {
                    event.addMetadata("analysisStartedAt", System.currentTimeMillis());
                    if (answeredWhileQueued(event)) {
                        event.addMetadata("analysisSkipped", "ANSWERED_BY_DECISION_IN_FORCE");
                        settledWithoutAnalysis(event, ZeroTrustCoverageCounter.REUSED_OUTCOME);
                        event.addMetadata("analysisFinishedAt", System.currentTimeMillis());
                        over = true;
                        return;
                    }
                    rememberDecided(analysisKey, processSecurityEventWithinBudget(event));
                    processedEvents.incrementAndGet();
                    event.addMetadata("analysisFinishedAt", System.currentTimeMillis());
                    over = true;
                } catch (Exception e) {
                    event.addMetadata("analysisFinishedAt", System.currentTimeMillis());
                    if (!isProcessingStrategyUnavailable(event)
                            && deferForRetry(event, classifyDeferReason(e), e)) {
                        log.warn("[SecurityPlaneAgent] Deferred event {} after transient processing failure: {}",
                                event.getEventId(), e.getMessage());
                        return;
                    }
                    // What stopped the analysis with an Error may stop the node: the event stays to be delivered again.
                    over = !hasCause(e, Error.class);
                    if (over && deferExhaustedWithoutRecord(event)) {
                        settledWithoutAnalysis(event, ZeroTrustCoverageCounter.DEFER_EXHAUSTED);
                    }
                    if (!isProcessingFailureReported(event)) {
                        log.error("[SecurityPlaneAgent] Error processing event: {}", event.getEventId(), e);
                    }
                    if (centralAuditFacade != null) {
                        auditError("SecurityPlaneAgent", "processBatch", e, Map.of(
                                "eventId", event.getEventId(),
                                "userId", event.getUserId() != null ? event.getUserId() : "unknown",
                                "phase", "async_batch_processing",
                                "analysisKey", recordedAnalysisKey(event),
                                "stripeId", stripeId
                        ));
                    }
                } finally {
                    leaveThePlace(share);
                    leaveTheContext(inLine);
                    if (over) {
                        analysisIsOver(event);
                    }
                }
            }, firstDecision);
            try {
                actorSerialExecutor.execute(analysisKey, analysis);
            } catch (RuntimeException notTaken) {
                leaveThePlace(share);
                leaveTheContext(inLine);
                throw notTaken;
            }
        }
    }

    /** Whether the event's session has no decision of the model yet, as the event then says. */
    private boolean markFirstDecision(SecurityEvent event, String analysisKey) {
        boolean firstDecision = decidedSessions.getIfPresent(analysisKey) == null;
        event.addMetadata(AnalysisTurn.FIRST_DECISION, firstDecision);
        return firstDecision;
    }

    /** A decision of the model ends the session's first turn; a failed analysis leaves it the turn. */
    private void rememberDecided(String analysisKey, SecurityEventContext context) {
        Object result = context != null && context.getMetadata() != null
                ? context.getMetadata().get("processingResult") : null;
        if (result instanceof ProcessingResult processed && processed.isSuccess()
                && !Boolean.FALSE.equals(processed.getLlmDecisionPresent())) {
            decidedSessions.put(analysisKey, Boolean.TRUE);
        }
    }

    /**
     * The user whose share the event counts against, or null. Only a person's call to a resource counts: a sign-in
     * is analysed whatever came before it, and an agent's analyses are limited by the flights, which wait for the
     * verdict of the event they let pass.
     */
    private static String shareOf(SecurityEvent event) {
        Map<String, Object> metadata = event.getMetadata();
        boolean personsCall = metadata != null && event.getUserId() != null && !event.getUserId().isBlank()
                && "AUTHORIZATION".equals(metadata.get("zerotrust.category")) && !agentEvent(metadata);
        return personsCall ? event.getUserId() : null;
    }

    /** Takes a place in the analysis, false when the user's share is taken. */
    private boolean takeAPlace(String share) {
        boolean[] taken = {true};
        if (share != null) {
            analysesOfUsers.compute(share, (user, held) -> {
                int analyses = held != null ? held : 0;
                taken[0] = analyses < USER_SHARE;
                return taken[0] ? Integer.valueOf(analyses + 1) : held;
            });
        }
        if (taken[0]) {
            analysesInProgress.incrementAndGet();
        }
        return taken[0];
    }

    /** The session and the context the event came from: what in line answers a request is what was asked in the same one. */
    private String lineKeyOf(String analysisKey, SecurityEvent event) {
        return analysisKey + "|context:" + Objects.toString(metadataText(event.getMetadata(), "contextBindingHash"), "");
    }

    /** An event deferred to be tried again, or asked about again, is the analysis itself and no repeat of another. */
    private boolean comesBack(SecurityEvent event) {
        return getIntegerMetadata(event, "deferredCount") > 0
                || (event.getMetadata() != null && event.getMetadata().containsKey(JUDGED_AGAIN_EVENT));
    }

    /** Whether the event keeps its own turn behind the analysis its session has in line; a check that fails keeps it. */
    private boolean analysedOnItsOwn(SecurityEvent event) {
        QueuedEventRecheck recheck = queuedEventRecheck;
        if (recheck == null) {
            return false;
        }
        try {
            return recheck.analysedOnItsOwn(event);
        } catch (RuntimeException failure) {
            log.error("[SecurityPlaneAgent] The risk of an event could not be read; the event is analysed: eventId={}",
                    event.getEventId(), failure);
            return true;
        }
    }

    private void leaveTheContext(String inLine) {
        if (inLine != null) {
            analysesInContext.computeIfPresent(inLine, (key, held) -> held > 1 ? held - 1 : null);
        }
    }

    private void leaveThePlace(String share) {
        analysesInProgress.decrementAndGet();
        if (share != null) {
            analysesOfUsers.computeIfPresent(share, (user, held) -> held > 1 ? held - 1 : null);
        }
    }

    private static boolean agentEvent(Map<String, Object> metadata) {
        Object kind = metadata.get("executionSubjectKind");
        if (kind == null) {
            return false;
        }
        try {
            return SubjectKind.valueOf(kind.toString().trim()).agent();
        } catch (IllegalArgumentException unknownKind) {
            return false;
        }
    }

    /**
     * The line of analyses is at its limit, so the event is not queued: it stays a fact of its session and is
     * counted, and the batch goes on, so nothing upstream waits for room. The request it came from was answered when it
     * was made; its user's next request is analysed once there is room.
     */
    private void lineIsFull(SecurityEvent event) {
        event.addMetadata("analysisSkipped", "PAST_THE_ANALYSIS_LINE");
        settledWithoutAnalysis(event, ZeroTrustCoverageCounter.PAST_THE_ANALYSIS_LINE);
        long leftOutSoFar = analysesLeftOut.incrementAndGet();
        long now = System.currentTimeMillis();
        long reportedAt = lineFullReportedAt.get();
        if (now - reportedAt >= LINE_FULL_REPORT_INTERVAL_MS && lineFullReportedAt.compareAndSet(reportedAt, now)) {
            log.error("[SecurityPlaneAgent] The line of analyses is full at {} events: {} events since the start were "
                    + "not analysed and are kept only in their sessions.", analysisLineBound, leftOutSoFar);
        }
        leftOut(event);
    }

    /**
     * Whether the analysis ended for good after its tries and no decision row tells of it: a timed-out or rejected
     * try records its own row, which counts the call as a technical failure.
     */
    private static boolean deferExhaustedWithoutRecord(SecurityEvent event) {
        Map<String, Object> metadata = event.getMetadata();
        return metadata != null && Boolean.TRUE.equals(metadata.get("deferExhausted"))
                && !metadata.containsKey("decisionFailureCategory");
    }

    /** The event is not analysed: it ends here, whatever became of it, and holds nothing back. */
    private void leftOut(SecurityEvent event) {
        QueuedEventRecheck recheck = queuedEventRecheck;
        try {
            if (recheck != null) {
                recheck.leftOut(event);
            }
        } catch (RuntimeException failure) {
            log.error("[SecurityPlaneAgent] A request past the user's share could not be kept: eventId={}",
                    event.getEventId(), failure);
        }
        analysisIsOver(event);
    }

    /** What took the event in may let it go. An event asked about again came from no record of its own. */
    private void analysisIsOver(SecurityEvent event) {
        if (event.getMetadata() == null || !event.getMetadata().containsKey(JUDGED_AGAIN_EVENT)) {
            securityMonitor.settled(event);
        }
    }

    /** Whether the stored decisions answer the event now that its turn has come; a check that fails answers nothing. */
    private boolean answeredWhileQueued(SecurityEvent event) {
        QueuedEventRecheck recheck = queuedEventRecheck;
        if (recheck == null) {
            return false;
        }
        try {
            return recheck.answeredWithoutAnalysis(event);
        } catch (RuntimeException failure) {
            log.error("[SecurityPlaneAgent] The recheck of a queued event failed; the event is analysed: eventId={}",
                    event.getEventId(), failure);
            return false;
        }
    }

    private String classifyDeferReason(Exception exception) {
        if (hasCause(exception, TimeoutException.class)
                || hasCause(exception, EventProcessingDeadlineExceededException.class)) {
            return "event_processing_timeout";
        }
        if (hasCause(exception, EventProcessingInFlightException.class)) {
            return EVENT_PROCESSING_IN_FLIGHT;
        }
        if (hasCause(exception, RejectedExecutionException.class)) {
            return "llm_executor_rejected";
        }
        return "processing_failure";
    }

    private boolean hasCause(Throwable throwable, Class<? extends Throwable> expectedType) {
        Throwable current = throwable;
        while (current != null) {
            if (expectedType.isInstance(current)) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    /** The runner makes the agent of an application with lazy initialization, where nothing else may ask for it. */
    @Override
    public void run(String... args) {
        startOnItsOwn();
    }

    private void startOnItsOwn() {
        if (securityPlaneProperties.getAgent().isAutoStart()) {
            start();
        }
    }

    @Override
    public void start() {
        String agentName = securityPlaneProperties.getAgent().getName();
        if (running.compareAndSet(false, true)) {
            currentState = AgentState.RUNNING;
        } else {
            log.debug("Agent {} is already running", agentName);
        }
    }

    @Override
    public void stop() {
        if (running.compareAndSet(true, false)) {
            currentState = AgentState.STOPPING;
        }
    }

    @PreDestroy
    public void shutdown() {
        stop();
        ScheduledExecutorService timer = judgeAgainTimer;
        if (timer != null) {
            timer.shutdownNow();
        }
        shutdownStripedExecutors();
    }

    public SecurityEventContext processSecurityEvent(SecurityEvent event) {
        SecurityEvent attempt = newProcessingAttempt(event);
        try {
            return processSecurityEventAttempt(attempt);
        } finally {
            copyAttemptOutcome(event, attempt);
            judgeAgainLater(event);
        }
    }

    private SecurityEventContext processSecurityEventAttempt(SecurityEvent event) {
        long startTime = System.currentTimeMillis();
        ClaimedProcessing claimed = claimEventProcessing(event);
        SecurityContextDataStore.EventProcessingClaim claim = claimed.claim();
        if (claim == SecurityContextDataStore.EventProcessingClaim.PROCESSED) {
            log.debug("[SecurityPlaneAgent] Event {} already processed, skipping duplicate", event.getEventId());
            SecurityEventContext skippedContext = SecurityEventContext.builder()
                    .securityEvent(event)
                    .processingStatus(SecurityEventContext.ProcessingStatus.SKIPPED)
                    .build();
            skippedContext.addMetadata("skipReason", "duplicate_event");
            return skippedContext;
        }
        if (claim == SecurityContextDataStore.EventProcessingClaim.IN_FLIGHT) {
            SecurityEventContext skippedContext = SecurityEventContext.builder()
                    .securityEvent(event)
                    .processingStatus(SecurityEventContext.ProcessingStatus.SKIPPED)
                    .build();
            skippedContext.addMetadata("skipReason", EVENT_PROCESSING_IN_FLIGHT);
            return skippedContext;
        }
        SecurityEventContext reconciledContext = reconcilePersistedFinalDecision(event, claimed);
        return reconciledContext != null ? reconciledContext : processClaimedSecurityEvent(event, startTime, claimed);
    }

    private SecurityEventContext processClaimedSecurityEvent(SecurityEvent event, long startTime,
                                                             ClaimedProcessing claimed) {
        try {
            SecurityEventContext context = securityEventProcessor.process(event);
            if (context == null
                    || context.getProcessingStatus() == SecurityEventContext.ProcessingStatus.FAILED) {
                throw new IllegalStateException("Security event pipeline did not produce a final result");
            }
            if (SecurityEventProcessor.hasProcessingDeadlineExceeded(event)) {
                event.addMetadata(LATE_PROCESSING_RESULT_DISCARDED, true);
                event.addMetadata(LATE_PROCESSING_RESULT_DISCARDED_AT, System.currentTimeMillis());
                recordTimeoutObservation(event, "Event processing timeout: deadline exceeded after result completion");
                throw new EventProcessingDeadlineExceededException(event.getEventId());
            }
            if (!markEventProcessed(claimed)) {
                event.addMetadata("staleProcessingResultDiscarded", true);
                event.addMetadata("staleProcessingResultDiscardedAt", System.currentTimeMillis());
                throw new StaleEventProcessingOwnerException(event.getEventId());
            }
            return context;

        } catch (Exception e) {
            releaseEventProcessing(claimed);
            if (e instanceof EventProcessingDeadlineExceededException) {
                log.warn("[SecurityPlaneAgent] Discarded late processing result after event deadline: eventId={}", event.getEventId());
            } else if (!isProcessingFailureReported(event)) {
                log.error("[SecurityPlaneAgent] Error processing event: {}", event.getEventId(), e);
            }

            if (centralAuditFacade != null && !(e instanceof EventProcessingDeadlineExceededException)) {
                auditError("SecurityPlaneAgent", "processSecurityEvent", e, Map.of(
                        "eventId", event.getEventId(),
                        "userId", event.getUserId() != null ? event.getUserId() : "unknown",
                        "sourceIp", event.getSourceIp() != null ? event.getSourceIp() : "unknown",
                        "processingTime", System.currentTimeMillis() - startTime
                ));
            }
            throw new RuntimeException("Event processing failed: " + event.getEventId(), e);
        } catch (Error error) {
            // Without the release the event identity would stay IN_FLIGHT and never be analysed again.
            releaseEventProcessing(claimed);
            throw error;
        }
    }
    private SecurityEventContext reconcilePersistedFinalDecision(SecurityEvent event, ClaimedProcessing claimed) {
        try {
            return restorePersistedFinalDecision(event, claimed);
        } catch (RuntimeException | Error failure) {
            releaseEventProcessing(claimed);
            throw failure;
        }
    }

    private SecurityEventContext restorePersistedFinalDecision(SecurityEvent event, ClaimedProcessing claimed) {
        AiSecurityDecisionObservationWriter writer = aiSecurityDecisionObservationWriterSupplier.get();
        SecurityDecisionEnforcementHandler enforcementHandler = decisionEnforcementHandlerSupplier.get();
        if (writer == null || zeroTrustActionRepository == null || enforcementHandler == null) {
            return null;
        }
        AiSecurityDecisionObservationWriter.PersistedFinalDecision persisted =
                writer.findFinalDecision(claimed.identity());
        if (persisted == null) {
            return null;
        }

        String eventUserId = firstText(event.getUserId(), metadataText(event.getMetadata(), "userId"));
        if (persisted.userId() != null && !persisted.userId().equals(eventUserId)) {
            throw new IllegalStateException("Persisted final decision user does not match processing identity");
        }
        String eventContextBindingHash = firstText(
                metadataText(event.getMetadata(), "contextBindingHash"),
                SessionFingerprintUtil.generateContextBindingHash(
                        event.getSessionId(), event.getSourceIp(), event.getUserAgent()));
        if (persisted.contextBindingHash() != null
                && !persisted.contextBindingHash().equals(eventContextBindingHash)) {
            throw new IllegalStateException("Persisted final decision context does not match processing identity");
        }
        if (persisted.observationId() == null || persisted.observationId().isBlank()
                || persisted.processingGeneration() == null || persisted.processingGeneration().isBlank()) {
            return null;
        }

        ZeroTrustAction finalAction = ZeroTrustAction.fromString(persisted.finalAction());
        enforcementHandler.restoreFinalDecision(event, persisted);
        if (!markEventProcessed(claimed)) {
            throw new StaleEventProcessingOwnerException(event.getEventId());
        }

        event.addMetadata("persistedFinalDecisionReused", true);
        event.addMetadata("persistedFinalObservationId", persisted.observationId());
        SecurityEventContext reconciled = SecurityEventContext.builder()
                .securityEvent(event)
                .processingStatus(SecurityEventContext.ProcessingStatus.COMPLETED)
                .build();
        reconciled.addMetadata("persistedFinalDecisionReused", true);
        reconciled.addMetadata("finalAction", finalAction.name());
        return reconciled;
    }

    private void auditError(String component, String operation, Exception exception,
                            Map<String, Object> errorContext) {
        try {
            Map<String, Object> details = new HashMap<>();
            details.put("component", component);
            details.put("operation", operation);
            details.put("errorClass", exception.getClass().getName());
            details.put("errorMessage", exception.getMessage());
            if (errorContext != null) {
                details.put("errorContext", errorContext);
            }
            if (exception.getCause() != null) {
                details.put("cause", exception.getCause().getMessage());
            }

            String userId = errorContext != null ? String.valueOf(errorContext.getOrDefault("userId", "SYSTEM")) : "SYSTEM";
            String sourceIp = errorContext != null ? String.valueOf(errorContext.getOrDefault("sourceIp", "")) : null;
            String eventId = errorContext != null ? String.valueOf(errorContext.getOrDefault("eventId", component)) : component;

            centralAuditFacade.recordSync(AuditRecord.builder()
                    .eventCategory(AuditEventCategory.SECURITY_ERROR)
                    .principalName(userId)
                    .eventSource("CORE")
                    .clientIp(sourceIp != null && !sourceIp.isBlank() ? sourceIp : null)
                    .resourceIdentifier(eventId)
                    .resourceUri("/errors/" + component)
                    .action("SECURITY_ERROR")
                    .decision("ERROR")
                    .reason(exception.getMessage())
                    .outcome(exception.getClass().getSimpleName())
                    .details(details)
                    .build());
        } catch (Exception e) {
            log.error("Failed to audit error for component: {}", component, e);
        }
    }

    private ClaimedProcessing claimEventProcessing(SecurityEvent event) {
        String identity = eventProcessingIdentity(event);
        SecurityContextDataStore.EventProcessingLease lease = dataStore.claimEventProcessingLease(identity);
        if (lease.claim() == SecurityContextDataStore.EventProcessingClaim.ACQUIRED) {
            event.addMetadata(EVENT_PROCESSING_IDENTITY, identity);
            event.addMetadata(EVENT_PROCESSING_OWNER_TOKEN, lease.ownerToken());
        }
        return new ClaimedProcessing(identity, lease);
    }

    private boolean markEventProcessed(ClaimedProcessing claimed) {
        return dataStore.markEventProcessed(claimed.identity(), claimed.ownerToken());
    }

    private boolean releaseEventProcessing(ClaimedProcessing claimed) {
        return dataStore.releaseEventProcessing(claimed.identity(), claimed.ownerToken());
    }

    private String eventProcessingIdentity(SecurityEvent event) {
        if (event == null) {
            return sha256("tenant-unspecified|user-unspecified|context-unspecified|event-unspecified|resource-unspecified|method-unspecified");
        }
        Map<String, Object> metadata = event.getMetadata();
        String tenantId = firstText(metadataText(metadata, "tenantId"), metadataText(metadata, "tenant_id"), "tenant-unspecified");
        String userId = firstText(event.getUserId(), metadataText(metadata, "userId"), "user-unspecified");
        String contextBindingHash = firstText(
                metadataText(metadata, "contextBindingHash"),
                SessionFingerprintUtil.generateContextBindingHash(
                        event.getSessionId(), event.getSourceIp(), event.getUserAgent()),
                "context-unspecified");
        String eventReference = firstText(event.getEventId(), metadataText(metadata, "requestId"),
                metadataText(metadata, "correlationId"), "event-unspecified");
        String resource = firstText(metadataText(metadata, "protectableResourceId"),
                metadataText(metadata, "resourceId"), metadataText(metadata, "requestPath"),
                "resource-unspecified");
        String method = firstText(metadataText(metadata, "protectableHttpMethod"),
                metadataText(metadata, "httpMethod"), metadataText(metadata, "method"), "method-unspecified");
        return sha256(String.join("|", tenantId, userId, contextBindingHash, eventReference, resource, method));
    }

    private String sha256(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is required", exception);
        }
    }

    private String firstText(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }

    private String metadataText(Map<String, Object> metadata, String key) {
        if (metadata == null) {
            return null;
        }
        Object value = metadata.get(key);
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    /** How long an actor thread with nothing to run is kept before it is given back. */
    private static final long ACTOR_IDLE_SECONDS = 60L;

    private static final String ACTOR_THREAD_PREFIX = "contexa-security-plane-actor-";

    private void initializeStripedExecutors() {
        int workerCount = Math.max(1, securityPlaneProperties.getAgent().getAnalysisStripes());
        ThreadFactory actorThreads = new ActorSerialThreadFactory();
        if (environment != null) {
            actorThreads = ContexaVirtualThreads.factory(environment, ACTOR_THREAD_PREFIX, actorThreads);
        }
        ThreadPoolExecutor actors = new ThreadPoolExecutor(workerCount, workerCount, ACTOR_IDLE_SECONDS, TimeUnit.SECONDS,
                new PriorityBlockingQueue<>(INITIAL_LINE_SIZE, AnalysisTurn.ORDER), actorThreads);
        // an actor with no analysis to run is given back: the pool is as large as the analyses in flight
        actors.allowCoreThreadTimeOut(true);
        actorSerialExecutor = new KeyedSerialExecutor(actors, workerCount);
        fitTheActorsToTheModelServers();
    }

    /** How many actors the analyses run on now. */
    public int analysisActors() {
        KeyedSerialExecutor executor = actorSerialExecutor;
        return executor != null ? executor.actors() : 0;
    }

    private String resolveAnalysisKey(SecurityEvent event) {
        return analysisKey(event, event != null ? event.getSessionId() : null);
    }

    /**
     * The analysis key as a record keeps it: what goes in the event's metadata reaches the canonical context, so
     * the seal and the observation, and it names the session by its reference. The key itself stays in this class.
     */
    private String recordedAnalysisKey(SecurityEvent event) {
        return analysisKey(event, event != null ? RequestFactRedaction.sessionReference(event.getSessionId()) : null);
    }

    private String analysisKey(SecurityEvent event, String sessionId) {
        if (event == null) {
            return "unknown";
        }
        String userId = event.getUserId();
        if (userId != null && !userId.isBlank() && sessionId != null && !sessionId.isBlank()) {
            return userId + "|" + sessionId;
        }
        if (userId != null && !userId.isBlank()) {
            return userId;
        }
        if (sessionId != null && !sessionId.isBlank()) {
            return sessionId;
        }
        if (event.getSourceIp() != null && !event.getSourceIp().isBlank()) {
            return event.getSourceIp();
        }
        if (event.getEventId() != null && !event.getEventId().isBlank()) {
            return event.getEventId();
        }
        return "unknown";
    }

    private int resolveStripeId(String analysisKey) {
        KeyedSerialExecutor executor = actorSerialExecutor;
        if (executor == null || executor.parallelism() <= 0) {
            throw new IllegalStateException("SecurityPlaneAgent actor serial executor is not initialized");
        }
        return Math.floorMod(analysisKey.hashCode(), executor.parallelism());
    }

    private void shutdownStripedExecutors() {
        KeyedSerialExecutor executor = actorSerialExecutor;
        if (executor != null) {
            executor.shutdown();
        }
    }

    private SecurityEventContext processSecurityEventWithinBudget(SecurityEvent event) throws Exception {
        SecurityEvent attempt = newProcessingAttempt(event);
        try {
            return processAttemptWithinBudget(attempt);
        } finally {
            copyAttemptOutcome(event, attempt);
            judgeAgainLater(event);
        }
    }

    /**
     * The analysis failed and left a CHALLENGE no model decided in force, so the model is asked about the request
     * again in a while: a model that is back frees the user, or stops the user on its own decision, and no person has
     * to do anything. It stays a few questions, one at a time for a session; past them, or for a session past the
     * bound, the CHALLENGE ends with its time and the next request is analysed.
     */
    private void judgeAgainLater(SecurityEvent event) {
        ScheduledExecutorService timer = judgeAgainTimer;
        if (timer == null || event.getMetadata() == null
                || !Boolean.TRUE.equals(event.getMetadata().get(SecurityDecisionEnforcementHandler.JUDGE_AGAIN))) {
            return;
        }
        int times = getIntegerMetadata(event, JUDGED_AGAIN_TIMES);
        String firstEvent = firstText(metadataText(event.getMetadata(), JUDGED_AGAIN_EVENT), event.getEventId());
        String analysisKey = resolveAnalysisKey(event);
        if (times >= JUDGE_AGAIN_TIMES || firstEvent == null
                || waitingToJudgeAgain.size() >= MAX_WAITING_TO_JUDGE_AGAIN || !waitingToJudgeAgain.add(analysisKey)) {
            return;
        }
        SecurityEvent again = newProcessingAttempt(event);
        // Under its own id: a processed event is not analysed twice, and the decision on record would answer it.
        again.setEventId(firstEvent + "-again-" + (times + 1));
        again.addMetadata(JUDGED_AGAIN_EVENT, firstEvent);
        again.addMetadata(JUDGED_AGAIN_TIMES, times + 1);
        again.getMetadata().remove("deferredCount");
        // The model calls, retries and broken rules listed on the event are those of the attempt that failed.
        again.getMetadata().remove(PromptRuntimeTelemetrySupport.MODEL_CALL_STAGES);
        again.getMetadata().remove(PromptRuntimeTelemetrySupport.MODEL_CALLS);
        again.getMetadata().remove(PromptRuntimeTelemetrySupport.OUTPUT_RETRIES);
        again.getMetadata().remove(PromptRuntimeTelemetrySupport.RULE_BREACHES);
        try {
            timer.schedule(() -> {
                waitingToJudgeAgain.remove(analysisKey);
                judgeAgain(again);
            }, judgeAgainInterval.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException stopped) {
            waitingToJudgeAgain.remove(analysisKey);
        }
    }

    private void judgeAgain(SecurityEvent again) {
        try {
            if (running.get() && zeroTrustActionRepository != null
                    && zeroTrustActionRepository.isTechnicalChallenge(decisionKey(again))) {
                securityMonitor.deferEvent(again, "technical_challenge");
            }
        } catch (RuntimeException failure) {
            log.error("[SecurityPlaneAgent] A request whose analysis failed could not be asked again: eventId={}",
                    again.getEventId(), failure);
        }
    }

    /** The key the event's decision is stored under, as the enforcement stored it. */
    private static String decisionKey(SecurityEvent event) {
        ZeroTrustSubject subject = ZeroTrustSubject.of(event);
        return subject != null ? subject.storageKey() : event.getUserId();
    }

    private SecurityEvent newProcessingAttempt(SecurityEvent event) {
        Map<String, Object> metadata = new HashMap<>();
        if (event.getMetadata() != null) {
            metadata.putAll(event.getMetadata());
        }
        if (Boolean.TRUE.equals(metadata.get(TIMEOUT_OBSERVATION_RECORDED))) {
            metadata.remove("llmDecisionPresent");
        }
        for (String key : List.of(
                EVENT_PROCESSING_IDENTITY, EVENT_PROCESSING_OWNER_TOKEN,
                SecurityEventProcessor.PROCESSING_TIMED_OUT, SecurityEventProcessor.PROCESSING_DEADLINE_AT,
                PROCESSING_BUDGET_MS, PROCESSING_TIMEOUT_MS, PROCESSING_TIMEOUT_AT,
                PROCESSING_QUEUE_TIMEOUT_MS, PROCESSING_QUEUE_TIMEOUT_AT,
                PROCESSING_TIMEOUT_CANCELLATION_REQUESTED, LATE_PROCESSING_RESULT_DISCARDED,
                LATE_PROCESSING_RESULT_DISCARDED_AT, TIMEOUT_OBSERVATION_RECORDED, TIMEOUT_OBSERVATION_ID,
                "timeoutObservationAction", "backpressureObservationAction", "decisionFailureCategory",
                "llmExecutorRejected", "llmExecutorRejectedAt", "analysisSubmittedAt",
                "analysisExecutionStartedAt", "analysisExecutionFinishedAt", "analysisCompletedAt",
                "executorQueueWaitMs", "staleProcessingResultDiscarded", "staleProcessingResultDiscardedAt",
                PROCESSING_FAILURE_REPORTED, PROCESSING_STRATEGY_UNAVAILABLE,
                SecurityDecisionEnforcementHandler.JUDGE_AGAIN)) {
            metadata.remove(key);
        }
        return SecurityEvent.builder()
                .eventId(event.getEventId()).source(event.getSource()).timestamp(event.getTimestamp())
                .severity(event.getSeverity()).description(event.getDescription())
                .sourceIp(event.getSourceIp()).userId(event.getUserId()).userName(event.getUserName())
                .sessionId(event.getSessionId()).userAgent(event.getUserAgent())
                .blocked(event.isBlocked()).metadata(Collections.synchronizedMap(metadata)).build();
    }

    private void copyAttemptOutcome(SecurityEvent original, SecurityEvent attempt) {
        // Late workers retain their own metadata and ownership token.
        synchronized (attempt.getMetadata()) {
            original.setMetadata(new HashMap<>(attempt.getMetadata()));
        }
        original.setBlocked(attempt.isBlocked());
    }

    private SecurityEventContext processAttemptWithinBudget(SecurityEvent event) throws Exception {
        long timeoutMs = Math.max(1000L, securityPlaneProperties.getAgent().getEventTimeoutMs());
        ClaimedProcessing claimed = claimEventProcessing(event);
        SecurityContextDataStore.EventProcessingClaim claim = claimed.claim();
        if (claim == SecurityContextDataStore.EventProcessingClaim.PROCESSED) {
            log.debug("[SecurityPlaneAgent] Event {} already processed, skipping duplicate", event.getEventId());
            SecurityEventContext skippedContext = SecurityEventContext.builder()
                    .securityEvent(event)
                    .processingStatus(SecurityEventContext.ProcessingStatus.SKIPPED)
                    .build();
            skippedContext.addMetadata("skipReason", "duplicate_event");
            return skippedContext;
        }
        if (claim == SecurityContextDataStore.EventProcessingClaim.IN_FLIGHT) {
            throw new EventProcessingInFlightException(event.getEventId());
        }
        SecurityEventContext reconciledContext = reconcilePersistedFinalDecision(event, claimed);
        if (reconciledContext != null) {
            return reconciledContext;
        }

        CompletableFuture<SecurityEventContext> processingFuture = new CompletableFuture<>();
        AtomicReference<Thread> workerThread = new AtomicReference<>();
        AtomicBoolean timedOut = new AtomicBoolean(false);
        long submittedAt = System.currentTimeMillis();
        long deadlineAt = submittedAt + timeoutMs;
        event.addMetadata("analysisSubmittedAt", submittedAt);
        event.addMetadata(PROCESSING_BUDGET_MS, timeoutMs);
        event.addMetadata(SecurityEventProcessor.PROCESSING_DEADLINE_AT, deadlineAt);

        try {
            llmAnalysisExecutor.execute(AnalysisTurn.of(() -> {
            if (timedOut.get()) {
                return;
            }
            workerThread.set(Thread.currentThread());
            if (timedOut.get()) {
                workerThread.set(null);
                return;
            }
            try (SecurityEventTelemetryContext.Scope ignored = SecurityEventTelemetryContext.open(event)) {
                long executionStartedAt = System.currentTimeMillis();
                event.addMetadata("analysisExecutionStartedAt", executionStartedAt);
                long executorQueueWaitMs = Math.max(0L, executionStartedAt - submittedAt);
                event.addMetadata("executorQueueWaitMs", executorQueueWaitMs);
                long queueTimeoutMs = Math.max(0L, securityPlaneProperties.getLlmExecutor().getQueueTimeoutMs());
                if (queueTimeoutMs > 0L && executorQueueWaitMs > queueTimeoutMs) {
                    event.addMetadata(SecurityEventProcessor.PROCESSING_TIMED_OUT, true);
                    event.addMetadata("decisionFailureCategory", "QUEUE_TIMEOUT");
                    event.addMetadata(PROCESSING_QUEUE_TIMEOUT_MS, queueTimeoutMs);
                    event.addMetadata(PROCESSING_QUEUE_TIMEOUT_AT, executionStartedAt);
                    recordTimeoutObservation(event, "LLM executor queue timeout: waited "
                            + executorQueueWaitMs + "ms > " + queueTimeoutMs + "ms");
                    releaseEventProcessing(claimed);
                    processingFuture.completeExceptionally(new TimeoutException("LLM executor queue timeout"));
                    return;
                }
                SecurityEventTelemetryContext.putIfAbsent("chatAcquireMs", 0L);
                SecurityEventTelemetryContext.putIfAbsent("embeddingAcquireMs", 0L);
                SecurityEventTelemetryContext.putIfAbsent("vectorRetryCount", 0L);
                processingFuture.complete(processClaimedSecurityEvent(event, executionStartedAt, claimed));
            } catch (Throwable throwable) {
                processingFuture.completeExceptionally(throwable);
            } finally {
                workerThread.set(null);
                // Clear any late interrupt delivered by a timeout cancel so pooled worker threads stay clean.
                Thread.interrupted();
                event.addMetadata("analysisExecutionFinishedAt", System.currentTimeMillis());
            }
        }, Boolean.TRUE.equals(event.getMetadata().get(AnalysisTurn.FIRST_DECISION))));
        } catch (RejectedExecutionException rejectedExecutionException) {
            event.addMetadata("llmExecutorRejected", true);
            event.addMetadata("llmExecutorRejectedAt", System.currentTimeMillis());
            event.addMetadata("decisionFailureCategory", "REJECTED_BACKPRESSURE");
            recordRejectedObservation(event);
            releaseEventProcessing(claimed);
            throw rejectedExecutionException;
        }

        try {
            SecurityEventContext context = processingFuture.get(timeoutMs, TimeUnit.MILLISECONDS);
            event.addMetadata("analysisCompletedAt", System.currentTimeMillis());
            event.addMetadata(SecurityEventProcessor.PROCESSING_TIMED_OUT, false);
            if (context != null
                    && context.getProcessingStatus() == SecurityEventContext.ProcessingStatus.SKIPPED
                    && EVENT_PROCESSING_IN_FLIGHT.equals(context.getMetadata().get("skipReason"))) {
                throw new EventProcessingInFlightException(event.getEventId());
            }
            return context;
        } catch (TimeoutException timeoutException) {
            timedOut.set(true);
            processingFuture.cancel(true);
            Thread running = workerThread.getAndSet(null);
            if (running != null) {
                running.interrupt();
            }
            event.addMetadata("analysisCompletedAt", System.currentTimeMillis());
            event.addMetadata(SecurityEventProcessor.PROCESSING_TIMED_OUT, true);
            event.addMetadata("decisionFailureCategory", "EVENT_TIMEOUT");
            event.addMetadata(PROCESSING_TIMEOUT_MS, timeoutMs);
            event.addMetadata(PROCESSING_TIMEOUT_AT, System.currentTimeMillis());
            event.addMetadata(PROCESSING_TIMEOUT_CANCELLATION_REQUESTED, true);
            // Release ownership before writing the timeout observation so a timed-out worker thread cannot pass
            // an ownership check and enforce a late decision concurrently while the observation is being persisted.
            releaseEventProcessing(claimed);
            recordTimeoutObservation(event, "Event processing timeout: budget exceeded");
            throw timeoutException;
        }
    }

    private void recordTimeoutObservation(SecurityEvent event, String message) {
        if (event == null) {
            return;
        }
        synchronized (event) {
            if (Boolean.TRUE.equals(event.getMetadata().get(TIMEOUT_OBSERVATION_RECORDED))) {
                return;
            }
            event.addMetadata(TIMEOUT_OBSERVATION_RECORDED, true);
        }

        AiSecurityDecisionObservationWriter writer = aiSecurityDecisionObservationWriterSupplier.get();
        if (writer == null) {
            return;
        }

        ProcessingResult result = ProcessingResult.builder()
                .success(false)
                .processingPath(ProcessingResult.ProcessingPath.COLD_PATH)
                .status(ProcessingResult.ProcessingStatus.TIMEOUT)
                .message(message)
                .errorMessage(message)
                .processedAt(LocalDateTime.now())
                .build();
        try {
            event.addMetadata("timeoutObservationAction", ZeroTrustAction.PENDING_ANALYSIS.name());
            event.addMetadata("llmDecisionPresent", false);
            String observationId = writer.recordDecision(event, result, ZeroTrustAction.PENDING_ANALYSIS);
            if (observationId != null && !observationId.isBlank()) {
                event.addMetadata(TIMEOUT_OBSERVATION_ID, observationId);
            }
        } catch (Exception ex) {
            log.error("[SecurityPlaneAgent] Failed to record timeout observation: eventId={}", event.getEventId(), ex);
        }
    }


    private void recordRejectedObservation(SecurityEvent event) {
        if (event == null) {
            return;
        }
        AiSecurityDecisionObservationWriter writer = aiSecurityDecisionObservationWriterSupplier.get();
        if (writer == null) {
            return;
        }
        ProcessingResult result = ProcessingResult.builder()
                .success(false)
                .processingPath(ProcessingResult.ProcessingPath.COLD_PATH)
                .status(ProcessingResult.ProcessingStatus.FAILED)
                .message("LLM executor rejected analysis due to backpressure")
                .errorMessage("REJECTED_BACKPRESSURE")
                .processedAt(LocalDateTime.now())
                .build();
        try {
            event.addMetadata("backpressureObservationAction", ZeroTrustAction.PENDING_ANALYSIS.name());
            event.addMetadata("llmDecisionPresent", false);
            writer.recordDecision(event, result, ZeroTrustAction.PENDING_ANALYSIS);
        } catch (Exception ex) {
            log.error("[SecurityPlaneAgent] Failed to record backpressure rejection observation: eventId={}", event.getEventId(), ex);
        }
    }
    private boolean deferForRetry(SecurityEvent event, String reason, Exception exception) {
        int deferredCount = getIntegerMetadata(event, "deferredCount");
        int maxDeferredRetries = Math.max(0, securityPlaneProperties.getAgent().getMaxDeferredRetries());
        if (deferredCount >= maxDeferredRetries) {
            event.addMetadata("deferExhausted", true);
            event.addMetadata("deferExhaustedReason", reason);
            return false;
        }

        event.addMetadata("deferRequestedAt", System.currentTimeMillis());
        event.addMetadata("deferReason", reason);
        if (exception != null) {
            event.addMetadata("deferErrorClass", exception.getClass().getName());
            event.addMetadata("deferErrorMessage", exception.getMessage());
        }
        defer(event, reason, deferredCount);
        return true;
    }

    /**
     * An event another owner holds is looked at again at once and then further and further apart: the owner may have
     * finished it, or be gone, which takes the time its signs of life need to run out. Tries spent at once would all be
     * over before that, and an event that came back after a crash would be dropped.
     */
    private void defer(SecurityEvent event, String reason, int deferredCount) {
        ScheduledExecutorService timer = judgeAgainTimer;
        long waitMs;
        if (EVENT_PROCESSING_IN_FLIGHT.equals(reason)) {
            waitMs = judgeAgainInterval.toMillis() * deferredCount;
        } else if (deferredCount >= 1) {
            // Exponential backoff on repeated retries (500ms, 1000ms, 2000ms, capped at 5000ms) so transient DB/LLM
            // outages or backpressure do not burn all retries within milliseconds while keeping the first retry immediate.
            waitMs = Math.min(5_000L, 500L << Math.min(4, deferredCount - 1));
        } else {
            waitMs = 0L;
        }
        if (waitMs > 0L && timer != null && waitingForAnOwner.get() < MAX_WAITING_TO_JUDGE_AGAIN) {
            waitingForAnOwner.incrementAndGet();
            try {
                timer.schedule(() -> {
                    waitingForAnOwner.decrementAndGet();
                    lookAgain(event, reason);
                }, waitMs, TimeUnit.MILLISECONDS);
                return;
            } catch (RejectedExecutionException stopped) {
                waitingForAnOwner.decrementAndGet();
            }
        }
        securityMonitor.deferEvent(event, reason);
    }

    private void lookAgain(SecurityEvent event, String reason) {
        try {
            securityMonitor.deferEvent(event, reason);
        } catch (RuntimeException failure) {
            log.error("[SecurityPlaneAgent] An event another owner held could not be looked at again: eventId={}",
                    event.getEventId(), failure);
        }
    }

    private boolean isProcessingFailureReported(SecurityEvent event) {
        return event != null && event.getMetadata() != null
                && Boolean.TRUE.equals(event.getMetadata().get(PROCESSING_FAILURE_REPORTED));
    }

    private boolean isProcessingStrategyUnavailable(SecurityEvent event) {
        return event != null && event.getMetadata() != null
                && Boolean.TRUE.equals(event.getMetadata().get(PROCESSING_STRATEGY_UNAVAILABLE));
    }

    private int getIntegerMetadata(SecurityEvent event, String key) {
        Object value = event.getMetadata() != null ? event.getMetadata().get(key) : null;
        if (value instanceof Number number) {
            return number.intValue();
        }
        if (value instanceof String stringValue) {
            try {
                return Integer.parseInt(stringValue);
            } catch (NumberFormatException ignored) {
                return 0;
            }
        }
        return 0;
    }

    /** The analyses accepted and not finished, on this node, the ones waiting for their turn among them. */
    public int analysesInProgress() {
        return analysesInProgress.get();
    }

    /**
     * Whether the analysis is behind the requests: as many analyses are in progress as the backpressure threshold
     * of the LLM executor names, counting what waits before the executor's queue and at a model server's gate as well. A
     * full line is behind whatever the threshold says.
     */
    public boolean isBehind() {
        SecurityPlaneProperties.LlmExecutorSettings settings = securityPlaneProperties.getLlmExecutor();
        return settings.isBackpressureEnabled() && analysesInProgress.get()
                >= Math.min(analysisLineBound, Math.max(1, settings.getBackpressureQueueThreshold()));
    }

    private final class ActorSerialThreadFactory implements ThreadFactory {
        private final AtomicLong threadIds = new AtomicLong();

        @Override
        public Thread newThread(Runnable runnable) {
            Thread thread = new Thread(runnable, ACTOR_THREAD_PREFIX + threadIds.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        }
    }

    private final class KeyedSerialExecutor {
        private final ExecutorService workerPool;
        private final ConcurrentMap<String, SerialTaskQueue> queues = new ConcurrentHashMap<>();
        private final int parallelism;

        private KeyedSerialExecutor(ExecutorService workerPool, int parallelism) {
            this.workerPool = workerPool;
            this.parallelism = parallelism;
        }

        private int parallelism() {
            return parallelism;
        }

        private void execute(String key, Runnable task) {
            String queueKey = key == null || key.isBlank() ? "unknown" : key;
            queues.compute(queueKey, (keyValue, existing) -> {
                SerialTaskQueue queue = existing != null ? existing : new SerialTaskQueue(keyValue);
                queue.submit(task);
                return queue;
            });
        }

        private void shutdown() {
            workerPool.shutdown();
            try {
                if (!workerPool.awaitTermination(30, TimeUnit.SECONDS)) {
                    workerPool.shutdownNow();
                }
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
                workerPool.shutdownNow();
            }
        }

        private int actors() {
            return workerPool instanceof ThreadPoolExecutor pool ? pool.getCorePoolSize() : parallelism;
        }

        /** The actors the analyses run on: no more than this, the queue keeps the rest in its order. */
        private synchronized void resize(int actors) {
            if (!(workerPool instanceof ThreadPoolExecutor pool) || pool.getCorePoolSize() == actors) {
                return;
            }
            if (actors > pool.getMaximumPoolSize()) {
                pool.setMaximumPoolSize(actors);
                pool.setCorePoolSize(actors);
            } else {
                pool.setCorePoolSize(actors);
                pool.setMaximumPoolSize(actors);
            }
        }

        private final class SerialTaskQueue implements Runnable {
            private final String key;
            private final Queue<Runnable> tasks = new ArrayDeque<>();
            private boolean running;

            private SerialTaskQueue(String key) {
                this.key = key;
            }

            private void submit(Runnable task) {
                boolean shouldSchedule = false;
                synchronized (this) {
                    tasks.add(task);
                    if (!running) {
                        running = true;
                        shouldSchedule = true;
                    }
                }
                if (shouldSchedule) {
                    workerPool.execute(AnalysisTurn.of(this, AnalysisTurn.isFirstDecision(task)));
                }
            }

            @Override
            public void run() {
                while (true) {
                    AtomicReference<Runnable> next = new AtomicReference<>();
                    queues.computeIfPresent(key, (queueKey, current) -> {
                        if (current != this) {
                            return current;
                        }
                        next.set(tasks.poll());
                        if (next.get() == null) {
                            running = false;
                            return null;
                        }
                        return this;
                    });
                    if (next.get() == null) {
                        return;
                    }
                    try {
                        next.get().run();
                    } catch (Throwable throwable) {
                        log.error("[SecurityPlaneAgent] Actor serial task failed: key={}", key, throwable);
                    }
                }
            }
        }
    }

    private enum AgentState {
        INITIALIZING,
        RUNNING,
        STOPPING
    }

    private static final class EventProcessingInFlightException extends RuntimeException {
        private EventProcessingInFlightException(String eventId) {
            super("Event is already being processed: " + eventId);
        }
    }

    private static final class EventProcessingDeadlineExceededException extends RuntimeException {
        private EventProcessingDeadlineExceededException(String eventId) {
            super("Event processing deadline exceeded: " + eventId);
        }
    }

    private static final class StaleEventProcessingOwnerException extends RuntimeException {
        private StaleEventProcessingOwnerException(String eventId) {
            super("Event processing ownership is stale: " + eventId);
        }
    }
}
