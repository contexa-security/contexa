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
package io.contexa.contexaiam.admin.web.zerotrust;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.json.JsonNodeValues;
import io.contexa.contexacommon.store.ContexaStores;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import io.contexa.contexacore.autonomous.audit.UndecidedCallsAudit;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.context.decision.DecisionFactsResolver;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContractV4;
import io.contexa.contexacore.monitoring.ai.DecisionConsoleColumns;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.MetricValue;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Adoption;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Alert;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.BlockOutcome;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.BundleModelRow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Cell;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ChallengeFunnel;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ChallengedUser;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Component;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Cost;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.CostSide;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.CoverageCard;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Criterion;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.DayPoint;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.EvidenceSection;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.FailureDay;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Header;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.HourPoint;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Impact;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ImpactCard;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ListedDecisions;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ModeChange;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.ModeDecisions;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Operations;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.OutcomeSection;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Overview;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.OverviewSummary;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Period;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.QualitySection;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.RangedMetric;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.RankedItem;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Share;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.SourceSection;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.StageLatency;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Storage;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.StoppedCard;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.StoppedSide;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Throughput;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Trust;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.TrialRestart;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.TrustCard;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.UserChallenges;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Previous;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.UnknownFact;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.WouldHave;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustHourlyStats;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.VersionChange;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.PeriodRate;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.UserBaseline;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.VersionPeriod;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.VersionDecisions;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.VersionRate;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleReader.DayRow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleReader.ItemDay;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleReader.ItemRow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleReader.LatencyRow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleReader.StatsRow;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.scheduling.support.CronExpression;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.function.ToLongFunction;
import java.util.function.UnaryOperator;
import java.util.stream.Collectors;

/**
 * The numbers of the Zero Trust console's screens. A decision is a first attempt that reached an action, or the model's
 * answer to a request asked again after the model failed; a technical failure is a "no decision"; SHADOW's numbers are
 * what ENFORCE would have done, so a screen counts the decisions of one mode and says how many it leaves out. Every
 * number is read from the hourly tables, and a number without data says why instead of showing 0.
 */
@Slf4j
public class ZeroTrustConsoleService {

    /** The action of a request that got no decision (a technical failure). */
    public static final String NO_DECISION = "NO_DECISION";
    static final List<String> STOPPED = List.of("CHALLENGE", "ESCALATE", "BLOCK");
    static final String SHADOW = "SHADOW";
    static final String ENFORCE = "ENFORCE";
    private static final int TOP = 10;
    /** The users the trust screen lists with their baselines. */
    private static final int USER_BASELINES = 20;
    /** The facts the business records supply, which an operator connects on the console. */
    private static final Set<String> RECORDED_FACTS = Set.of(DecisionFactsResolver.POLICY,
            DecisionFactsResolver.POLICY_SATISFIED, DecisionFactsResolver.APPROVAL, DecisionFactsResolver.ASSIGNMENT,
            DecisionFactsResolver.TICKET, DecisionFactsResolver.ON_CALL, DecisionFactsResolver.TRAVEL);
    /** The failures of 24 hours a warning needs at least, and how many times those of the day before. */
    private static final int FAILURES_AT_LEAST = 10;
    private static final int FAILURES_RISEN_BY = 3;
    /** The unit of the release median: the index of its release time bucket ({@code zt.console.ui.releaseBucket.n}). */
    static final String RELEASE_BUCKET = "RELEASE_BUCKET";

    private final ZeroTrustConsoleReader reader;
    private final SecurityZeroTrustProperties properties;
    private final MessageSource messages;
    private final ObjectMapper objectMapper;
    private final Supplier<SecurityPlaneAgent> agent;
    private final boolean standalone;
    private final Clock clock;
    private Supplier<ContexaStores> stores = () -> null;
    private Supplier<BaselineLearningService> baselines = () -> null;
    private UnaryOperator<String> versionInUse = tenant -> null;

    public ZeroTrustConsoleService(Supplier<JdbcOperations> jdbc, SecurityZeroTrustProperties properties,
                                   MessageSource messages, ObjectMapper objectMapper, Supplier<SecurityPlaneAgent> agent,
                                   boolean standalone, Clock clock) {
        this.reader = new ZeroTrustConsoleReader(jdbc);
        this.properties = properties != null ? properties : new SecurityZeroTrustProperties();
        this.messages = messages;
        this.objectMapper = objectMapper != null ? objectMapper : ContexaJsonMappers.mapper();
        this.agent = agent != null ? agent : () -> null;
        this.standalone = standalone;
        this.clock = clock != null ? clock : Clock.systemDefaultZone();
    }

    /** The stores the node's requests read, whose outage the screens show; without them none is shown. */
    public void setStores(Supplier<ContexaStores> stores) {
        this.stores = stores != null ? stores : () -> null;
    }

    /** The users' baselines as they are now, for how far each is from an established one; without them none is shown. */
    public void setBaselines(Supplier<BaselineLearningService> baselines) {
        this.baselines = baselines != null ? baselines : () -> null;
    }

    /** The prompt version decisions are made with now in a tenant (null for the platform); without it none is named. */
    public void setVersionInUse(UnaryOperator<String> versionInUse) {
        this.versionInUse = versionInUse != null ? versionInUse : tenant -> null;
    }

    ZeroTrustConsoleRange range(String period, String from, String to) {
        return ZeroTrustConsoleRange.of(period, from, to, clock);
    }

    /**
     * The period a page reads as the band names it (the last 24 hours, 7, 30 or 90 days): for a page that reads other
     * numbers over the same period, the dashboard's.
     */
    public Period period(String period) {
        return range(period, null, null).period();
    }

    /**
     * The operator's latest change of the Zero Trust mode, as the adoption screen's history reads it, or null when
     * the mode was never changed in the console.
     */
    public ModeChange lastModeChange() {
        List<ModeChange> changes = modeHistory(1);
        return changes.isEmpty() ? null : changes.get(0);
    }

    /**
     * The users the period challenged at least {@code atLeast} times, the most challenged first (a tie by name), at
     * most {@code limit}, each with the latest hour of a challenge; read from the hourly table the impact screen ranks
     * its users from, by the decisions of the mode that screen counts.
     */
    public List<UserChallenges> challengedAtLeast(String period, long atLeast, int limit) {
        ZeroTrustConsoleRange range = range(period, null, null);
        return reader.challengedAtLeast(range, countedMode(reader.stats(range, null)), atLeast, limit);
    }

    // ----- the mode a screen counts -----

    private String modeInEffect() {
        return properties.getMode() != null ? properties.getMode().name() : null;
    }

    /**
     * The mode whose decisions a screen counts. SHADOW stops nothing and ENFORCE does, so their numbers are never added
     * up: the mode in effect is counted, and while no decision is made the mode that decided last in the period. Null
     * for a period without a decision whose mode is known.
     */
    String countedMode(List<StatsRow> rows) {
        String mode = modeInEffect();
        if (ENFORCE.equals(mode) || SHADOW.equals(mode)) {
            return mode;
        }
        return rows.stream().filter(row -> row.last() != null && row.mode() != null && !row.mode().isBlank())
                .max(Comparator.comparing(StatsRow::last)).map(StatsRow::mode).orElse(null);
    }

    static List<StatsRow> ofMode(List<StatsRow> rows, String mode) {
        return mode == null ? rows : rows.stream().filter(row -> mode.equals(row.mode())).toList();
    }

    /** The decisions of the modes a screen does not count, so what it leaves out is said beside its numbers. */
    private static List<ModeDecisions> otherModes(List<StatsRow> all, String counted) {
        if (counted == null) {
            return List.of();
        }
        Map<String, long[]> others = new TreeMap<>();
        for (StatsRow row : all) {
            if (row.decision() && !counted.equals(row.mode())) {
                long[] other = others.computeIfAbsent(blankAsNone(row.mode()), ignored -> new long[2]);
                other[0] += row.decisions();
                other[1] += STOPPED.contains(row.action()) ? row.decisions() : 0;
            }
        }
        return others.entrySet().stream()
                .map(other -> new ModeDecisions(other.getKey(), other.getValue()[0], other.getValue()[1])).toList();
    }

    // ----- the band above every screen -----

    /**
     * The band of a screen that counts the decisions of one mode.
     *
     * @param all     the period's rows of every mode
     * @param counted the mode counted, null for every mode
     */
    private Header header(ZeroTrustConsoleRange range, String tenant, List<StatsRow> all, String counted) {
        List<StatsRow> rows = ofMode(all, counted);
        String mode = modeInEffect();
        Instant since = modeSince(mode);
        Map<String, Long> bundles = new LinkedHashMap<>();
        Map<String, Long> models = new LinkedHashMap<>();
        for (StatsRow row : rows) {
            if (row.decision()) {
                bundles.merge(blankAsNone(row.bundle()), row.decisions(), Long::sum);
                models.merge(blankAsNone(row.model()), row.decisions(), Long::sum);
            }
        }
        return new Header(range.period(), mode, since != null ? since.toString() : null, decisions(rows),
                reader.distinct(range, tenant, counted, "USER", null), ZeroTrustConsoleMetrics.shares(bundles),
                ZeroTrustConsoleMetrics.shares(models), standalone, tenant, counted, otherModes(all, counted),
                versionInUse.apply(tenant));
    }

    /** Since when the mode in effect has been in effect: the operator's change to it, else its first decision. */
    Instant modeSince(String mode) {
        for (String[] change : reader.modeChanges(50)) {
            if (mode != null && mode.equals(change[2])) {
                return Instant.parse(change[0]);
            }
        }
        return reader.firstDecisionIn(mode);
    }

    // ----- overview -----

    public Overview overview(String period, String from, String to, String tenant, Locale locale) {
        // The screen reads each item list once
        return reader.screen(() -> overviewOf(period, from, to, tenant, locale));
    }

    private Overview overviewOf(String period, String from, String to, String tenant, Locale locale) {
        ZeroTrustConsoleRange range = range(period, from, to);
        ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
        List<StatsRow> all = reader.stats(range, tenant);
        String counted = countedMode(all);
        List<StatsRow> rows = ofMode(all, counted);
        long decisions = decisions(rows);
        long stopped = sum(rows, r -> STOPPED.contains(r.action()), StatsRow::decisions);
        long challenges = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::decisions);
        long passed = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::passed);
        long blocks = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::decisions);
        long released = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::released);
        long users = reader.distinct(range, tenant, counted, "USER", null);

        OverviewSummary summary = new OverviewSummary(decisions, stopped,
                decisions == 0 ? null : (double) stopped / decisions, challenges, passed, blocks, released);
        // The coverage is of the protected calls, which the nodes count over every mode.
        CoverageCard coverage = coverage(range, tenant, all, metrics);
        Map<String, Long> byAction = new LinkedHashMap<>();
        for (String action : STOPPED) {
            byAction.put(action, sum(rows, r -> action.equals(r.action()), StatsRow::decisions));
        }
        long beforeResponse = sum(rows, r -> STOPPED.contains(r.action()) && "BEFORE_RESPONSE".equals(r.timing()),
                StatsRow::decisions);
        StoppedCard stoppedCard = new StoppedCard(metrics.ratio("stopped", stopped, decisions,
                ZeroTrustConsoleMetrics.NO_DECISIONS), ZeroTrustConsoleMetrics.sharesOf(byAction, stopped),
                metrics.ratio("stoppedBeforeResponse", beforeResponse, stopped, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR));
        LatencyRow wait = latency(range, tenant, counted).get("USER_WAIT");
        ImpactCard impact = new ImpactCard(
                metrics.value("challengesPerUserWeek", users == 0 ? null : challenges / (double) users / range.weeks(),
                        "PER_USER_WEEK", ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ranged("challengePass", passed, challenges, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR),
                userWait(metrics, "userWaitP95", wait, 0.95),
                metrics.ranged("blockRelease", released, blocks, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR));
        long reviewed = sum(rows, StatsRow::decision, r -> r.valid() + r.invalid());
        TrustCard trust = new TrustCard(
                metrics.ratio("modelDecided", sum(rows, r -> r.decision() && "MODEL".equals(r.source()),
                        StatsRow::decisions), decisions, ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ratio("baselineEstablished", sum(rows, StatsRow::decision, StatsRow::established), decisions,
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ranged("reviewValid", sum(rows, StatsRow::decision, StatsRow::valid), reviewed,
                        ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR),
                metrics.ratio("modelLess", sum(rows, r -> r.decision() && "MODEL_LESS".equals(r.source()),
                        StatsRow::decisions), decisions, ZeroTrustConsoleMetrics.NO_DECISIONS));
        List<Share> reasonGroups = reasonGroups(range, tenant, counted);
        return new Overview(header(range, tenant, all, counted), summary, coverage, stoppedCard, impact, trust,
                trend(range, tenant, counted), reasonGroups, alerts(range, tenant, rows, counted, metrics),
                previous(range, tenant, counted, metrics), listed(all));
    }

    private static ListedDecisions listed(List<StatsRow> all) {
        Map<String, Long> byAction = new LinkedHashMap<>();
        for (StatsRow row : all) {
            byAction.merge(row.action(), row.decisions(), Long::sum);
        }
        return new ListedDecisions(decisions(all), byAction);
    }

    /**
     * The four key numbers of the period of the same length just before this one, so each card says how
     * it changed. Read from the same hourly tables, which count whole hours from the hour a period starts in, so the
     * period before ends where that hour starts: an hour is counted in one of the two periods, never in both.
     */
    Previous previous(ZeroTrustConsoleRange range, String tenant, String counted, ZeroTrustConsoleMetrics metrics) {
        Duration length = Duration.between(range.from(), range.to());
        Instant end = range.fromHour().toInstant();
        ZeroTrustConsoleRange before = new ZeroTrustConsoleRange(range.key(), end.minus(length), end);
        List<StatsRow> all = reader.stats(before, tenant);
        List<StatsRow> rows = ofMode(all, counted);
        long decisions = decisions(rows);
        long stopped = sum(rows, r -> STOPPED.contains(r.action()), StatsRow::decisions);
        long challenges = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::decisions);
        long passed = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::passed);
        long model = sum(rows, r -> r.decision() && "MODEL".equals(r.source()), StatsRow::decisions);
        Double coverage = coverage(before, tenant, all, metrics).coverage().value();
        return new Previous(before.period(), coverage, decisions == 0 ? null : (double) stopped / decisions,
                challenges == 0 ? null : (double) passed / challenges, decisions == 0 ? null : (double) model / decisions);
    }

    /**
     * The protected calls that a decision answered, new or still valid. The coverage counts are
     * the nodes' over every tenant and mode, so the rows are of every mode and a tenant's coverage is not shown.
     */
    CoverageCard coverage(ZeroTrustConsoleRange range, String tenant, List<StatsRow> rows,
                          ZeroTrustConsoleMetrics metrics) {
        long technical = sum(rows, r -> !r.decision(), StatsRow::decisions);
        if (tenant != null) {
            return new CoverageCard(metrics.unavailable("coverage", "RATIO", ZeroTrustConsoleMetrics.TENANT_FILTERED),
                    metrics.unavailable("noDecision", "COUNT", ZeroTrustConsoleMetrics.TENANT_FILTERED), List.of());
        }
        Map<String, Long> counts = reader.coverage(range);
        long protectedCalls = counts.getOrDefault("PROTECTED_CALL", 0L);
        long reused = counts.getOrDefault("REUSED", 0L);
        long decided = sum(rows, StatsRow::decision, StatsRow::protectedDecisions);
        Map<String, Long> reasons = new LinkedHashMap<>();
        reasons.put("REUSED", reused);
        counts.forEach((key, count) -> {
            if (key.startsWith("SKIPPED:")) {
                reasons.merge(key.substring("SKIPPED:".length()), count, Long::sum);
            }
        });
        if (technical > 0) {
            reasons.put("TECHNICAL_FAILURE", technical);
        }
        long noDecision = ZeroTrustConsoleMetrics.sum(reasons.values());
        // A decision can land in the period of a call counted before it: the coverage never reads past all.
        long answered = Math.min(protectedCalls, decided + reused);
        return new CoverageCard(metrics.ratio("coverage", answered, protectedCalls, ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.count("noDecision", noDecision), ZeroTrustConsoleMetrics.shares(reasons));
    }

    /**
     * The days of the period by the decisions of the mode counted (every mode's for null), each with the day's coverage,
     * whose counts are of every mode.
     */
    List<DayPoint> trend(ZeroTrustConsoleRange range, String tenant, String counted) {
        return trend(range, tenant, counted, reader.days(range, tenant, null),
                tenant == null ? reader.coverageDays(range) : Map.of());
    }

    private List<DayPoint> trend(ZeroTrustConsoleRange range, String tenant, String counted, List<DayRow> rows,
                                 Map<LocalDate, Map<String, Long>> coverage) {
        Map<LocalDate, long[]> days = new TreeMap<>();
        for (DayRow row : rows) {
            long[] day = days.computeIfAbsent(row.day(), ignored -> new long[13]);
            if (!NO_DECISION.equals(row.action())) {
                // The part of the coverage the day's decisions are, of every mode as the coverage is
                day[12] += row.protectedDecisions();
            }
            if (counted != null && !counted.equals(row.mode())) {
                continue;
            }
            switch (row.action()) {
                case "ALLOW" -> day[0] += row.decisions();
                case "CHALLENGE" -> day[1] += row.decisions();
                case "ESCALATE" -> day[2] += row.decisions();
                case "BLOCK" -> day[3] += row.decisions();
                case NO_DECISION -> day[4] += row.decisions();
                default -> {
                }
            }
            if (!NO_DECISION.equals(row.action())) {
                day[5] += row.decisions();
                day[6] += row.established();
                switch (row.source()) {
                    case "MODEL" -> day[7] += row.decisions();
                    case "ENGINE_CHANGED" -> day[8] += row.decisions();
                    case "MODEL_LESS" -> day[9] += row.decisions();
                    default -> {
                    }
                }
                day[10] += row.passed();
                day[11] += row.tokens();
            }
        }
        // The daily p95 is of the decisions of the mode the other values of the day count.
        Map<LocalDate, long[]> latency = reader.latencyDays(range, tenant, counted, "TOTAL");
        List<DayPoint> points = new ArrayList<>();
        days.forEach((day, n) -> {
            Map<String, Long> counts = coverage.get(day);
            long[] buckets = latency.get(day);
            points.add(new DayPoint(day.toString(), n[0], n[1], n[2], n[3], n[4], n[5] == 0 ? null : (double) n[6] / n[5],
                    n[7], n[8], n[9], n[10], n[11], counts == null ? null : counts.getOrDefault("PROTECTED_CALL", 0L),
                    counts == null ? null : counts.getOrDefault("REUSED", 0L),
                    buckets == null ? null : ZeroTrustConsoleMetrics.percentile(buckets, 0.95), n[12],
                    counts == null ? null : counts.getOrDefault("SKIPPED", 0L)));
        });
        return points;
    }

    /**
     * The stopped decisions whose model gave a reason code, the base the main reasons are shares
     * of (a bundle that gives none, v19, is left out of them).
     */
    long reasoned(ZeroTrustConsoleRange range, String tenant, String mode) {
        long total = 0;
        for (ItemRow row : reader.items(range, tenant, mode, "FIRST_REASON")) {
            if (STOPPED.contains(row.detail())) {
                total += row.counted();
            }
        }
        return total;
    }

    /** The groups of the first reason of the stopped decisions. */
    List<Share> reasonGroups(ZeroTrustConsoleRange range, String tenant, String mode) {
        Map<String, Long> groups = new LinkedHashMap<>();
        for (ItemRow row : reader.items(range, tenant, mode, "FIRST_REASON")) {
            if (STOPPED.contains(row.detail())) {
                groups.merge(groupOf(row.item()), row.counted(), Long::sum);
            }
        }
        return ZeroTrustConsoleMetrics.shares(groups);
    }

    /**
     * The overview's warnings: each is a rule on the period's numbers, with its definition in the
     * messages and the decision list it opens.
     */
    List<Alert> alerts(ZeroTrustConsoleRange range, String tenant, List<StatsRow> rows, String counted,
                       ZeroTrustConsoleMetrics metrics) {
        List<Alert> alerts = new ArrayList<>();
        storeAlert(metrics).ifPresent(alerts::add);
        failureAlert(tenant, metrics).ifPresent(alerts::add);
        // A warning opens the list of what it counted: the decisions of the mode the screen counts.
        String ofMode = counted == null ? "" : "&mode=" + counted;
        long breaches = allowedReview(range, tenant, counted).breaches();
        if (breaches > 0) {
            alerts.add(new Alert("allowedBreaches", "WARN",
                    metrics.message("zt.console.alert.allowedBreaches", breaches + " allowed requests confirmed as "
                            + "breaches", breaches), "/contexa/admin/zero-trust/decisions?action=ALLOW&outcome="
                    + ZeroTrustDecisionOutcomes.Kind.ALLOWED_BREACH_CONFIRMED.name() + ofMode));
        }
        // Each block counted once when no administrator released, kept or evaluated it, a
        // request to be unblocked or not; the list it opens holds the same decisions.
        long unreviewed = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::unreviewedBlocks);
        if (unreviewed > 0) {
            alerts.add(new Alert("unreviewedBlocks", "WARN",
                    metrics.message("zt.console.alert.unreviewedBlocks", unreviewed + " blocks no administrator has "
                            + "reviewed", unreviewed), "/contexa/admin/zero-trust/decisions?action=BLOCK&outcome="
                    + ZeroTrustDecisionRecords.UNREVIEWED + ofMode));
        }
        long decisions = decisions(rows);
        long established = sum(rows, StatsRow::decision, StatsRow::established);
        if (decisions >= 100 && established < 0.7 * decisions) {
            long share = Math.round(100.0 * (decisions - established) / decisions);
            alerts.add(new Alert("baselineNotEstablished", "INFO",
                    metrics.message("zt.console.alert.baselineNotEstablished", share
                            + "% of decisions without an established baseline", share),
                    // A warning opens the decision list it counts.
                    "/contexa/admin/zero-trust/decisions?baseline=" + ZeroTrustDecisionRecords.BASELINE_NOT_ESTABLISHED
                            + ofMode));
        }
        // Only a fact the business records supply: an operator can connect it.
        reader.top(range, tenant, counted, "UNKNOWN_FACT", List.of(DecisionConsoleColumns.UNKNOWN_NOT_INTEGRATED),
                Integer.MAX_VALUE).stream().filter(row -> RECORDED_FACTS.contains(row.item()) && row.counted() > 0)
                .findFirst().ifPresent(unknown -> {
                    String factName = metrics.message("zt.console.fact." + unknown.item(), unknown.item());
                    alerts.add(new Alert("notIntegrated", "INFO",
                            metrics.message("zt.console.alert.notIntegrated", "The fact the model most often lacked: "
                                    + factName, factName, unknown.counted()),
                            "/contexa/admin/zero-trust/trust"));
                });
        return alerts;
    }

    /**
     * What the reviews of the allowed decisions of a period found.
     *
     * @param breaches the allowed requests confirmed as breaches
     * @param wrong    the other allowed decisions their latest evaluation found wrong
     * @param right    those it found right
     */
    private record AllowedReview(long breaches, long wrong, long right) {

        long missed() {
            return breaches + wrong;
        }

        long reviewed() {
            return missed() + right;
        }
    }

    private AllowedReview allowedReview(ZeroTrustConsoleRange range, String tenant, String mode) {
        Map<String, Long> found = new LinkedHashMap<>();
        for (ItemRow row : reader.items(range, tenant, mode, ZeroTrustHourlyStats.ALLOWED_REVIEW)) {
            found.merge(row.item(), row.counted(), Long::sum);
        }
        return new AllowedReview(found.getOrDefault(ZeroTrustHourlyStats.ALLOWED_BREACH, 0L),
                found.getOrDefault(ZeroTrustHourlyStats.ALLOWED_JUDGED_WRONG, 0L),
                found.getOrDefault(ZeroTrustHourlyStats.ALLOWED_JUDGED_RIGHT, 0L));
    }

    /** The reviewed stopped decisions found right: whether too much was stopped, with its 95% range. */
    private static RangedMetric stoppedReview(ZeroTrustConsoleMetrics metrics, List<StatsRow> rows) {
        long valid = sum(rows, r -> STOPPED.contains(r.action()), StatsRow::valid);
        return metrics.ranged("stoppedReviewValid", valid,
                valid + sum(rows, r -> STOPPED.contains(r.action()), StatsRow::invalid),
                ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
    }

    private MetricValue allowedMissed(ZeroTrustConsoleMetrics metrics, ZeroTrustConsoleRange range, String tenant,
                                      String mode) {
        AllowedReview review = allowedReview(range, tenant, mode);
        return metrics.ratio("allowedMissed", review.missed(), review.reviewed(),
                ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
    }

    /**
     * The requests the model did not decide in the last 24 hours, of every mode: those left without a decision, those
     * the product decided without the model, and those asked again in vain. An outage shows in all three, by how long the
     * model took to fail. It is warned of when they rose, and for as long as they are more than the share of failures
     * the adoption criteria accept, so an outage that lasts longer than a day does not fall silent.
     */
    private Optional<Alert> failureAlert(String tenant, ZeroTrustConsoleMetrics metrics) {
        Instant now = clock.instant();
        ZeroTrustConsoleRange today = new ZeroTrustConsoleRange("day", now.minus(Duration.ofHours(24)), now);
        ZeroTrustConsoleRange yesterday = new ZeroTrustConsoleRange("day", today.from().minus(Duration.ofHours(24)),
                today.from());
        Failures failures = failures(today, tenant);
        long before = failures(yesterday, tenant).total();
        boolean risen = failures.total() >= FAILURES_RISEN_BY * Math.max(1, before);
        if (failures.total() < FAILURES_AT_LEAST || !risen
                && failures.ratio() <= properties.getConsole().getAdoption().getMaxModelLessRatio()) {
            return Optional.empty();
        }
        String cause = failures.causes().entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey)
                .orElse("NONE");
        String causeText = metrics.message("zt.console.ui.trust.cause." + cause,
                metrics.message("zt.console.ui.operations.cause." + cause, cause));
        return Optional.of(new Alert("decisionFailures", "WARN",
                metrics.message("zt.console.alert.decisionFailures", failures.total() + " failures to decide in the last "
                                + "24 hours", failures.total(), failures.undecided(), failures.modelLess(),
                        failures.askedAgain(), before, causeText),
                "/contexa/admin/zero-trust/decisions?period=day&action=FAILED"));
    }

    /**
     * What the model did not decide in a period.
     *
     * @param undecided  the requests a technical failure left without a decision
     * @param modelLess  the decisions made without the model
     * @param askedAgain the times such a request was asked again in vain
     * @param decided    every decision, those without the model among them
     */
    private record Failures(long undecided, long modelLess, long askedAgain, long decided, Map<String, Long> causes) {

        long total() {
            return undecided + modelLess + askedAgain;
        }

        /** The failures as a share of every attempt. */
        double ratio() {
            long attempts = undecided + askedAgain + decided;
            return attempts == 0 ? 0 : (double) total() / attempts;
        }
    }

    private Failures failures(ZeroTrustConsoleRange range, String tenant) {
        List<StatsRow> rows = reader.stats(range, tenant);
        Map<String, Long> causes = group(rows, r -> !r.decision() || "MODEL_LESS".equals(r.source()), StatsRow::cause);
        long askedAgain = 0;
        for (ItemRow row : reader.items(range, tenant, null, ZeroTrustHourlyStats.ASKED_AGAIN_FAILED)) {
            askedAgain += row.counted();
            causes.merge(blankAsNone(row.item()), row.counted(), Long::sum);
        }
        return new Failures(sum(rows, r -> !r.decision(), StatsRow::decisions),
                sum(rows, r -> r.decision() && "MODEL_LESS".equals(r.source()), StatsRow::decisions), askedAgain,
                decisions(rows), causes);
    }

    /**
     * A store the requests are decided with that does not answer, or did not in the last 24 hours: the protected calls
     * went on without a decision, which no number of the decisions can show.
     */
    private Optional<Alert> storeAlert(ZeroTrustConsoleMetrics metrics) {
        long undecided = undecidedCalls(clock.instant().minus(Duration.ofHours(24)));
        if (stateStoreDown()) {
            return Optional.of(new Alert("storeDown", "BAD", metrics.message("zt.console.alert.storeDown",
                    "Redis does not answer: protected calls go on without a decision", undecided),
                    "/contexa/admin/zero-trust/operations"));
        }
        return undecided == 0 ? Optional.empty() : Optional.of(new Alert("storeWasDown", "WARN",
                metrics.message("zt.console.alert.storeWasDown", undecided + " protected calls went on without a decision "
                        + "while a store did not answer", undecided), "/contexa/admin/zero-trust/operations"));
    }

    private boolean stateStoreDown() {
        ContexaStores used = stores.get();
        return !standalone && used != null && used.redis().isDown();
    }

    private long undecidedCalls(Instant since) {
        long calls = 0;
        for (String details : reader.undecidedCalls(since)) {
            try {
                calls += objectMapper.readTree(details).path(UndecidedCallsAudit.CALLS).asLong();
            } catch (Exception unreadable) {
                log.error("[ZeroTrustConsole] A record of the calls without a decision could not be read", unreadable);
            }
        }
        return calls;
    }

    // ----- threats and business impact -----

    public Impact impact(String period, String from, String to, String tenant, Locale locale) {
        // The screen reads each item list once
        return reader.screen(() -> impactOf(period, from, to, tenant, locale));
    }

    /** What the blocks in force stopped beside the decisions, or would have stopped in SHADOW; kept for every tenant together. */
    private MetricValue stoppedByStandingBlocks(ZeroTrustConsoleRange range, String tenant, String mode,
                                                ZeroTrustConsoleMetrics metrics) {
        boolean shadow = SHADOW.equals(mode);
        String metric = shadow ? "wouldFollow" : "standingBlocks";
        if (tenant != null) {
            return metrics.unavailable(metric, "COUNT", ZeroTrustConsoleMetrics.TENANT_FILTERED);
        }
        ZeroTrustCoverageCounter.Kind kind = shadow ? ZeroTrustCoverageCounter.Kind.WOULD_STOP
                : ZeroTrustCoverageCounter.Kind.STOPPED_IN_FORCE;
        return metrics.count(metric, reader.coverage(range).getOrDefault(kind.name() + ":BLOCK", 0L));
    }

    private Impact impactOf(String period, String from, String to, String tenant, Locale locale) {
        ZeroTrustConsoleRange range = range(period, from, to);
        ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
        List<StatsRow> all = reader.stats(range, tenant);
        String counted = countedMode(all);
        List<StatsRow> rows = ofMode(all, counted);
        long stopped = sum(rows, r -> STOPPED.contains(r.action()), StatsRow::decisions);
        Map<String, Long> byAction = new LinkedHashMap<>();
        for (String action : STOPPED) {
            byAction.put(action, sum(rows, r -> action.equals(r.action()), StatsRow::decisions));
        }
        Map<String, Long> timing = group(rows, r -> STOPPED.contains(r.action()), StatsRow::timing);
        Map<String, Long> hypotheses = group(rows, r -> STOPPED.contains(r.action()) && !r.hypothesis().isEmpty(),
                StatsRow::hypothesis);
        long explained = ZeroTrustConsoleMetrics.sum(hypotheses.values());
        Map<String, Long> classes = group(rows, r -> STOPPED.contains(r.action()), StatsRow::resourceClass);
        StoppedSide stoppedSide = new StoppedSide(stopped, ZeroTrustConsoleMetrics.sharesOf(byAction, stopped),
                ZeroTrustConsoleMetrics.sharesOf(timing, stopped), explained,
                ZeroTrustConsoleMetrics.sharesOf(hypotheses, explained), ZeroTrustConsoleMetrics.sharesOf(classes, stopped),
                ranked(range, tenant, counted, "FIRST_REASON", STOPPED), ranked(range, tenant, counted, "RESOURCE", STOPPED),
                ranked(range, tenant, counted, "USER", STOPPED), reasoned(range, tenant, counted));

        long challenges = byAction.get("CHALLENGE");
        long passed = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::passed);
        long failed = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::failed);
        long expired = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::expired);
        // The challenges whose owner was mailed a code; a factor without a mailed code counts none.
        long codeRequests = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::codeRequested);
        ChallengeFunnel funnel = new ChallengeFunnel(challenges, metrics.count("codeRequests", codeRequests), passed, failed,
                expired, metrics.ranged("challengePass", passed, challenges, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR));
        long blocks = byAction.get("BLOCK");
        long released = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::released);
        long kept = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::kept);
        // The median time to a release, read from the release buckets of the blocks' hours.
        long[] releases = new long[ZeroTrustConsoleReader.RELEASE_BOUNDS_MINUTES.length + 1];
        for (StatsRow row : rows) {
            if ("BLOCK".equals(row.action())) {
                for (int i = 0; i < releases.length; i++) {
                    releases[i] += row.releases()[i];
                }
            }
        }
        // The median is reported as the bucket it falls in, not as a number read inside it.
        long releasedCounted = 0;
        for (long count : releases) {
            releasedCounted += count;
        }
        BlockOutcome blockOutcome = new BlockOutcome(blocks, released, kept, metrics.bucket("releaseMedian",
                ZeroTrustConsoleMetrics.bucketOf(releases, 0.5), releasedCounted, RELEASE_BUCKET,
                ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR), stoppedByStandingBlocks(range, tenant, counted, metrics));
        LatencyRow wait = latency(range, tenant, counted).get("USER_WAIT");
        List<Double> burden = burden(range, tenant, counted);
        CostSide cost = new CostSide(funnel, userWait(metrics, "userWaitP50", wait, 0.5),
                userWait(metrics, "userWaitP95", wait, 0.95), byAction.get("ESCALATE"), blockOutcome,
                metrics.value("burdenMedianPerWeek", ZeroTrustConsoleMetrics.percentileOf(burden, 0.5), "PER_USER_WEEK",
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.value("burdenP95PerWeek", ZeroTrustConsoleMetrics.percentileOf(burden, 0.95), "PER_USER_WEEK",
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                challengedUsers(range, tenant, counted));
        List<Cell> whenStopped = new ArrayList<>();
        for (long[] cell : reader.stoppedByWeekdayAndBand(range, tenant, counted)) {
            whenStopped.add(new Cell(String.valueOf(cell[0]), String.valueOf(cell[1]), cell[2]));
        }
        Map<String, Long> matrix = new LinkedHashMap<>();
        for (StatsRow row : rows) {
            if (STOPPED.contains(row.action())) {
                matrix.merge(blankAsNone(row.hypothesis()) + '\u0000' + blankAsNone(row.resourceClass()), row.decisions(),
                        Long::sum);
            }
        }
        List<Cell> hypothesisByClass = new ArrayList<>();
        matrix.forEach((key, count) -> {
            String[] parts = key.split("\u0000", -1);
            hypothesisByClass.add(new Cell(parts[0], parts[1], count));
        });
        Map<String, Long> histogram = new LinkedHashMap<>();
        for (String bucket : List.of("0", "1", "2", "3", "4+")) {
            histogram.put(bucket, 0L);
        }
        challengesPerUser(range, tenant, counted).values().forEach(count ->
                histogram.merge(count >= 4 ? "4+" : String.valueOf(count), 1L, Long::sum));
        return new Impact(header(range, tenant, all, counted), stoppedSide, cost, whenStopped, hypothesisByClass,
                ZeroTrustConsoleMetrics.sharesOf(histogram, ZeroTrustConsoleMetrics.sum(histogram.values()))
                        .stream().sorted(Comparator.comparing(share -> share.key())).toList());
    }

    /** The challenges each decided user got in the period, a user without one counted as 0. */
    Map<String, Long> challengesPerUser(ZeroTrustConsoleRange range, String tenant, String mode) {
        Map<String, Long> perUser = new LinkedHashMap<>();
        for (ItemRow row : reader.items(range, tenant, mode, "USER")) {
            perUser.merge(row.item(), "CHALLENGE".equals(row.detail()) ? row.counted() : 0L, Long::sum);
        }
        return perUser;
    }

    /** The challenges each decided user got per week in the period, a user without one counted as 0. */
    List<Double> burden(ZeroTrustConsoleRange range, String tenant, String mode) {
        double weeks = range.weeks();
        return challengesPerUser(range, tenant, mode).values().stream().map(count -> count / weeks)
                .collect(Collectors.toList());
    }

    List<ChallengedUser> challengedUsers(ZeroTrustConsoleRange range, String tenant, String mode) {
        List<ItemRow> top = reader.top(range, tenant, mode, "USER", List.of("CHALLENGE"), TOP);
        if (top.isEmpty()) {
            return List.of();
        }
        Map<String, Long> passed = new LinkedHashMap<>();
        reader.items(range, tenant, mode, "USER_PASSED").forEach(row -> passed.merge(row.item(), row.counted(), Long::sum));
        Map<String, Map<String, Long>> reasons = new LinkedHashMap<>();
        reader.items(range, tenant, mode, "USER_REASON").forEach(row -> reasons
                .computeIfAbsent(row.item(), ignored -> new LinkedHashMap<>()).merge(row.detail(), row.counted(), Long::sum));
        // The trust screen's rule of the latest hour, so both screens read the same status for a user
        Map<String, String> baselines = reader.latestBaselines(range, tenant, mode,
                top.stream().map(ItemRow::item).toList());
        List<ChallengedUser> users = new ArrayList<>();
        for (ItemRow row : top) {
            // The reason the user's challenges cited first most often; a tie goes to the code first in order.
            String mainReason = reasons.getOrDefault(row.item(), Map.of()).entrySet().stream()
                    .sorted(Map.Entry.<String, Long>comparingByValue().reversed()
                            .thenComparing(Map.Entry.comparingByKey()))
                    .map(Map.Entry::getKey).findFirst().orElse(null);
            users.add(new ChallengedUser(row.item(), row.counted(), passed.getOrDefault(row.item(), 0L), mainReason,
                    baselines.get(row.item())));
        }
        return users;
    }

    private List<RankedItem> ranked(ZeroTrustConsoleRange range, String tenant, String mode, String dimension,
                                    List<String> details) {
        List<ItemRow> top = reader.top(range, tenant, mode, dimension, details, TOP);
        if (top.isEmpty()) {
            return List.of();
        }
        Map<String, Map<String, Long>> byDetail = new LinkedHashMap<>();
        for (ItemRow row : reader.items(range, tenant, mode, dimension)) {
            if (details == null || details.contains(row.detail())) {
                byDetail.computeIfAbsent(row.item(), ignored -> new LinkedHashMap<>())
                        .merge(row.detail(), row.counted(), Long::sum);
            }
        }
        List<RankedItem> ranked = new ArrayList<>();
        for (ItemRow row : top) {
            ranked.add(new RankedItem(row.item(), row.counted(), byDetail.getOrDefault(row.item(), Map.of()),
                    "FIRST_REASON".equals(dimension) ? groupOf(row.item()) : null));
        }
        return ranked;
    }

    // ----- trust -----

    public Trust trust(String period, String from, String to, String tenant, Locale locale) {
        // The screen reads each item list once
        return reader.screen(() -> trustOf(period, from, to, tenant, locale));
    }

    private Trust trustOf(String period, String from, String to, String tenant, Locale locale) {
        ZeroTrustConsoleRange range = range(period, from, to);
        ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
        List<StatsRow> all = reader.stats(range, tenant);
        String counted = countedMode(all);
        List<StatsRow> rows = ofMode(all, counted);
        long decisions = decisions(rows);
        long model = sum(rows, r -> r.decision() && "MODEL".equals(r.source()), StatsRow::decisions);
        long engine = sum(rows, r -> r.decision() && "ENGINE_CHANGED".equals(r.source()), StatsRow::decisions);
        long modelLess = sum(rows, r -> r.decision() && "MODEL_LESS".equals(r.source()), StatsRow::decisions);
        SourceSection source = new SourceSection(
                metrics.ratio("modelDecided", model, decisions, ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ratio("engineChanged", engine, decisions, ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ratio("modelLess", modelLess, decisions, ZeroTrustConsoleMetrics.NO_DECISIONS),
                ZeroTrustConsoleMetrics.sharesOf(group(rows, r -> r.decision() && "ENGINE_CHANGED".equals(r.source()),
                        StatsRow::cause), engine),
                ZeroTrustConsoleMetrics.sharesOf(group(rows, r -> r.decision() && "MODEL_LESS".equals(r.source()),
                        StatsRow::cause), modelLess),
                sum(rows, r -> "BLOCK".equals(r.action()) && "MODEL_LESS".equals(r.source()), StatsRow::decisions));

        Map<String, Long> baseline = new LinkedHashMap<>();
        long established = sum(rows, StatsRow::decision, StatsRow::established);
        long provisional = sum(rows, StatsRow::decision, StatsRow::provisional);
        long none = sum(rows, StatsRow::decision, StatsRow::none);
        baseline.put("ESTABLISHED", established);
        baseline.put("PROVISIONAL", provisional);
        baseline.put("NONE", none);
        baseline.put("UNKNOWN", Math.max(0, decisions - established - provisional - none));
        Map<String, Long> context = new LinkedHashMap<>();
        context.put("ENVIRONMENT_ONLY", sum(rows, StatsRow::decision, StatsRow::environment));
        context.put("IDENTITY_AWARE", sum(rows, StatsRow::decision, StatsRow::identity));
        context.put("SCOPE_AWARE", sum(rows, StatsRow::decision, StatsRow::scope));
        context.put("BUSINESS_AWARE", sum(rows, StatsRow::decision, StatsRow::business));
        long withContext = ZeroTrustConsoleMetrics.sum(context.values());
        context.put("UNKNOWN", Math.max(0, decisions - withContext));
        List<UnknownFact> unknown = new ArrayList<>();
        Map<String, Map<String, Long>> unknownFacts = new LinkedHashMap<>();
        reader.items(range, tenant, counted, "UNKNOWN_FACT").forEach(row -> unknownFacts
                .computeIfAbsent(row.item(), ignored -> new LinkedHashMap<>()).merge(row.detail(), row.counted(), Long::sum));
        unknownFacts.forEach((fact, reasons) -> unknown.add(new UnknownFact(fact,
                ZeroTrustConsoleMetrics.sum(reasons.values()), reasons.entrySet().stream()
                .max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(null))));
        unknown.sort(Comparator.comparingLong(UnknownFact::decisions).reversed().thenComparing(UnknownFact::fact));
        EvidenceSection evidence = new EvidenceSection(ZeroTrustConsoleMetrics.sharesOf(baseline, decisions),
                reader.usersWithLatestBaseline(range, tenant, counted, "ESTABLISHED"),
                reader.distinct(range, tenant, counted, "USER", null), ZeroTrustConsoleMetrics.sharesOf(context, decisions),
                unknown.size() > TOP ? unknown.subList(0, TOP) : unknown, userBaselines(range, tenant, counted));

        long challenges = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::decisions);
        long passed = sum(rows, r -> "CHALLENGE".equals(r.action()), StatsRow::passed);
        long blocks = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::decisions);
        long released = sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::released);
        long valid = sum(rows, StatsRow::decision, StatsRow::valid);
        long reviewed = valid + sum(rows, StatsRow::decision, StatsRow::invalid);
        OutcomeSection outcomes = new OutcomeSection(
                metrics.ranged("challengePass", passed, challenges, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR),
                metrics.ranged("blockRelease", released, blocks, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR),
                metrics.ranged("reviewValid", valid, reviewed, ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR),
                stoppedReview(metrics, rows), allowedMissed(metrics, range, tenant, counted),
                ZeroTrustConsoleMetrics.shares(reader.invalidReasons(range, tenant, counted)), reader.reviewPending());

        QualitySection quality = new QualitySection(
                metrics.ratio("corrected", sum(rows, StatsRow::decision, StatsRow::retried), decisions,
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ratio("formatFallback", sum(rows, r -> r.decision() && "MODEL_LESS".equals(r.source())
                        && isResponseFormat(r.cause()), StatsRow::decisions), decisions, ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.ratio("contractFallback", sum(rows, r -> r.decision() && "CONTRACT_FALLBACK".equals(r.cause()),
                        StatsRow::decisions), decisions, ZeroTrustConsoleMetrics.NO_DECISIONS));
        // The daily sources of the decisions beside their shares of the period.
        return new Trust(header(range, tenant, all, counted), source, evidence, outcomes, quality, bundleModels(rows),
                trend(range, tenant, counted));
    }

    /** The users decided on in the period, those without an established baseline first, with their baselines now. */
    private List<UserBaseline> userBaselines(ZeroTrustConsoleRange range, String tenant, String mode) {
        BaselineLearningService learning = baselines.get();
        List<UserBaseline> users = new ArrayList<>();
        for (ZeroTrustConsoleReader.UserDecisions user : reader.usersByBaseline(range, tenant, mode, USER_BASELINES)) {
            String tenantId = user.tenant() == null || user.tenant().isBlank() ? null : user.tenant();
            if (learning == null) {
                users.add(new UserBaseline(user.user(), tenantId, user.status(), user.decisions(), null, null, null,
                        null, null, null, null, null));
                continue;
            }
            BaselineLearningService.PersonalBaselineProgress now = learning.personalBaselineProgress(tenantId, user.user());
            users.add(new UserBaseline(user.user(), tenantId, !now.kept() ? "NONE" : now.established() ? "ESTABLISHED"
                    : "PROVISIONAL", user.decisions(), now.learned(), now.learnedNeeded(), now.dates(),
                    now.datesNeeded(), now.recent(), now.recentNeeded(), now.recentNew(), now.recentNewAllowed()));
        }
        return users;
    }

    /** A fallback for an answer whose action had no usable form. */
    private static boolean isResponseFormat(String cause) {
        return cause != null && (cause.startsWith("ACTION_") || "RESPONSE_FORMAT".equals(cause));
    }

    /**
     * The decisions a prompt version made in the last 90 days, from the hourly table the console screens
     * read: how many, the median decision time, the share asked again, the share whose answer had no usable form or
     * broke the contract (so the engine chose the action), and how many ended in each action.
     */
    public VersionDecisions versionDecisions(String bundleVersion, String tenant) {
        ZeroTrustConsoleRange range = range("quarter", null, null);
        long decisions = 0;
        long retried = 0;
        long malformed = 0;
        Map<String, Long> actions = new LinkedHashMap<>();
        for (StatsRow row : reader.stats(range, tenant)) {
            if (!row.decision() || !bundleVersion.equals(row.bundle())) {
                continue;
            }
            decisions += row.decisions();
            retried += row.retried();
            if (isResponseFormat(row.cause()) || "CONTRACT_FALLBACK".equals(row.cause())) {
                malformed += row.decisions();
            }
            actions.merge(row.action(), row.decisions(), Long::sum);
        }
        Long median = decisions == 0 ? null : ZeroTrustConsoleMetrics.percentile(
                reader.latencyOfBundle(range, tenant, bundleVersion), ZeroTrustConsoleMetrics.HOURLY_LATENCY_BOUNDS, 0.5);
        return new VersionDecisions(bundleVersion, range.from().toString(), decisions, median,
                decisions == 0 ? null : (double) retried / decisions, decisions == 0 ? null : (double) malformed / decisions,
                actions);
    }

    /** The operation metrics of the state of quality, by their keys. */
    public static final List<String> VERSION_RATES = List.of("STOPPED", "CHALLENGE_PASS", "BLOCK_RELEASE",
            "REVIEW_VALID", "RETRY", "MODEL_LESS");

    /** How far back the change of a version is looked for. */
    static final Duration VERSION_CHANGE_LOOKBACK = Duration.ofDays(90);

    /**
     * The operation metrics of the version beside the version it replaced, from the hourly table:
     * the share of decisions that stopped the request, the share of challenges passed, of blocks released, of the
     * reviewed decisions found valid, of decisions asked again, and of decisions set without the model, each with its
     * numerator and denominator, as the trust screen counts them. The change is the one on record; without a record it
     * is the hour after the last hour another version decided in. Only a change within the last 90 days is read; the
     * version's period runs from it for the length of the period asked (a day, a week, 30 or 90 days) or up to now, and
     * the period before it is as long. Without a change the version's period is the period up to now and there is none
     * before.
     *
     * @param takenOverAt   when the version took over the decisions, as recorded; null without a record
     * @param takenOverFrom the version recorded before it; null when the record names none
     * @param onlyTried     the versions that ran on part of the requests alone: they decided, but never were the version
     *                      in use, so none is the one replaced
     */
    public VersionChange versionChange(String version, Instant takenOverAt, String takenOverFrom, Set<String> onlyTried,
                                       String period, String tenant) {
        Instant now = clock.instant();
        ZeroTrustConsoleRange lookback = new ZeroTrustConsoleRange("custom", now.minus(VERSION_CHANGE_LOOKBACK), now);
        Instant firstSeen = null;
        String previous = null;
        Instant previousLast = null;
        for (StatsRow row : reader.stats(lookback, tenant)) {
            if (!row.decision() || row.bundle() == null || row.bundle().isBlank()) {
                continue;
            }
            if (row.bundle().equals(version)) {
                if (row.first() != null && (firstSeen == null || row.first().isBefore(firstSeen))) {
                    firstSeen = row.first();
                }
            }
            else if (row.last() != null && !onlyTried.contains(row.bundle())
                    && (takenOverAt == null || row.first() != null && row.first().isBefore(takenOverAt))
                    && (previousLast == null || row.last().isAfter(previousLast))) {
                previousLast = row.last();
                previous = row.bundle();
            }
        }
        Duration length = periodLength(period);
        if (takenOverAt != null && takenOverFrom != null) {
            previous = takenOverFrom;
        }
        Instant changedAt;
        if (takenOverAt != null) {
            changedAt = previous != null && takenOverAt.isAfter(lookback.from()) ? takenOverAt : null;
        }
        else {
            changedAt = firstSeen != null && previousLast != null ? previousLast.plus(Duration.ofHours(1)) : null;
        }
        if (changedAt != null && changedAt.isAfter(now)) {
            changedAt = now.truncatedTo(ChronoUnit.HOURS);
        }
        Instant afterFrom = changedAt != null ? changedAt : now.minus(length);
        Instant afterTo = changedAt != null && changedAt.plus(length).isBefore(now) ? changedAt.plus(length) : now;
        Instant beforeFrom = changedAt != null ? changedAt.minus(Duration.between(afterFrom, afterTo)) : null;
        long[] after = versionCounts(reader.stats(new ZeroTrustConsoleRange("custom", afterFrom, afterTo), tenant),
                version);
        long[] before = changedAt != null ? versionCounts(reader.stats(new ZeroTrustConsoleRange("custom", beforeFrom,
                changedAt), tenant), previous) : new long[12];
        List<VersionRate> rates = new ArrayList<>();
        for (int index = 0; index < VERSION_RATES.size(); index++) {
            rates.add(new VersionRate(VERSION_RATES.get(index), before[2 * index], before[2 * index + 1],
                    after[2 * index], after[2 * index + 1]));
        }
        return new VersionChange(version, changedAt != null ? previous : null,
                firstSeen != null ? firstSeen.toString() : null, changedAt != null ? changedAt.toString() : null,
                beforeFrom != null ? beforeFrom.toString() : null, changedAt != null ? changedAt.toString() : null,
                afterFrom.toString(), afterTo.toString(), rates);
    }

    /**
     * The six operation metrics of every prompt version that decided in the period, from the hourly
     * table, counted as {@link #versionChange} counts them; the version with the most decisions first.
     */
    public List<VersionPeriod> versionPeriods(Instant from, Instant to, String tenant) {
        List<StatsRow> rows = reader.stats(new ZeroTrustConsoleRange("custom", from, to), tenant);
        Map<String, Instant[]> spans = new TreeMap<>();
        for (StatsRow row : rows) {
            if (!row.decision() || row.bundle() == null || row.bundle().isBlank()) {
                continue;
            }
            Instant[] span = spans.computeIfAbsent(row.bundle(), ignored -> new Instant[2]);
            if (row.first() != null && (span[0] == null || row.first().isBefore(span[0]))) {
                span[0] = row.first();
            }
            if (row.last() != null && (span[1] == null || row.last().isAfter(span[1]))) {
                span[1] = row.last();
            }
        }
        List<VersionPeriod> periods = new ArrayList<>();
        for (Map.Entry<String, Instant[]> span : spans.entrySet()) {
            long[] counts = versionCounts(rows, span.getKey());
            List<PeriodRate> rates = new ArrayList<>();
            for (int index = 0; index < VERSION_RATES.size(); index++) {
                rates.add(new PeriodRate(VERSION_RATES.get(index), counts[2 * index], counts[2 * index + 1]));
            }
            periods.add(new VersionPeriod(span.getKey(), span.getValue()[0] != null ? span.getValue()[0].toString()
                    : null, span.getValue()[1] != null ? span.getValue()[1].toString() : null, counts[1], rates));
        }
        periods.sort(Comparator.comparingLong(VersionPeriod::decisions).reversed());
        return periods;
    }

    /** The length of a period of the screens: a day, 30 or 90 days, else a week. */
    static Duration periodLength(String period) {
        String key = period == null ? "" : period.trim().toLowerCase(Locale.ROOT);
        return switch (key) {
            case "day" -> Duration.ofHours(24);
            case "month" -> Duration.ofDays(30);
            case "quarter" -> Duration.ofDays(90);
            default -> Duration.ofDays(7);
        };
    }

    /** The numerators and denominators of the six metrics of the version's decisions, in the order of the keys. */
    private static long[] versionCounts(List<StatsRow> rows, String version) {
        long[] counts = new long[12];
        for (StatsRow row : rows) {
            if (!row.decision() || version == null || !version.equals(row.bundle())) {
                continue;
            }
            counts[0] += STOPPED.contains(row.action()) ? row.decisions() : 0;
            counts[1] += row.decisions();
            if ("CHALLENGE".equals(row.action())) {
                counts[2] += row.passed();
                counts[3] += row.decisions();
            }
            if ("BLOCK".equals(row.action())) {
                counts[4] += row.released();
                counts[5] += row.decisions();
            }
            counts[6] += row.valid();
            counts[7] += row.valid() + row.invalid();
            counts[8] += row.retried();
            counts[9] += row.decisions();
            counts[10] += "MODEL_LESS".equals(row.source()) ? row.decisions() : 0;
            counts[11] += row.decisions();
        }
        return counts;
    }

    /** Each prompt bundle and model, when it decided and how its decisions came out. */
    List<BundleModelRow> bundleModels(List<StatsRow> rows) {
        Map<String, long[]> counts = new LinkedHashMap<>();
        Map<String, Instant[]> spans = new LinkedHashMap<>();
        for (StatsRow row : rows) {
            if (!row.decision()) {
                continue;
            }
            String key = row.bundle() + '\u0000' + row.model();
            long[] count = counts.computeIfAbsent(key, ignored -> new long[3]);
            count[0] += row.decisions();
            count[1] += STOPPED.contains(row.action()) ? row.decisions() : 0;
            count[2] += "MODEL_LESS".equals(row.source()) ? row.decisions() : 0;
            Instant[] span = spans.computeIfAbsent(key, ignored -> new Instant[2]);
            if (row.first() != null && (span[0] == null || row.first().isBefore(span[0]))) {
                span[0] = row.first();
            }
            if (row.last() != null && (span[1] == null || row.last().isAfter(span[1]))) {
                span[1] = row.last();
            }
        }
        List<BundleModelRow> result = new ArrayList<>();
        counts.forEach((key, count) -> {
            String[] parts = key.split("\u0000", -1);
            Instant[] span = spans.get(key);
            result.add(new BundleModelRow(blankAsNone(parts[0]), blankAsNone(parts[1]),
                    span[0] != null ? span[0].toString() : null,
                    span[1] != null ? span[1].plus(Duration.ofHours(1)).toString() : null, count[0],
                    count[0] == 0 ? null : (double) count[1] / count[0],
                    count[0] == 0 ? null : (double) count[2] / count[0]));
        });
        result.sort(Comparator.comparing(BundleModelRow::from, Comparator.nullsLast(Comparator.naturalOrder())));
        return result;
    }

    // ----- adoption -----

    public Adoption adoption(String tenant, Locale locale) {
        // The screen reads each item list once
        return reader.screen(() -> adoptionOf(tenant, locale));
    }

    private Adoption adoptionOf(String tenant, Locale locale) {
        ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
        SecurityZeroTrustProperties.Adoption criteria = properties.getConsole().getAdoption();
        String mode = modeInEffect();
        // What is weighed is the SHADOW trial: the one that goes on, or the last one from its start to its end.
        Trial trial = trial(mode);
        ZeroTrustConsoleRange range = new ZeroTrustConsoleRange("custom", trial.from(), trial.to());
        List<StatsRow> rows = shadowRows(range, tenant);
        // The record of a prompt version or a model no longer used says nothing of the one that would be enforced:
        // the trial counts from the hour the one in use took over.
        TrialRestart versionChange = null;
        Instant versionSince = versionSince(rows);
        if (versionSince != null) {
            long before = decisions(rows);
            range = new ZeroTrustConsoleRange("custom", versionSince, trial.to());
            rows = shadowRows(range, tenant);
            versionChange = new TrialRestart(versionSince.toString(), before - decisions(rows));
        }
        Instant first = rows.stream().map(StatsRow::first).filter(Objects::nonNull).min(Comparator.naturalOrder())
                .orElse(null);
        long days = first == null ? 0 : Math.max(1, Duration.between(first, trial.to()).toDays());
        long decisions = decisions(rows);
        long model = sum(rows, r -> r.decision() && "MODEL".equals(r.source()), StatsRow::decisions);
        long modelLess = sum(rows, r -> r.decision() && "MODEL_LESS".equals(r.source()), StatsRow::decisions);
        long established = sum(rows, StatsRow::decision, StatsRow::established);
        long business = sum(rows, StatsRow::decision, StatsRow::business);
        List<Double> burden = burden(range, tenant, SHADOW);
        Double burdenP95 = ZeroTrustConsoleMetrics.percentileOf(burden, 0.95);
        LatencyRow wait = latency(range, tenant, SHADOW).get("USER_WAIT");
        Long waitP95 = wait == null ? null : ZeroTrustConsoleMetrics.percentile(wait.buckets(), 0.95);

        List<Criterion> list = new ArrayList<>();
        boolean enough = days >= criteria.getMinObservedDays() && decisions >= criteria.getMinDecisions();
        list.add(new Criterion("observed", metrics.count("observedDecisions", decisions),
                criteria.getMinObservedDays() + "d/" + criteria.getMinDecisions(), enough ? "MET" : "INSUFFICIENT"));
        list.add(ratioCriterion(metrics, "modelDecided", model, decisions, criteria.getMinModelDecidedRatio(), true));
        list.add(ratioCriterion(metrics, "modelLess", modelLess, decisions, criteria.getMaxModelLessRatio(), false));
        list.add(ratioCriterion(metrics, "baselineEstablished", established, decisions,
                criteria.getMinBaselineEstablishedRatio(), true));
        // The stopped decisions alone: the allowed ones a review takes are chosen by their risk, so a range read from
        // both together would hold for neither. What the reviews of the allowed ones missed is shown beside it.
        RangedMetric review = stoppedReview(metrics, rows);
        long reviewed = review.sample();
        long reviewSample = reviewSample(criteria.getMinReviewSample(), criteria.getMinReviewValidLowerBound());
        String reviewStatus = reviewed < reviewSample ? "INSUFFICIENT"
                : review.lower95() != null && review.lower95() >= criteria.getMinReviewValidLowerBound() ? "MET" : "UNMET";
        list.add(new Criterion("reviewValid", new MetricValue(review.metric().key(), review.metric().label(),
                review.metric().description(), review.lower95(), review.metric().numerator(),
                review.metric().denominator(), "RATIO", review.metric().noDataReason()),
                criteria.getMinReviewValidLowerBound() + "/" + reviewSample, reviewStatus));
        list.add(new Criterion("allowedMissed", allowedMissed(metrics, range, tenant, SHADOW), null, "INFO"));
        list.add(new Criterion("burdenP95", metrics.value("burdenP95PerWeek", burdenP95, "PER_USER_WEEK",
                ZeroTrustConsoleMetrics.NO_DECISIONS), String.valueOf(criteria.getMaxBurdenP95PerWeek()),
                burdenP95 == null ? "INSUFFICIENT" : burdenP95 <= criteria.getMaxBurdenP95PerWeek() ? "MET" : "UNMET"));
        list.add(new Criterion("userWaitP95", metrics.value("userWaitP95", waitP95 == null ? null : waitP95.doubleValue(),
                "MILLISECONDS", ZeroTrustConsoleMetrics.NO_SYNCHRONOUS_DECISIONS),
                String.valueOf(criteria.getMaxUserWaitP95Ms()),
                // No synchronous decision: nobody waited, which meets the bound.
                waitP95 == null || waitP95 <= criteria.getMaxUserWaitP95Ms() ? "MET" : "UNMET"));
        list.add(new Criterion("businessContext", metrics.ratio("businessContext", business, decisions,
                ZeroTrustConsoleMetrics.NO_DECISIONS), null, "INFO"));
        int unmet = (int) list.stream().filter(c -> "UNMET".equals(c.status()) || "INSUFFICIENT".equals(c.status()))
                .count();
        // While decisions are enforced there is nothing to recommend: the criteria show the trial before it.
        String verdict = ENFORCE.equals(mode) ? "ENFORCING" : !enough ? "DATA_INSUFFICIENT"
                : unmet > 0 ? "CONDITIONS_UNMET" : "RECOMMENDED";

        long stopped = sum(rows, r -> STOPPED.contains(r.action()), StatsRow::decisions);
        WouldHave wouldHave = new WouldHave(stopped, stoppedByStandingBlocks(range, tenant, SHADOW, metrics),
                reader.distinct(range, tenant, SHADOW, "USER", STOPPED),
                reader.distinct(range, tenant, SHADOW, "USER", List.of("BLOCK")),
                sum(rows, r -> "BLOCK".equals(r.action()), StatsRow::decisions),
                metrics.value("burdenMedianPerWeek", ZeroTrustConsoleMetrics.percentileOf(burden, 0.5), "PER_USER_WEEK",
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.value("burdenP95PerWeek", burdenP95, "PER_USER_WEEK", ZeroTrustConsoleMetrics.NO_DECISIONS));
        // SHADOW's decisions are no coverage of their own, so its days are shown without one.
        return new Adoption(header(range, tenant, rows, SHADOW), verdict, unmet, mode,
                first != null ? first.toString() : null, trial.ended() ? trial.to().toString() : null, days, versionChange,
                list, wouldHave, trend(range, tenant, SHADOW, reader.days(range, tenant, SHADOW), Map.of()),
                modeHistory(), tenant == null ? reader.pastWindows(20) : List.of());
    }

    /** A SHADOW trial: from when to when, and whether it is over. */
    private record Trial(Instant from, Instant to, boolean ended) {
    }

    /**
     * The SHADOW trial the screen weighs. While SHADOW is in effect it runs from the change to it up to now. After it,
     * it is the last one: from the change to SHADOW to the change away from it, so what came later, a time in which
     * SHADOW judged nothing, is not counted as observed. Where the changes were not made in the console, its decisions
     * of the last 90 days bound it.
     */
    private Trial trial(String mode) {
        Instant now = clock.instant();
        Instant earliest = now.minus(Duration.ofDays(90));
        if (SHADOW.equals(mode)) {
            Instant since = modeSince(SHADOW);
            return new Trial(since != null ? since : earliest, now, false);
        }
        Instant from = null;
        Instant to = null;
        for (ModeChange change : modeHistory(50)) {
            // The latest change first: the one away from SHADOW is met before the one to it.
            if (SHADOW.equals(change.to())) {
                from = Instant.parse(change.at());
                break;
            }
            if (SHADOW.equals(change.from())) {
                to = Instant.parse(change.at());
            }
        }
        if (from == null) {
            from = earliest;
        }
        if (to == null || to.isBefore(from)) {
            to = shadowRows(new ZeroTrustConsoleRange("custom", from, now), null).stream().map(StatsRow::last)
                    .filter(Objects::nonNull).max(Comparator.naturalOrder()).map(last -> last.plus(Duration.ofHours(1)))
                    .filter(end -> end.isBefore(now)).orElse(now);
        }
        return new Trial(from, to, true);
    }

    private List<StatsRow> shadowRows(ZeroTrustConsoleRange range, String tenant) {
        return ofMode(reader.stats(range, tenant), SHADOW);
    }

    /**
     * The hour from which only the prompt version and the models in use decided, or null when none was replaced. The
     * version and the model of each analysis are looked at apart: the first analysis may change its model while the
     * second keeps its own. A decision made without the model names what was asked and not what answered, so it says
     * nothing of what was in use.
     */
    static Instant versionSince(List<StatsRow> rows) {
        Map<String, Map<String, Instant[]>> used = new LinkedHashMap<>();
        for (StatsRow row : rows) {
            if (!row.decision() || "MODEL_LESS".equals(row.source()) || row.first() == null || row.last() == null) {
                continue;
            }
            decided(used, "version", row.bundle(), row);
            decided(used, "model of " + row.stage(), row.model(), row);
        }
        return used.values().stream().map(ZeroTrustConsoleService::replacedAt).filter(Objects::nonNull)
                .max(Comparator.naturalOrder()).orElse(null);
    }

    private static void decided(Map<String, Map<String, Instant[]>> used, String kind, String name, StatsRow row) {
        if (name == null || name.isBlank()) {
            return;
        }
        Instant[] span = used.computeIfAbsent(kind, ignored -> new LinkedHashMap<>())
                .computeIfAbsent(name, ignored -> new Instant[] {row.first(), row.last()});
        span[0] = row.first().isBefore(span[0]) ? row.first() : span[0];
        span[1] = row.last().isAfter(span[1]) ? row.last() : span[1];
    }

    /**
     * When the last one was replaced, by the first and last hour each decided in: one that stopped while another that
     * began after it went on. The time is the later of its last hour and the other's first, so a version tried on a part
     * of the users before it took over counts from when the one before it stopped. One that began after another and
     * stopped before it (a trial on a part of the users given up, a second provider) replaced nothing.
     */
    private static Instant replacedAt(Map<String, Instant[]> spans) {
        Instant latest = null;
        for (Instant[] old : spans.values()) {
            List<Instant[]> later = spans.values().stream().filter(other -> other[1].isAfter(old[1])).toList();
            if (later.isEmpty() || later.stream().anyMatch(other -> !other[0].isAfter(old[0]))) {
                continue;
            }
            Instant began = later.stream().map(other -> other[0]).min(Comparator.naturalOrder()).orElseThrow();
            Instant since = began.isAfter(old[1]) ? began : old[1];
            latest = latest == null || since.isAfter(latest) ? since : latest;
        }
        return latest;
    }

    /**
     * The reviewed decisions the review criterion needs: the sample chosen, or as many as reach the lower bound at all
     * when it is larger. With every one of n decisions found valid the 95% lower bound is n / (n + 1.96²), so 30
     * reviews never reach 90%.
     */
    static long reviewSample(int chosen, double lowerBound) {
        if (lowerBound <= 0 || lowerBound >= 1) {
            return chosen;
        }
        long reaching = Math.max(1, (long) Math.floor(lowerBound / (1 - lowerBound) * 1.96 * 1.96));
        while (ZeroTrustConsoleMetrics.wilson(reaching, reaching)[0] < lowerBound) {
            reaching++;
        }
        return Math.max(chosen, reaching);
    }

    private Criterion ratioCriterion(ZeroTrustConsoleMetrics metrics, String key, long numerator, long denominator,
                                     double bound, boolean atLeast) {
        MetricValue value = metrics.ratio(key, numerator, denominator, ZeroTrustConsoleMetrics.NO_DECISIONS);
        String status = value.value() == null ? "INSUFFICIENT"
                : (atLeast ? value.value() >= bound : value.value() <= bound) ? "MET" : "UNMET";
        return new Criterion(key, value, (atLeast ? ">=" : "<=") + bound, status);
    }

    List<ModeChange> modeHistory() {
        return modeHistory(20);
    }

    private List<ModeChange> modeHistory(int limit) {
        List<ModeChange> history = new ArrayList<>();
        for (String[] change : reader.modeChanges(limit)) {
            String previous = null;
            String reason = null;
            try {
                JsonNode details = change[3] != null ? objectMapper.readTree(change[3]) : null;
                previous = details != null && details.hasNonNull("previousMode")
                        ? JsonNodeValues.asText(details.get("previousMode")) : null;
                // Why the operator changed the mode, as the settings screen asked it.
                reason = details != null && details.hasNonNull("reason")
                        ? JsonNodeValues.asText(details.get("reason")) : null;
            } catch (Exception unreadable) {
                log.debug("[ZeroTrustConsole] The details of a mode change could not be read", unreadable);
            }
            history.add(new ModeChange(change[0], previous, change[2], change[1], reason));
        }
        return history;
    }

    // ----- operations -----

    public Operations operations(String period, String from, String to, String tenant, Locale locale) {
        // The screen reads each item list once
        return reader.screen(() -> operationsOf(period, from, to, tenant, locale));
    }

    private Operations operationsOf(String period, String from, String to, String tenant, Locale locale) {
        ZeroTrustConsoleRange range = range(period, from, to);
        ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
        // How the product ran is a matter of every decision, whichever mode it was made in.
        List<StatsRow> rows = reader.stats(range, tenant);
        long decisions = decisions(rows);
        CoverageCard coverage = coverage(range, tenant, rows, metrics);
        SecurityPlaneAgent planeAgent = agent.get();
        Throughput throughput = throughput(range, tenant, metrics, decisions, planeAgent);
        Map<LocalDate, Map<String, Long>> failures = new TreeMap<>();
        for (DayRow row : reader.days(range, tenant, null)) {
            boolean noDecision = NO_DECISION.equals(row.action());
            if (noDecision || "MODEL_LESS".equals(row.source())) {
                String cause = row.cause() == null || row.cause().isEmpty() ? "UNKNOWN" : row.cause();
                failures.computeIfAbsent(row.day(), ignored -> new LinkedHashMap<>())
                        .merge((noDecision ? "NO_DECISION:" : "MODEL_LESS:") + cause, row.decisions(), Long::sum);
            }
        }
        for (ItemDay again : reader.itemDays(range, tenant, ZeroTrustHourlyStats.ASKED_AGAIN_FAILED)) {
            failures.computeIfAbsent(again.day(), ignored -> new LinkedHashMap<>())
                    .merge("ASKED_AGAIN:" + (again.item().isEmpty() ? "UNKNOWN" : again.item()), again.counted(), Long::sum);
        }
        List<FailureDay> failureTrend = new ArrayList<>();
        failures.forEach((day, kinds) -> failureTrend.add(new FailureDay(day.toString(), kinds)));
        List<StageLatency> latency = new ArrayList<>();
        Map<String, LatencyRow> stages = latency(range, tenant, null);
        // The stages of a decision, and the wait of the person a synchronous decision held
        for (String stage : List.of("QUEUE", "PREPARE", "RAG", "MODEL", "PERSIST", "TOTAL", "USER_WAIT")) {
            LatencyRow row = stages.get(stage);
            latency.add(new StageLatency(stage, row == null ? null : ZeroTrustConsoleMetrics.percentile(row.buckets(), 0.5),
                    row == null ? null : ZeroTrustConsoleMetrics.percentile(row.buckets(), 0.95),
                    row == null || row.measured() == 0 ? null : Math.round(row.sumMs() / (double) row.measured()),
                    row == null ? 0 : row.measured()));
        }
        List<Share> histogram = new ArrayList<>();
        LatencyRow total = stages.get("TOTAL");
        String[] bucketKeys = {"<=100ms", "<=250ms", "<=500ms", "<=1s", "<=2s", "<=5s", "<=10s", "<=30s", "<=60s", ">60s"};
        for (int i = 0; i < bucketKeys.length; i++) {
            long count = total == null ? 0 : total.buckets()[i];
            histogram.add(new Share(bucketKeys[i], count,
                    total == null || total.measured() == 0 ? null : (double) count / total.measured()));
        }
        long promptTokens = sum(rows, StatsRow::decision, StatsRow::promptTokens);
        long cachedTokens = sum(rows, StatsRow::decision, StatsRow::cachedTokens);
        long outputTokens = sum(rows, StatsRow::decision, StatsRow::outputTokens);
        long calls = sum(rows, StatsRow::decision, StatsRow::modelCalls);
        SecurityZeroTrustProperties.Console console = properties.getConsole();
        List<DayPoint> trend = trend(range, tenant, null);
        Double cost = null;
        if (console.getPromptTokenPricePerMillion() != null && console.getOutputTokenPricePerMillion() != null) {
            double cachedPrice = console.getCachedPromptTokenPricePerMillion() != null
                    ? console.getCachedPromptTokenPricePerMillion() : console.getPromptTokenPricePerMillion();
            cost = ((promptTokens - cachedTokens) * console.getPromptTokenPricePerMillion()
                    + cachedTokens * cachedPrice + outputTokens * console.getOutputTokenPricePerMillion())
                    / 1_000_000.0 / pricedDays(range, trend);
        }
        Cost costs = new Cost(
                metrics.value("tokensPerDecision", decisions == 0 ? null : (promptTokens + outputTokens) / (double) decisions,
                        "TOKENS", ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.value("callsPerDecision", decisions == 0 ? null : calls / (double) decisions, "CALLS",
                        ZeroTrustConsoleMetrics.NO_DECISIONS),
                metrics.value("costPerDay", cost, "CURRENCY_PER_DAY", ZeroTrustConsoleMetrics.NO_PRICE),
                console.getPriceCurrency());
        List<RankedItem> failedPaths = ranked(range, tenant, null, "FAILED_PATH", null);
        List<HourPoint> hourly = new ArrayList<>();
        reader.hours(range, tenant).forEach((hour, hourCounts) -> hourly.add(new HourPoint(hour.toString(),
                hourCounts[0], hourCounts[1] < 0 ? null : hourCounts[1])));
        return new Operations(header(range, tenant, rows, null),
                components(range, tenant, rows, throughput, stages, planeAgent), throughput, hourly,
                coverage.noDecisionReasons(), failureTrend, failedPaths, latency, histogram, trend,
                costs, bundleModels(rows), ranked(range, tenant, null, "PROVIDER", null), triggers(range, tenant, decisions),
                new Storage(console.getDecisionRetentionDays(), console.getAggregateRetentionDays(), standalone,
                        reader.decisionRowsEstimate(), nextCleanup(console.getRetentionCron())));
    }

    /** The days a period's cost is divided by: those that used tokens, so days before the first decision do not thin it. */
    private static long pricedDays(ZeroTrustConsoleRange range, List<DayPoint> trend) {
        long used = trend.stream().filter(day -> day.tokens() > 0).count();
        return Math.max(1, Math.min(range.days(), used));
    }

    /** The protected calls and the decisions of a minute in the period, and the analyses in the line now. */
    private Throughput throughput(ZeroTrustConsoleRange range, String tenant, ZeroTrustConsoleMetrics metrics,
                                  long decisions, SecurityPlaneAgent planeAgent) {
        Map<String, Long> counts = tenant == null ? reader.coverage(range) : Map.of();
        return new Throughput(
                tenant == null ? metrics.value("protectedPerMinute",
                        counts.getOrDefault("PROTECTED_CALL", 0L) / (double) range.minutes(), "PER_MINUTE", null)
                        : metrics.unavailable("protectedPerMinute", "PER_MINUTE", ZeroTrustConsoleMetrics.TENANT_FILTERED),
                metrics.value("decisionsPerMinute", decisions / (double) range.minutes(), "PER_MINUTE", null),
                planeAgent != null ? planeAgent.analysesInProgress() : null,
                // The headroom is the line's bound less the analyses in it; an unbounded line has none.
                planeAgent != null && planeAgent.analysisLineBound() > 0 && planeAgent.analysisLineBound() < Integer.MAX_VALUE
                        ? planeAgent.analysisLineBound() : null);
    }

    /**
     * The parts of the decision path and their state alone, as the operations screen shows them, for a page that
     * shows the states without the rest of the operations screen (the dashboard). It reads only what the states need.
     */
    public List<Component> components(String period, Locale locale) {
        return reader.screen(() -> {
            ZeroTrustConsoleRange range = range(period, null, null);
            ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(messages, locale);
            List<StatsRow> rows = reader.stats(range, null);
            SecurityPlaneAgent planeAgent = agent.get();
            Throughput throughput = throughput(range, null, metrics, decisions(rows), planeAgent);
            return components(range, null, rows, throughput, latency(range, null, null), planeAgent);
        });
    }

    /** When the retention pass runs next, in the server's zone, or null when its cron cannot be read. */
    String nextCleanup(String cron) {
        try {
            ZonedDateTime next = CronExpression.parse(cron).next(ZonedDateTime.now(clock));
            return next == null ? null : next.toInstant().toString();
        } catch (IllegalArgumentException | NullPointerException unreadable) {
            log.debug("[ZeroTrustConsole] The retention cron {} cannot be read", cron);
            return null;
        }
    }

    /** The decisions by what started their analysis, as shares of the decisions. */
    private List<Share> triggers(ZeroTrustConsoleRange range, String tenant, long decisions) {
        Map<String, Long> counts = new LinkedHashMap<>();
        reader.items(range, tenant, null, "TRIGGER").forEach(row -> counts.merge(row.item(), row.counted(), Long::sum));
        return ZeroTrustConsoleMetrics.sharesOf(counts, decisions);
    }

    /**
     * The path a decision takes and the state of each part. A part nothing records says so; a
     * state is GOOD, WARN, BAD or UNKNOWN.
     */
    List<Component> components(ZeroTrustConsoleRange range, String tenant, List<StatsRow> rows, Throughput throughput,
                               Map<String, LatencyRow> stages, SecurityPlaneAgent planeAgent) {
        List<Component> components = new ArrayList<>();
        Double perMinute = throughput.protectedPerMinute().value();
        components.add(new Component("PROTECTED_CALLS", perMinute == null ? "UNKNOWN" : "GOOD",
                perMinute == null ? null : String.valueOf(perMinute), throughput.protectedPerMinute().noDataReason()));
        if (planeAgent != null) {
            int inLine = planeAgent.analysesInProgress();
            int bound = planeAgent.analysisLineBound();
            String status = bound > 0 && bound < Integer.MAX_VALUE && inLine >= 0.8 * bound ? "WARN" : "GOOD";
            components.add(new Component("ANALYSIS_LINE", status,
                    inLine + "/" + (bound == Integer.MAX_VALUE ? "-" : String.valueOf(bound)), null));
        } else {
            components.add(new Component("ANALYSIS_LINE", "UNKNOWN", null, ZeroTrustConsoleMetrics.NOT_RECORDED));
        }
        // The past records the analysis searched, measured by their stage time as the store is.
        LatencyRow past = stages.get("RAG");
        Long pastMs = past == null ? null : ZeroTrustConsoleMetrics.percentile(past.buckets(), 0.5);
        components.add(new Component("PAST_RECORDS", pastMs == null ? "UNKNOWN" : "GOOD",
                pastMs == null ? null : String.valueOf(pastMs), pastMs != null ? null
                : decisions(rows) == 0 ? ZeroTrustConsoleMetrics.NO_DECISIONS : ZeroTrustConsoleMetrics.NOT_MEASURED));
        long decisions = decisions(rows);
        Failures failures = failures(range, tenant);
        String modelStatus = decisions + failures.total() == 0 ? "UNKNOWN"
                : failures.ratio() > properties.getConsole().getAdoption().getMaxModelLessRatio() ? "WARN" : "GOOD";
        components.add(new Component("MODEL", modelStatus, String.valueOf(failures.total()), null));
        LatencyRow persist = stages.get("PERSIST");
        Long persistMs = persist == null ? null : ZeroTrustConsoleMetrics.percentile(persist.buckets(), 0.5);
        // Without a measured store time the reason is that the period had no decision, or that its decisions were
        // stored before the time was recorded.
        components.add(new Component("DECISION_STORE", persistMs == null ? "UNKNOWN" : "GOOD",
                persistMs == null ? null : String.valueOf(persistMs), persistMs != null ? null
                : decisions == 0 ? ZeroTrustConsoleMetrics.NO_DECISIONS : ZeroTrustConsoleMetrics.NOT_MEASURED));
        // Without Redis no action in force can be read, and every protected call goes on without a decision.
        boolean down = stateStoreDown();
        components.add(new Component("STATE_STORE", standalone ? "WARN" : down ? "BAD" : "GOOD",
                standalone ? "MEMORY" : down ? "REDIS_DOWN" : "REDIS", null));
        Instant computed = reader.lastComputed();
        long interval = Math.max(60_000L, properties.getConsole().getAggregationIntervalMs());
        String aggregation = computed == null ? "UNKNOWN"
                : Duration.between(computed, clock.instant()).toMillis() > 5 * interval ? "WARN" : "GOOD";
        components.add(new Component("AGGREGATION", aggregation, computed == null ? null : computed.toString(),
                computed == null ? ZeroTrustConsoleMetrics.NOT_RECORDED : null));
        return components;
    }

    // ----- helpers -----

    private Map<String, LatencyRow> latency(ZeroTrustConsoleRange range, String tenant, String mode) {
        Map<String, LatencyRow> stages = new LinkedHashMap<>();
        reader.latency(range, tenant, mode).forEach(row -> stages.put(row.stage(), row));
        return stages;
    }

    private MetricValue userWait(ZeroTrustConsoleMetrics metrics, String key, LatencyRow wait, double p) {
        Long value = wait == null ? null : ZeroTrustConsoleMetrics.percentile(wait.buckets(), p);
        return metrics.value(key, value == null ? null : value.doubleValue(), "MILLISECONDS",
                ZeroTrustConsoleMetrics.NO_SYNCHRONOUS_DECISIONS);
    }

    static long decisions(List<StatsRow> rows) {
        return sum(rows, StatsRow::decision, StatsRow::decisions);
    }

    static long sum(List<StatsRow> rows, Predicate<StatsRow> filter, ToLongFunction<StatsRow> value) {
        long total = 0;
        for (StatsRow row : rows) {
            if (filter.test(row)) {
                total += value.applyAsLong(row);
            }
        }
        return total;
    }

    private static Map<String, Long> group(List<StatsRow> rows, Predicate<StatsRow> filter,
                                           Function<StatsRow, String> key) {
        Map<String, Long> groups = new LinkedHashMap<>();
        for (StatsRow row : rows) {
            if (filter.test(row)) {
                groups.merge(blankAsNone(key.apply(row)), row.decisions(), Long::sum);
            }
        }
        return groups;
    }

    /** The group a reason code belongs to in the output contract, or OTHER. */
    static String groupOf(String code) {
        return SecurityDecisionOutputContractV4.REASON_CODES.stream()
                .filter(reasonCode -> reasonCode.code().equals(code))
                .map(reasonCode -> reasonCode.group().name())
                .findFirst().orElse("OTHER");
    }

    private static String blankAsNone(String value) {
        return value == null || value.isBlank() ? "NONE" : value;
    }
}
