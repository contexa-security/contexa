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


import java.util.List;
import java.util.Map;

/**
 * What the Zero Trust console's screens receive. Every number is a {@link MetricValue}: its name,
 * its definition, its value and, for a ratio, its numerator and denominator, or the reason it has no value.
 */
public final class ZeroTrustConsoleDtos {

    private ZeroTrustConsoleDtos() {
    }

    /**
     * A number with its definition: its name and what it counts, its value, its numerator and
     * denominator for a ratio, its unit, and the reason it has none when no value can be given.
     */
    public record MetricValue(String key, String label, String description, Double value, Long numerator,
                              Long denominator, String unit, String noDataReason) {
    }

    /** The period a screen reads: its key (day, week, month, quarter, custom) and its bounds. */
    public record Period(String key, String from, String to) {
    }

    /**
     * The band above every screen.
     *
     * @param countedMode the mode whose decisions the screen's numbers count; null where they count every mode's
     * @param otherModes  the decisions of the period the numbers leave out, by the mode they were made in
     * @param versionInUse the prompt version decisions are made with now; null where it is not known. The bundles are
     *                     those that decided in the period
     */
    public record Header(Period period, String mode, String modeSince, long decisions, long users,
                         List<Share> bundles, List<Share> models, boolean standalone, String tenant,
                         String countedMode, List<ModeDecisions> otherModes, String versionInUse) {
    }

    /** The decisions made in a mode, and those among them that stopped, or in SHADOW would have stopped, their request. */
    public record ModeDecisions(String mode, long decisions, long stopped) {
    }

    /** A ratio with its 95% range (Wilson) and the sample it was read from. */
    public record RangedMetric(MetricValue metric, Double lower95, Double upper95, long sample) {
    }

    /** A part of a whole: its key, its count and its share of the whole (null when the whole is empty). */
    public record Share(String key, long count, Double ratio) {
    }

    /**
     * One day of the decision trend: the decisions by action, the technical failures, the share with an established
     * baseline, who set the action, the step-ups passed, the tokens, the coverage counts (null when a tenant is
     * chosen), the 95th percentile of the decision time and the decisions of protected calls (the coverage's part).
     */
    public record DayPoint(String day, long allow, long challenge, long escalate, long block, long noDecision,
                           Double baselineEstablished, long model, long engineChanged, long modelLess, long passed,
                           long tokens, Long protectedCalls, Long reused, Long totalP95Ms, long protectedDecisions,
                           Long skipped) {
    }

    /** One cell of a matrix: its row, its column and its count. */
    public record Cell(String row, String column, long count) {
    }

    /** One hour of the throughput. */
    public record HourPoint(String hour, long decisions, Long protectedCalls) {
    }

    /** One component a decision passes through, its state (GOOD, WARN, BAD, UNKNOWN) and what it says. */
    public record Component(String key, String status, String value, String noDataReason) {
    }

    /** A rule-made warning of the overview: its key, its severity, its sentence and the decision list it opens. */
    public record Alert(String key, String severity, String message, String link) {
    }

    /** A ranked item: a user, a resource, a reason or a fact, and what it counts. */
    public record RankedItem(String item, long count, Map<String, Long> byDetail, String note) {
    }

    // ----- overview -----

    public record Overview(Header header, OverviewSummary summary, CoverageCard coverage, StoppedCard stopped,
                           ImpactCard impact, TrustCard trust, List<DayPoint> trend, List<Share> stopReasonGroups,
                           List<Alert> alerts, Previous previous, ListedDecisions listed) {
    }

    /**
     * What the decision list holds for the period, which shows every mode's decisions: how many, and how many by the
     * action, NO_DECISION for the requests a technical failure left without one.
     */
    public record ListedDecisions(long decisions, Map<String, Long> byAction) {
    }

    /**
     * The key numbers of the period of the same length before this one, for the change beside each; a
     * number without a denominator in that period is null.
     */
    public record Previous(Period period, Double coverage, Double stopped, Double challengePass, Double modelDecided) {
    }

    /** The numbers the overview's sentence is made of. */
    public record OverviewSummary(long decisions, long stopped, Double stoppedRatio, long challenges,
                                  long challengesPassed, long blocks, long blocksReleased) {
    }

    public record CoverageCard(MetricValue coverage, MetricValue noDecision, List<Share> noDecisionReasons) {
    }

    public record StoppedCard(MetricValue stopped, List<Share> byAction, MetricValue beforeResponse) {
    }

    public record ImpactCard(MetricValue challengesPerUserWeek, RangedMetric challengePass, MetricValue userWaitP95,
                             RangedMetric blockRelease) {
    }

    public record TrustCard(MetricValue modelDecided, MetricValue baselineEstablished, RangedMetric reviewValid,
                            MetricValue modelLess) {
    }

    // ----- threats and business impact -----

    /**
     * @param whenStopped       the stopped decisions by weekday (1 Monday to 7 Sunday) and four-hour band (0 to 5)
     * @param hypothesisByClass the stopped decisions by most likely explanation and resource class
     * @param burdenHistogram   the decided users by the step-ups they got in the period: 0, 1, 2, 3, 4 or more
     */
    public record Impact(Header header, StoppedSide stopped, CostSide cost, List<Cell> whenStopped,
                         List<Cell> hypothesisByClass, List<Share> burdenHistogram) {
    }

    public record StoppedSide(long stopped, List<Share> byAction, List<Share> timing, long explained,
                              List<Share> hypotheses, List<Share> resourceClasses, List<RankedItem> topReasons,
                              List<RankedItem> topResources, List<RankedItem> topUsers, long reasoned) {
    }

    public record CostSide(ChallengeFunnel challenges, MetricValue userWaitP50, MetricValue userWaitP95,
                           long escalations, BlockOutcome blocks, MetricValue burdenMedianPerWeek,
                           MetricValue burdenP95PerWeek, List<ChallengedUser> topChallengedUsers) {
    }

    public record ChallengeFunnel(long required, MetricValue codeRequests, long passed, long failed, long expired,
                                  RangedMetric passRate) {
    }

    /**
     * The blocks with what came of them; the release median is the release time bucket it falls in (unit
     * {@code RELEASE_BUCKET}, the value its index, the numerator the releases it was read from).
     *
     * @param standing the requests a block in force stopped without a decision of their own; for the decisions of
     *                 SHADOW, the protected calls it would have stopped
     */
    public record BlockOutcome(long blocks, long released, long kept, MetricValue releaseMedian, MetricValue standing) {
    }

    public record ChallengedUser(String user, long challenges, long passed, String mainReason, String baseline) {
    }

    /** A user's challenges of the period and the moment of the latest one. */
    public record UserChallenges(String user, long challenges, String lastAt) {
    }

    // ----- trust -----

    public record Trust(Header header, SourceSection source, EvidenceSection evidence, OutcomeSection outcomes,
                        QualitySection quality, List<BundleModelRow> changes, List<DayPoint> trend) {
    }

    public record SourceSection(MetricValue model, MetricValue engineChanged, MetricValue modelLess,
                                List<Share> engineCauses, List<Share> modelLessCauses, long modelLessBlocks) {
    }

    public record EvidenceSection(List<Share> baseline, long usersEstablished, long users, List<Share> context,
                                  List<UnknownFact> unknownFacts, List<UserBaseline> userBaselines) {
    }

    /**
     * One user's baseline now, beside what an established one needs, and the decisions made on the user in the period.
     * The numbers are null where the baselines cannot be read; the status is then the one of the user's latest decision.
     *
     * @param dates            the dates it learned on; null for a baseline stored before its dates were kept
     * @param recentNew        the learnings among the {@code recent} last ones that brought a value it had not seen
     * @param recentNewAllowed the most of them an established baseline may have
     */
    public record UserBaseline(String user, String tenant, String status, long decisions, Long learned,
                               Integer learnedNeeded, Integer dates, Integer datesNeeded, Integer recent,
                               Integer recentNeeded, Integer recentNew, Integer recentNewAllowed) {
    }

    public record UnknownFact(String fact, long decisions, String reason) {
    }

    /**
     * @param reviewValid        every reviewed decision; those chosen for a review are no random sample of the decisions
     * @param stoppedReviewValid the reviewed stopped decisions alone, whose review says whether too much was stopped
     * @param allowedMissed      the reviewed allowed decisions confirmed as breaches or found wrong
     */
    public record OutcomeSection(RangedMetric challengePass, RangedMetric blockRelease, RangedMetric reviewValid,
                                 RangedMetric stoppedReviewValid, MetricValue allowedMissed,
                                 List<Share> invalidReasons, long reviewPending) {
    }

    public record QualitySection(MetricValue corrected, MetricValue formatFallback, MetricValue contractFallback) {
    }

    /** One prompt bundle and model, the period it decided in and how its decisions came out. */
    /**
     * The decisions of one prompt version since {@code from}: how many, the median decision time, the
     * share asked again and the share of no usable answer (null without decisions), and the decisions per action.
     */
    public record VersionDecisions(String version, String from, long decisions, Long medianMs, Double retriedRatio,
                                   Double malformedRatio, Map<String, Long> actions) {
    }

    public record BundleModelRow(String bundle, String model, String from, String to, long decisions,
                                 Double stoppedRatio, Double modelLessRatio) {
    }

    /**
     * The operation metrics of a prompt version beside those of the version it replaced, over two
     * periods of the same length on either side of the change, from the hourly table.
     *
     * @param version         the version asked about
     * @param previousVersion the version that decided before it, or null when no other decided in the 90 days
     * @param firstSeen       the first hour the version decided in, within the 90 days, or null when it did not
     * @param changedAt       the hour the version took over (the hour after the previous one last decided), or null
     * @param beforeFrom      the start of the period before the change, or null without a change
     * @param afterFrom       the start of the period of the version (from the change, else the period up to now)
     * @param rates           the six metrics, each with its numerator and denominator on either side
     */
    public record VersionChange(String version, String previousVersion, String firstSeen, String changedAt,
                                String beforeFrom, String beforeTo, String afterFrom, String afterTo,
                                List<VersionRate> rates) {
    }

    /**
     * One operation metric of a version change: its numerator and denominator before the change (the previous
     * version's decisions) and after it (the version's).
     */
    public record VersionRate(String key, long beforeEvents, long beforeTrials, long afterEvents, long afterTrials) {
    }

    /**
     * The operation metrics of one prompt version over a period of the quality report, from the
     * hourly table, counted as the version change counts them.
     *
     * @param firstHour the first hour the version decided in within the period
     * @param lastHour  the last hour it decided in within the period
     * @param decisions the decisions it made in the period
     * @param rates     the six metrics of {@link VersionChange}, each with its numerator and denominator
     */
    public record VersionPeriod(String version, String firstHour, String lastHour, long decisions,
                                List<PeriodRate> rates) {
    }

    /** One operation metric of a version over a period: its numerator and denominator. */
    public record PeriodRate(String key, long events, long trials) {
    }

    // ----- decision records -----

    public record DecisionPage(List<DecisionRow> rows, String nextCursor) {
    }

    public record DecisionRow(String observationId, String createdAt, String user, String resource, String method,
                              String resourceClass, String action, String source, String hypothesis, String firstReason,
                              String firstReasonGroup, String outcome, Long totalMs, String mode, String actor,
                              String path) {
    }

    /**
     * One decision.
     *
     * @param source             who set the action; null for a request that got no decision
     * @param sameRequest        the other judgements of the request
     * @param shadowBlockStands  whether SHADOW is on and still remembers this block, so its user is not decided on again
     * @param learningReversedAt when what the request taught was taken back; null when it was not
     * @param breachStillLearned whether the request was confirmed a breach and what it or its session taught still stands
     */
    public record DecisionDetail(String observationId, String requestId, String createdAt, String mode, String actor,
                                 String action, String proposedAction, String source, String cause, String timing,
                                 Long totalMs, String bundle, String model, boolean explained, String conclusion,
                                 List<ReasonView> reasons, String modelReason, List<Map<String, Object>> hypotheses,
                                 List<Map<String, Object>> deviations, Map<String, Object> unknown,
                                 String baselineStatus, String contextLevel, List<OutcomeView> outcomes,
                                 Map<String, Long> timings, Long auditId, String packageId, boolean inReview,
                                 String user, String resource, String resourceClass, String engineReason,
                                 boolean usualKept, List<Map<String, Object>> ruleBreaches, String reviewReason,
                                 boolean standalone, String stage, Integer modelCalls, Long promptTokens,
                                 Long outputTokens, Boolean retried, Long baselineLearned, Integer baselineDays,
                                 boolean learned, Integer bundleNumber, String attempt,
                                 List<RequestDecision> sameRequest, boolean shadowBlockStands,
                                 String learningReversedAt, boolean breachStillLearned) {
    }

    /**
     * Another judgement of a decision's request.
     *
     * @param attempt FIRST, AGAIN (asked again after a failure), or TIMEOUT and REJECTED for a try without an action
     */
    public record RequestDecision(String observationId, String createdAt, String action, String source, String attempt) {
    }

    /**
     * A reason with the fact it cites: the fact's value as the engine gave it to the model, and in words of the
     * request's language (the role scope's codes read by their words).
     */
    public record ReasonView(int rank, String code, String group, String fact, String factName, String factValue,
                             String factText) {
    }

    public record OutcomeView(String kind, String at, String actor, String note, String reason) {
    }

    /** A page of the review queue, the oldest sample day last, and the entries waiting in all. */
    public record ReviewPage(List<ReviewItem> items, String nextCursor, long pending) {
    }

    /** @param path the path of the request, null when it named none */
    public record ReviewItem(String observationId, String sampleDay, String createdAt, String user, String resource,
                             String action, String hypothesis, String firstReason, String reason, String method,
                             String path) {
    }

    /** An administrator's evaluation of a decision. */
    public record Evaluation(Boolean valid, String reason, String note) {
    }

    /**
     * @param observedAgain whether the block SHADOW remembered was lifted, so its user is decided on again
     * @param blockStands   whether the block SHADOW remembered stands on
     * @param liftFailed    whether the block was found wrong and the store of SHADOW did not let it be lifted
     */
    public record EvaluationSaved(String outcomeId, String observationId, String kind, boolean observedAgain,
                                  boolean blockStands, boolean liftFailed) {
    }

    /** A block SHADOW remembered, ended by an administrator, kept as an outcome of its decision. */
    public record ObservedAgain(String outcomeId, String observationId) {
    }

    /**
     * The outcome that the request a decision allowed was a breach, kept on its decision.
     *
     * @param already         whether the decision had the outcome already, which is then the one returned
     * @param reversed        how many allowed requests, the breach and those of its session, stopped being the user's
     *                        usual behaviour now
     * @param learningReversed whether all of them did; false when a store failed and some still are
     */
    public record BreachConfirmed(String outcomeId, String observationId, String requestId, boolean already,
                                  int reversed, boolean learningReversed) {
    }

    // ----- adoption -----

    /**
     * @param trend the SHADOW decisions of each day: what would have been stopped, and the share with an established
     *              baseline, from which the screen reads how the baseline grows
     */
    /**
     * @param verdict       ENFORCING while decisions are enforced; the criteria then show the SHADOW trial before it
     * @param observedUntil when the trial shown ended; null while SHADOW goes on
     * @param versionChange the change of the prompt version or the model the trial counts from; null for none
     * @param pastWindows   the measuring windows the AI monitor's reset closed, newest first
     */
    public record Adoption(Header header, String verdict, int unmet, String observedMode, String observedSince,
                           String observedUntil, long observedDays, TrialRestart versionChange, List<Criterion> criteria,
                           WouldHave wouldHave, List<DayPoint> trend, List<ModeChange> modeHistory,
                           List<PastWindow> pastWindows) {
    }

    /** When the prompt version or the model of a SHADOW trial was replaced, and the decisions before it, not counted. */
    public record TrialRestart(String since, long earlierDecisions) {
    }

    /**
     * A measuring window the AI monitor kept when an operator restarted it: its span, its decisions, its failure and
     * timeout shares, its p95 and the readiness it found. The windows stop with the reset; the ones
     * kept stay readable.
     */
    public record PastWindow(String startedAt, String endedAt, long decisions, Double failureRate, Double timeoutRate,
                             Double p95LatencyMs, String recommendation, String closedBy, String reason) {
    }

    /** One criterion: what it measures now, the recommended bound and whether it is met. */
    public record Criterion(String key, MetricValue current, String threshold, String status) {
    }

    /**
     * What SHADOW would have stopped had it been ENFORCE.
     *
     * @param stopped  the decisions that would have stopped their request
     * @param followed the later requests of a user a block stood on: ENFORCE stops them by that block, without a
     *                 decision of their own (the nodes' count over every tenant)
     * @param blocks   the block decisions of the accounts that would have been blocked, as the decision list holds them
     */
    public record WouldHave(long stopped, MetricValue followed, long users, long blockedAccounts, long blocks,
                            MetricValue burdenMedianPerWeek, MetricValue burdenP95PerWeek) {
    }

    public record ModeChange(String at, String from, String to, String by, String reason) {
    }

    // ----- operations -----

    /**
     * @param providers the decisions by the provider that answered, with its models
     * @param triggers  the decisions by what started their analysis: a protected method, an AuthZEN evaluation (5-2 ②)
     */
    public record Operations(Header header, List<Component> components, Throughput throughput,
                             List<HourPoint> hourly, List<Share> noDecisionReasons, List<FailureDay> failureTrend,
                             List<RankedItem> failedPaths, List<StageLatency> latency, List<Share> analysisTimeBuckets,
                             List<DayPoint> trend, Cost cost, List<BundleModelRow> usage, List<RankedItem> providers,
                             List<Share> triggers, Storage storage) {
    }

    /** The calls and decisions per minute, the analyses in line and the most the line holds (null: no bound). */
    public record Throughput(MetricValue protectedPerMinute, MetricValue decisionsPerMinute, Integer inLine,
                             Integer lineBound) {
    }

    public record FailureDay(String day, Map<String, Long> byKind) {
    }

    /** @param averageMs the stage's mean, from the summed times; null when nothing was measured */
    public record StageLatency(String stage, Long p50Ms, Long p95Ms, Long averageMs, long measured) {
    }

    public record Cost(MetricValue tokensPerDecision, MetricValue callsPerDecision, MetricValue costPerDay,
                       String currency) {
    }

    /**
     * How long the rows are kept, about how many decision rows there are (the database's estimate, no count of the
     * table) and when the next retention pass runs.
     */
    public record Storage(int decisionRetentionDays, int aggregateRetentionDays, boolean standalone, Long decisionRows,
                          String nextCleanup) {
    }
}
