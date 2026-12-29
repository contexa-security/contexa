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

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.UndecidedCallsAudit;
import io.contexa.contexacore.monitoring.ai.DecisionConsoleColumns;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustHourlyStats;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.PastWindow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.UserChallenges;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcOperations;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Supplier;

/**
 * Reads the console's hourly tables: the screens read these and nothing else, so a period of
 * millions of decisions is read from a few thousand rows. Every query takes the period's hours and, when the screen is
 * filtered by one, the tenant.
 */
final class ZeroTrustConsoleReader {

    /** One group of the hourly decision table, summed over the period. */
    record StatsRow(String mode, String action, String source, String cause, String stage, String hypothesis,
                    String resourceClass, String actor, String timing, String bundle, String model, long decisions,
                    long protectedDecisions, long established, long provisional, long none, long environment, long identity, long scope,
                    long business, long unknownFacts, long retried, long latencySum, long promptTokens,
                    long cachedTokens, long outputTokens, long modelCalls, long passed, long failed, long expired,
                    long unblockRequested, long released, long kept, long valid, long invalid, Instant first,
                    Instant last, long[] releases, long codeRequested, long unreviewedBlocks) {

        boolean decision() {
            return !ZeroTrustConsoleService.NO_DECISION.equals(action);
        }
    }

    /** The upper bounds of the release time buckets of the hourly table, in minutes, and one past the last. */
    static final long[] RELEASE_BOUNDS_MINUTES = {15, 30, 60, 120, 240, 480, 1_440, 4_320, 10_080};

    /** One item of a ranked list and one of its details, summed over the period. */
    record ItemRow(String item, String detail, long counted) {
    }

    /** A stage's latency buckets, summed over the period. */
    record LatencyRow(String stage, long measured, long sumMs, long[] buckets) {
    }

    /** One day, action, source, cause and mode of the trend. */
    record DayRow(LocalDate day, String action, String source, String cause, long decisions, long established,
                  long passed, long tokens, long protectedDecisions, String mode) {
    }

    /** One item of a dimension on one day. */
    record ItemDay(LocalDate day, String item, long counted) {
    }

    private final Supplier<JdbcOperations> jdbc;

    /**
     * What one screen already read. A screen of a long period asks the same per-user items several times (the
     * band's users, the ranked users, the challenges per user, the burden); each is read once per screen.
     */
    private final ThreadLocal<Map<List<Object>, Object>> screenReads = new ThreadLocal<>();

    ZeroTrustConsoleReader(Supplier<JdbcOperations> jdbc) {
        this.jdbc = jdbc == null ? () -> null : jdbc;
    }

    JdbcOperations jdbc() {
        return jdbc.get();
    }

    /** One screen's answer, its item reads made once each; a screen inside another shares the outer's reads. */
    <T> T screen(Supplier<T> answer) {
        if (screenReads.get() != null) {
            return answer.get();
        }
        screenReads.set(new HashMap<>());
        try {
            return answer.get();
        } finally {
            screenReads.remove();
        }
    }

    @SuppressWarnings("unchecked")
    private <T> T read(List<Object> key, Supplier<T> query) {
        Map<List<Object>, Object> reads = screenReads.get();
        if (reads == null) {
            return query.get();
        }
        Object known = reads.get(key);
        if (known != null) {
            return (T) known;
        }
        T value = query.get();
        reads.put(key, value);
        return value;
    }

    private static List<Object> key(String what, ZeroTrustConsoleRange range, String tenant, String mode,
                                    String dimension) {
        return Arrays.asList(what, String.valueOf(range.fromHour()), String.valueOf(range.toTimestamp()), tenant, mode,
                dimension);
    }

    /** The groups of the hourly decision table in the period, of every mode. Read once per screen. */
    List<StatsRow> stats(ZeroTrustConsoleRange range, String tenant) {
        return read(key("stats", range, tenant, null, null), () -> readStats(range, tenant));
    }

    private List<StatsRow> readStats(ZeroTrustConsoleRange range, String tenant) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String tenantClause = tenantClause(tenant, args);
        return operations.query("""
                SELECT decision_boundary_mode, final_action, decision_source, decision_change_cause, decision_stage,
                       most_likely_hypothesis, resource_class, actor_kind, enforcement_timing, prompt_bundle_version,
                       model_id, SUM(decision_count), SUM(protected_decision_count), SUM(baseline_established_count),
                       SUM(baseline_provisional_count),
                       SUM(baseline_none_count), SUM(environment_context_count), SUM(identity_context_count),
                       SUM(scope_context_count), SUM(business_context_count), SUM(unknown_fact_sum), SUM(retried_count),
                       SUM(latency_sum_ms), SUM(prompt_tokens_sum), SUM(cached_prompt_tokens_sum), SUM(output_tokens_sum),
                       SUM(model_call_sum), SUM(challenge_passed_count), SUM(challenge_failed_count),
                       SUM(challenge_expired_count), SUM(unblock_requested_count), SUM(admin_released_count),
                       SUM(block_kept_count), SUM(evaluated_valid_count), SUM(evaluated_invalid_count),
                       MIN(bucket_start), MAX(bucket_start), SUM(release_le_15m), SUM(release_le_30m), SUM(release_le_1h),
                       SUM(release_le_2h), SUM(release_le_4h), SUM(release_le_8h), SUM(release_le_24h),
                       SUM(release_le_72h), SUM(release_le_7d), SUM(release_gt_7d), SUM(challenge_code_requested_count),
                       SUM(block_unreviewed_count)
                  FROM ctxa_zt_stats_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?""" + tenantClause + """

                 GROUP BY decision_boundary_mode, final_action, decision_source, decision_change_cause, decision_stage,
                          most_likely_hypothesis, resource_class, actor_kind, enforcement_timing, prompt_bundle_version,
                          model_id
                """, (rs, row) -> new StatsRow(rs.getString(1), rs.getString(2), rs.getString(3), rs.getString(4),
                rs.getString(5), rs.getString(6), rs.getString(7), rs.getString(8), rs.getString(9), rs.getString(10),
                rs.getString(11), rs.getLong(12), rs.getLong(13), rs.getLong(14), rs.getLong(15), rs.getLong(16),
                rs.getLong(17), rs.getLong(18), rs.getLong(19), rs.getLong(20), rs.getLong(21), rs.getLong(22),
                rs.getLong(23), rs.getLong(24), rs.getLong(25), rs.getLong(26), rs.getLong(27), rs.getLong(28),
                rs.getLong(29), rs.getLong(30), rs.getLong(31), rs.getLong(32), rs.getLong(33), rs.getLong(34),
                rs.getLong(35), instant(rs, 36), instant(rs, 37), releases(rs, 38),
                rs.getLong(38 + RELEASE_BOUNDS_MINUTES.length + 1), rs.getLong(38 + RELEASE_BOUNDS_MINUTES.length + 2)),
                args.toArray());
    }

    /** The release time buckets of a stats row, from its column on. */
    private static long[] releases(ResultSet rs, int first) throws SQLException {
        long[] buckets = new long[RELEASE_BOUNDS_MINUTES.length + 1];
        for (int i = 0; i < buckets.length; i++) {
            buckets[i] = rs.getLong(first + i);
        }
        return buckets;
    }

    /** The coverage counts of the period, by kind and reason; the nodes' counts over every tenant. */
    Map<String, Long> coverage(ZeroTrustConsoleRange range) {
        JdbcOperations operations = jdbc.get();
        Map<String, Long> counts = new LinkedHashMap<>();
        if (operations == null) {
            return counts;
        }
        operations.query("""
                SELECT counter_kind, reason, SUM(counted)
                  FROM ctxa_zt_coverage_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?
                 GROUP BY counter_kind, reason
                """, rs -> {
            String reason = rs.getString(2);
            counts.merge(rs.getString(1) + (reason == null || reason.isEmpty() ? "" : ":" + reason), rs.getLong(3),
                    Long::sum);
        }, range.fromHour(), range.toTimestamp());
        return counts;
    }

    /**
     * Every item and detail of a dimension in the period, in the order of the items (the database's collation, the
     * order a ranking breaks its ties in). Read once per screen.
     */
    List<ItemRow> items(ZeroTrustConsoleRange range, String tenant, String mode, String dimension) {
        return read(key("items", range, tenant, mode, dimension), () -> {
            JdbcOperations operations = jdbc.get();
            if (operations == null) {
                return List.<ItemRow>of();
            }
            List<Object> args = new ArrayList<>(List.of(dimension, range.fromHour(), range.toTimestamp()));
            String clauses = tenantClause(tenant, args) + modeClause(mode, args);
            return List.copyOf(operations.query("""
                    SELECT item, detail, SUM(counted)
                      FROM ctxa_zt_item_hourly
                     WHERE dimension = ? AND bucket_start >= ? AND bucket_start < ?""" + clauses + """

                     GROUP BY item, detail
                     ORDER BY item, detail
                    """, (rs, row) -> new ItemRow(rs.getString(1), rs.getString(2), rs.getLong(3)), args.toArray()));
        });
    }

    /** The items of a dimension on each day of the period, of every mode. */
    List<ItemDay> itemDays(ZeroTrustConsoleRange range, String tenant, String dimension) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(dimension, range.fromHour(), range.toTimestamp()));
        String tenantClause = tenantClause(tenant, args);
        return operations.query("""
                SELECT CAST(date_trunc('day', bucket_start) AS DATE), item, SUM(counted)
                  FROM ctxa_zt_item_hourly
                 WHERE dimension = ? AND bucket_start >= ? AND bucket_start < ?""" + tenantClause + """

                 GROUP BY 1, 2
                 ORDER BY 1, 2
                """, (rs, row) -> new ItemDay(rs.getDate(1).toLocalDate(), rs.getString(2), rs.getLong(3)),
                args.toArray());
    }

    /**
     * The items of a dimension counted most often in the period, for the details given (all when none): the most
     * counted first, an item before the ones after it in the items' order on a tie. Read from the screen's items
     * of the dimension, so a screen that ranks the users and counts them reads them once.
     */
    List<ItemRow> top(ZeroTrustConsoleRange range, String tenant, String mode, String dimension, List<String> details,
                      int limit) {
        Map<String, Long> totals = new LinkedHashMap<>();
        for (ItemRow row : items(range, tenant, mode, dimension)) {
            if (details == null || details.isEmpty() || details.contains(row.detail())) {
                totals.merge(row.item(), row.counted(), Long::sum);
            }
        }
        List<ItemRow> ranked = new ArrayList<>();
        totals.forEach((item, total) -> ranked.add(new ItemRow(item, "", total)));
        // A stable sort: items of the same total keep the items' order.
        ranked.sort(Comparator.comparingLong(ItemRow::counted).reversed());
        return ranked.size() > limit ? List.copyOf(ranked.subList(0, limit)) : List.copyOf(ranked);
    }

    /**
     * The distinct items of a dimension in the period (the users judged, for the user dimension). Counted from
     * the screen's items when it read them, else by a hash aggregate (a COUNT(DISTINCT) sorts every hour's rows).
     */
    long distinct(ZeroTrustConsoleRange range, String tenant, String mode, String dimension, List<String> details) {
        Map<List<Object>, Object> reads = screenReads.get();
        if (reads != null && reads.containsKey(key("items", range, tenant, mode, dimension))) {
            return items(range, tenant, mode, dimension).stream()
                    .filter(row -> details == null || details.isEmpty() || details.contains(row.detail()))
                    .map(ItemRow::item).distinct().count();
        }
        List<Object> key = new ArrayList<>(key("distinct", range, tenant, mode, dimension));
        key.add(details == null ? null : List.copyOf(details));
        return read(key, () -> {
            JdbcOperations operations = jdbc.get();
            if (operations == null) {
                return 0L;
            }
            List<Object> args = new ArrayList<>(List.of(dimension, range.fromHour(), range.toTimestamp()));
            StringBuilder clauses = new StringBuilder(tenantClause(tenant, args)).append(modeClause(mode, args));
            if (details != null && !details.isEmpty()) {
                clauses.append(" AND detail IN (").append(String.join(", ", details.stream().map(d -> "?").toList()))
                        .append(")");
                args.addAll(details);
            }
            Long count = operations.queryForObject("""
                    SELECT COUNT(*)
                      FROM (SELECT item
                              FROM ctxa_zt_item_hourly
                             WHERE dimension = ? AND bucket_start >= ? AND bucket_start < ?""" + clauses + """

                             GROUP BY item) items
                    """, Long.class, args.toArray());
            return count == null ? 0L : count;
        });
    }

    /**
     * The users whose latest decision in the period had the baseline status: the status of each user's latest hour,
     * the most counted in that hour. One hash aggregate, each user's latest hour and count folded into one number
     * with whether its status is the one asked ({@code hour * 10^13 + count * 10 + 1}), in place of a sort of every
     * hour's rows. Of two statuses as counted in the latest hour, the asked one is taken (the sort took either).
     */
    long usersWithLatestBaseline(ZeroTrustConsoleRange range, String tenant, String mode, String status) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return 0;
        }
        List<Object> args = new ArrayList<>(List.of(status, range.fromHour(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + modeClause(mode, args);
        Long count = operations.queryForObject("""
                SELECT COUNT(*)
                  FROM (SELECT item,
                               MAX(CAST(EXTRACT(EPOCH FROM bucket_start) AS BIGINT) / 3600 * 10000000000000
                                   + LEAST(counted, 999999999999) * 10
                                   + CASE WHEN detail = ? THEN 1 ELSE 0 END) AS latest
                          FROM ctxa_zt_item_hourly
                         WHERE dimension = 'USER_BASELINE' AND bucket_start >= ? AND bucket_start < ?""" + clauses
                + """

                         GROUP BY item) users
                 WHERE latest % 10 = 1
                """, Long.class, args.toArray());
        return count == null ? 0 : count;
    }

    /** A user of a tenant decided on in the period: how many decisions, and the baseline status of the latest ones. */
    record UserDecisions(String tenant, String user, String status, long decisions) {
    }

    /**
     * The users decided on in the period with the baseline status of their latest hour, by the rule
     * {@link #usersWithLatestBaseline} counts them with: those not established first, the most decided on first.
     */
    List<UserDecisions> usersByBaseline(ZeroTrustConsoleRange range, String tenant, String mode, int limit) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + modeClause(mode, args);
        args.add(limit);
        return operations.query("""
                SELECT tenant_id, item, latest % 10, decisions
                  FROM (SELECT tenant_id, item, SUM(counted) AS decisions,
                               MAX(CAST(EXTRACT(EPOCH FROM bucket_start) AS BIGINT) / 3600 * 10000000000000
                                   + LEAST(counted, 999999999999) * 10
                                   + CASE detail WHEN 'ESTABLISHED' THEN 2 WHEN 'PROVISIONAL' THEN 1 ELSE 0 END) AS latest
                          FROM ctxa_zt_item_hourly
                         WHERE dimension = 'USER_BASELINE' AND bucket_start >= ? AND bucket_start < ?""" + clauses
                + """

                         GROUP BY tenant_id, item) users
                 ORDER BY CASE WHEN latest % 10 = 2 THEN 1 ELSE 0 END, decisions DESC, item, tenant_id
                 LIMIT ?
                """, (rs, row) -> new UserDecisions(rs.getString(1), rs.getString(2), switch (rs.getInt(3)) {
                    case 2 -> "ESTABLISHED";
                    case 1 -> "PROVISIONAL";
                    default -> "NONE";
                }, rs.getLong(4)), args.toArray());
    }

    /**
     * Each of the users' baseline status in the latest hour they were decided in, by the rule
     * {@link #usersWithLatestBaseline} counts the established users with: the row of the user's latest hour counted
     * most often, ESTABLISHED on a tie (then the status first in order), so a user the trust screen counts as
     * established reads ESTABLISHED in the impact screen's list and every other user does not. A user without a
     * decided hour in the period has no status.
     */
    Map<String, String> latestBaselines(ZeroTrustConsoleRange range, String tenant, String mode, List<String> users) {
        JdbcOperations operations = jdbc.get();
        if (operations == null || users == null || users.isEmpty()) {
            return Map.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + modeClause(mode, args);
        args.addAll(users);
        Map<String, String> latest = new LinkedHashMap<>();
        operations.query("""
                SELECT DISTINCT ON (item) item, detail
                  FROM ctxa_zt_item_hourly
                 WHERE dimension = 'USER_BASELINE' AND bucket_start >= ? AND bucket_start < ?""" + clauses
                + " AND item IN (" + String.join(", ", users.stream().map(user -> "?").toList()) + ")" + """

                 ORDER BY item, bucket_start DESC, LEAST(counted, 999999999999) DESC,
                          CASE WHEN detail = 'ESTABLISHED' THEN 0 ELSE 1 END, detail
                """, rs -> {
            latest.put(rs.getString(1), rs.getString(2));
        }, args.toArray());
        return latest;
    }

    List<LatencyRow> latency(ZeroTrustConsoleRange range, String tenant, String mode) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + modeClause(mode, args);
        return operations.query("""
                SELECT stage, SUM(measured), SUM(sum_ms), SUM(le_100ms), SUM(le_250ms), SUM(le_500ms), SUM(le_1s),
                       SUM(le_2s), SUM(le_5s), SUM(le_10s), SUM(le_30s), SUM(le_60s), SUM(gt_60s)
                  FROM ctxa_zt_latency_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?""" + clauses + """

                 GROUP BY stage
                """, (rs, row) -> {
            long[] buckets = new long[10];
            for (int i = 0; i < buckets.length; i++) {
                buckets[i] = rs.getLong(4 + i);
            }
            return new LatencyRow(rs.getString(1), rs.getLong(2), rs.getLong(3), buckets);
        }, args.toArray());
    }

    List<DayRow> days(ZeroTrustConsoleRange range, String tenant, String mode) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String tenantClause = tenantClause(tenant, args) + modeClause(mode, args);
        return operations.query("""
                SELECT CAST(date_trunc('day', bucket_start) AS DATE), final_action, decision_source,
                       decision_change_cause, SUM(decision_count), SUM(baseline_established_count),
                       SUM(challenge_passed_count), SUM(prompt_tokens_sum + output_tokens_sum),
                       SUM(protected_decision_count), decision_boundary_mode
                  FROM ctxa_zt_stats_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?""" + tenantClause + """

                 GROUP BY 1, 2, 3, 4, decision_boundary_mode
                 ORDER BY 1
                """, (rs, row) -> new DayRow(rs.getDate(1).toLocalDate(), rs.getString(2), rs.getString(3),
                rs.getString(4), rs.getLong(5), rs.getLong(6), rs.getLong(7), rs.getLong(8), rs.getLong(9),
                rs.getString(10)), args.toArray());
    }

    /** The coverage counts of each day, by kind; the nodes' counts over every tenant. */
    Map<LocalDate, Map<String, Long>> coverageDays(ZeroTrustConsoleRange range) {
        JdbcOperations operations = jdbc.get();
        Map<LocalDate, Map<String, Long>> days = new LinkedHashMap<>();
        if (operations == null) {
            return days;
        }
        operations.query("""
                SELECT CAST(date_trunc('day', bucket_start) AS DATE), counter_kind, SUM(counted)
                  FROM ctxa_zt_coverage_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?
                 GROUP BY 1, 2
                """, rs -> {
            days.computeIfAbsent(rs.getDate(1).toLocalDate(), ignored -> new LinkedHashMap<>())
                    .merge(rs.getString(2), rs.getLong(3), Long::sum);
        }, range.fromHour(), range.toTimestamp());
        return days;
    }

    /** One stage's latency buckets of each day, of the decisions of one mode when one is given. */
    Map<LocalDate, long[]> latencyDays(ZeroTrustConsoleRange range, String tenant, String mode, String stage) {
        JdbcOperations operations = jdbc.get();
        Map<LocalDate, long[]> days = new LinkedHashMap<>();
        if (operations == null) {
            return days;
        }
        List<Object> args = new ArrayList<>(List.of(stage, range.fromHour(), range.toTimestamp()));
        String tenantClause = tenantClause(tenant, args) + modeClause(mode, args);
        operations.query("""
                SELECT CAST(date_trunc('day', bucket_start) AS DATE), SUM(le_100ms), SUM(le_250ms), SUM(le_500ms),
                       SUM(le_1s), SUM(le_2s), SUM(le_5s), SUM(le_10s), SUM(le_30s), SUM(le_60s), SUM(gt_60s)
                  FROM ctxa_zt_latency_hourly
                 WHERE stage = ? AND bucket_start >= ? AND bucket_start < ?""" + tenantClause + """

                 GROUP BY 1
                """, rs -> {
            long[] buckets = new long[10];
            for (int i = 0; i < buckets.length; i++) {
                buckets[i] = rs.getLong(2 + i);
            }
            days.put(rs.getDate(1).toLocalDate(), buckets);
        }, args.toArray());
        return days;
    }

    /** The stopped decisions by ISO weekday (1 to 7) and four-hour band (0 to 5) of their hour. */
    List<long[]> stoppedByWeekdayAndBand(ZeroTrustConsoleRange range, String tenant, String mode) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + modeClause(mode, args);
        return operations.query("""
                SELECT CAST(EXTRACT(ISODOW FROM bucket_start) AS INTEGER),
                       CAST(FLOOR(EXTRACT(HOUR FROM bucket_start) / 4) AS INTEGER), SUM(decision_count)
                  FROM ctxa_zt_stats_hourly
                 WHERE bucket_start >= ? AND bucket_start < ?
                   AND final_action IN ('CHALLENGE', 'ESCALATE', 'BLOCK')""" + clauses + """

                 GROUP BY 1, 2
                """, (rs, row) -> new long[] {rs.getInt(1), rs.getInt(2), rs.getLong(3)}, args.toArray());
    }

    /** The decisions and, over every tenant, the protected calls of each hour. */
    Map<Instant, long[]> hours(ZeroTrustConsoleRange range, String tenant) {
        JdbcOperations operations = jdbc.get();
        Map<Instant, long[]> hours = new TreeMap<>();
        if (operations == null) {
            return hours;
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String tenantClause = tenantClause(tenant, args);
        operations.query("""
                SELECT bucket_start, SUM(decision_count)
                  FROM ctxa_zt_stats_hourly
                 WHERE bucket_start >= ? AND bucket_start < ? AND final_action <> 'NO_DECISION'""" + tenantClause + """

                 GROUP BY 1
                """, rs -> {
            hours.computeIfAbsent(rs.getTimestamp(1).toInstant(), ignored -> new long[] {0, -1})[0] = rs.getLong(2);
        }, args.toArray());
        if (tenant == null) {
            operations.query("""
                    SELECT bucket_start, SUM(counted)
                      FROM ctxa_zt_coverage_hourly
                     WHERE bucket_start >= ? AND bucket_start < ? AND counter_kind = 'PROTECTED_CALL'
                     GROUP BY 1
                    """, rs -> {
                hours.computeIfAbsent(rs.getTimestamp(1).toInstant(), ignored -> new long[] {0, -1})[1] = rs.getLong(2);
            }, range.fromHour(), range.toTimestamp());
        }
        return hours;
    }

    /**
     * When the hourly tables were last brought up to date, or null. Each run marks the hours it rebuilt, so an hour
     * without a decision tells it too; hours kept before the mark tell when their decisions were last counted.
     */
    Instant lastComputed() {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return null;
        }
        List<Timestamp> marked = operations.queryForList("SELECT computed_at FROM ctxa_zt_item_hourly"
                + " WHERE dimension = ? ORDER BY bucket_start DESC LIMIT 1", Timestamp.class, ZeroTrustHourlyStats.REBUILT);
        if (!marked.isEmpty() && marked.get(0) != null) {
            return marked.get(0).toInstant();
        }
        Timestamp last = operations.queryForObject("SELECT MAX(computed_at) FROM ctxa_zt_stats_hourly", Timestamp.class);
        return last == null ? null : last.toInstant();
    }

    /**
     * The evaluations an administrator found invalid in the period, by reason, of the decisions of the mode given. An
     * evaluation a later one of the same decision replaced is left out.
     */
    Map<String, Long> invalidReasons(ZeroTrustConsoleRange range, String tenant, String mode) {
        JdbcOperations operations = jdbc.get();
        Map<String, Long> reasons = new LinkedHashMap<>();
        if (operations == null) {
            return reasons;
        }
        List<Object> args = new ArrayList<>(List.of(range.fromTimestamp(), range.toTimestamp()));
        String clauses = tenantClause(tenant, args) + " AND "
                + ZeroTrustDecisionOutcomes.isLatestEvaluation("ctxa_zt_decision_outcome");
        if (mode != null) {
            // The outcome does not keep the mode; its decision does.
            clauses += " AND EXISTS (SELECT 1 FROM ctxa_ai_security_decision_observation d"
                    + " WHERE d.observation_id = ctxa_zt_decision_outcome.observation_id AND d.decision_boundary_mode = ?)";
            args.add(mode);
        }
        operations.query("""
                SELECT COALESCE(evaluation_reason, 'OTHER'), COUNT(*)
                  FROM ctxa_zt_decision_outcome
                 WHERE outcome_kind = 'EVALUATED_INVALID' AND occurred_at >= ? AND occurred_at < ?""" + clauses
                + """

                 GROUP BY 1
                """, rs -> {
            reasons.put(rs.getString(1), rs.getLong(2));
        }, args.toArray());
        return reasons;
    }

    /**
     * About how many decision rows are kept, the database's estimate of the table (no count of it, which
     * reads every row); null when the database has not estimated it yet.
     */
    Long decisionRowsEstimate() {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return null;
        }
        try {
            List<Long> found = operations.queryForList("SELECT CAST(reltuples AS BIGINT) FROM pg_class "
                    + "WHERE oid = to_regclass('ctxa_ai_security_decision_observation')", Long.class);
            Long rows = found.isEmpty() ? null : found.get(0);
            return rows == null || rows < 0 ? null : rows;
        } catch (DataAccessException unavailable) {
            return null;
        }
    }

    long reviewPending() {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return 0;
        }
        Long count = operations.queryForObject(
                "SELECT COUNT(*) FROM ctxa_zt_review_queue WHERE review_status = 'PENDING'", Long.class);
        return count == null ? 0 : count;
    }

    /**
     * The users challenged at least {@code atLeast} times in the period, in every tenant, by the decisions of the mode
     * given (every mode's for null), the most challenged first and a tie by name, at most {@code limit}. With the moment of each one's latest challenge,
     * read from the decisions of those users alone (the index on user and time); the start of the latest hour of a
     * challenge when the decisions no longer hold it.
     */
    List<UserChallenges> challengedAtLeast(ZeroTrustConsoleRange range, String mode, long atLeast, int limit) {
        JdbcOperations operations = jdbc.get();
        if (operations == null || limit <= 0) {
            return List.of();
        }
        List<Object> counted = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp()));
        String countedClause = modeClause(mode, counted);
        counted.add(Math.max(1, atLeast));
        counted.add(limit);
        List<UserChallenges> users = operations.query("""
                SELECT item, SUM(counted), MAX(bucket_start)
                  FROM ctxa_zt_item_hourly
                 WHERE dimension = 'USER' AND detail = 'CHALLENGE' AND bucket_start >= ? AND bucket_start < ?"""
                + countedClause + """

                 GROUP BY item
                HAVING SUM(counted) >= ?
                 ORDER BY SUM(counted) DESC, item
                 LIMIT ?
                """, (rs, row) -> new UserChallenges(rs.getString(1), rs.getLong(2), String.valueOf(instant(rs, 3))),
                counted.toArray());
        if (users.isEmpty()) {
            return users;
        }
        // the decisions the hourly table counted as a user's challenges (ZeroTrustHourlyStats, ITEM_USERS)
        List<Object> args = new ArrayList<>(users.stream().map(UserChallenges::user).toList());
        args.add(range.fromHour());
        args.add(range.toTimestamp());
        String observedMode = mode == null ? "" : " AND o.decision_boundary_mode = ?";
        if (mode != null) {
            args.add(mode);
        }
        Map<String, Instant> latest = new HashMap<>();
        operations.query("SELECT o.user_id, MAX(o.created_at) FROM ctxa_ai_security_decision_observation o"
                + " WHERE o.user_id IN (" + String.join(", ", users.stream().map(user -> "?").toList()) + ")"
                + " AND o.created_at >= ? AND o.created_at < ?" + observedMode + " AND "
                + DecisionConsoleColumns.decisionRows("o")
                + " AND o.final_action = 'CHALLENGE' AND o.test_run_id IS NULL GROUP BY o.user_id", (ResultSet rs) -> {
                    Instant at = instant(rs, 2);
                    if (at != null) {
                        latest.put(rs.getString(1), at);
                    }
                }, args.toArray());
        return users.stream().map(user -> latest.containsKey(user.user()) ? new UserChallenges(user.user(),
                user.challenges(), String.valueOf(latest.get(user.user()))) : user).toList();
    }

    /**
     * The protected calls on record since the moment given that went on without a decision while a store did not answer,
     * as {@code ContexaStores} counted and the audit log keeps them, one record's details each.
     */
    List<String> undecidedCalls(Instant since) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        return operations.queryForList("""
                SELECT details
                  FROM ctxa_audit_log
                 WHERE event_category = ? AND timestamp >= ? AND action = ? AND details IS NOT NULL
                """, String.class, AuditEventCategory.SECURITY_ERROR.name(), Timestamp.from(since),
                UndecidedCallsAudit.ACTION);
    }

    /** The mode changes an operator made, latest first. */
    List<String[]> modeChanges(int limit) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        return operations.query("""
                SELECT timestamp, principal_name, decision, details
                  FROM ctxa_audit_log
                 WHERE event_category = 'ZERO_TRUST_MODE_CHANGED'
                 ORDER BY timestamp DESC
                 LIMIT ?
                """, (rs, row) -> new String[] {String.valueOf(instant(rs, 1)), rs.getString(2), rs.getString(3),
                rs.getString(4)}, limit);
    }

    /**
     * The measuring windows the AI monitor's reset closed, newest first. The table only holds the
     * windows kept before the reset was removed.
     */
    List<PastWindow> pastWindows(int limit) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return List.of();
        }
        return operations.query("""
                SELECT started_at, ended_at, llm_decision_count, failure_rate, timeout_rate, p95_latency_ms,
                       recommendation, reset_by, reset_reason
                  FROM ctxa_ai_security_monitoring_session_summary
                 ORDER BY ended_at DESC
                 LIMIT ?
                """, (rs, row) -> new PastWindow(String.valueOf(instant(rs, 1)), String.valueOf(instant(rs, 2)),
                rs.getLong(3), rs.getObject(4, Double.class), rs.getObject(5, Double.class),
                rs.getObject(6, Double.class), rs.getString(7), rs.getString(8), rs.getString(9)), limit);
    }

    /** The first hour a mode decided in, for a mode no change on record started. */
    Instant firstDecisionIn(String mode) {
        JdbcOperations operations = jdbc.get();
        if (operations == null || mode == null) {
            return null;
        }
        Timestamp first = operations.queryForObject(
                "SELECT MIN(bucket_start) FROM ctxa_zt_stats_hourly WHERE decision_boundary_mode = ?", Timestamp.class,
                mode);
        return first == null ? null : first.toInstant();
    }

    /**
     * The decision times of a prompt version in the period, counted per bucket of the hourly table
     * ({@link ZeroTrustConsoleMetrics#HOURLY_LATENCY_BOUNDS} and one past the last); decisions only.
     */
    long[] latencyOfBundle(ZeroTrustConsoleRange range, String tenant, String bundleVersion) {
        JdbcOperations operations = jdbc.get();
        if (operations == null) {
            return new long[ZeroTrustConsoleMetrics.HOURLY_LATENCY_BOUNDS.length + 1];
        }
        List<Object> args = new ArrayList<>(List.of(range.fromHour(), range.toTimestamp(), bundleVersion,
                ZeroTrustConsoleService.NO_DECISION));
        String tenantClause = tenantClause(tenant, args);
        return operations.query("""
                SELECT SUM(latency_le_1s), SUM(latency_le_2s), SUM(latency_le_5s), SUM(latency_le_10s),
                       SUM(latency_le_30s), SUM(latency_le_60s), SUM(latency_le_90s), SUM(latency_gt_90s)
                  FROM ctxa_zt_stats_hourly
                 WHERE bucket_start >= ? AND bucket_start < ? AND prompt_bundle_version = ? AND final_action <> ?"""
                + tenantClause, (rs, row) -> {
                    long[] buckets = new long[8];
                    for (int i = 0; i < buckets.length; i++) {
                        buckets[i] = rs.getLong(i + 1);
                    }
                    return buckets;
                }, args.toArray()).stream().findFirst().orElse(new long[8]);
    }

    private static String tenantClause(String tenant, List<Object> args) {
        if (tenant == null) {
            return "";
        }
        args.add(tenant);
        return " AND tenant_id = ?";
    }

    private static String modeClause(String mode, List<Object> args) {
        if (mode == null) {
            return "";
        }
        args.add(mode);
        return " AND decision_boundary_mode = ?";
    }

    private static Instant instant(ResultSet rs, int column) throws SQLException {
        Timestamp value = rs.getTimestamp(column);
        return value == null ? null : value.toInstant();
    }
}
