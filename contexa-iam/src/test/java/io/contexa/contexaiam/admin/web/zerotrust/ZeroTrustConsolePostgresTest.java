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

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacommon.store.StoreGate;
import io.contexa.contexacore.autonomous.audit.UndecidedCallsAudit;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ShadowDecisionMemory;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.RecordedDecisionLearning;
import io.contexa.contexacore.autonomous.service.RecordedDecisionLearning.RecordedRequest;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustHourlyStats;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Adoption;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Alert;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.DecisionDetail;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.DecisionPage;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.DecisionRow;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Evaluation;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Impact;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Operations;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Overview;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Share;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.Trust;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import io.contexa.contexaiam.testsupport.PostgresTestDatabase;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.mockito.ArgumentCaptor;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * On a real database: every screen's numbers against decision rows whose numbers are known,
 * through the hourly tables the screens read, and the decision records with their cursor, detail and evaluation.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class ZeroTrustConsolePostgresTest {

    private static PostgresTestDatabase database;
    private static JdbcTemplate jdbc;

    private final Instant now = Instant.now().truncatedTo(ChronoUnit.HOURS).plus(Duration.ofMinutes(30));
    private final Clock clock = Clock.fixed(now, ZoneId.systemDefault());
    private final SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
    private ZeroTrustConsoleService service;
    private ZeroTrustDecisionRecords records;
    private ZeroTrustDecisionOutcomes outcomes;

    @BeforeAll
    static void aDatabaseWithTheSchema() throws Exception {
        database = PostgresTestDatabase.empty();
        jdbc = database.jdbcTemplate();
        String schema = new ClassPathResource("META-INF/contexa/db/schema.sql").getContentAsString(StandardCharsets.UTF_8);
        // One script, as a new installation sends it.
        try (Connection connection = database.dataSource().getConnection();
             Statement statement = connection.createStatement()) {
            statement.setEscapeProcessing(false);
            statement.execute(schema);
        }
    }

    @AfterAll
    static void close() {
        if (database != null) {
            database.close();
        }
    }

    @BeforeEach
    void aWeekOfKnownDecisions() {
        jdbc.execute("TRUNCATE ctxa_ai_security_decision_observation, ctxa_zt_decision_reason, ctxa_zt_decision_outcome, "
                + "ctxa_zt_stats_hourly, ctxa_zt_item_hourly, ctxa_zt_latency_hourly, ctxa_zt_coverage_hourly, "
                + "ctxa_zt_review_queue");
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        // An outcome is recorded before the screen reads it: a period ends at the moment it is read.
        outcomes = new ZeroTrustDecisionOutcomes(() -> jdbc, Clock.fixed(now.minusSeconds(60), ZoneId.systemDefault()));
        service = new ZeroTrustConsoleService(() -> jdbc, properties, null, ContexaJsonMappers.mapper(), () -> null, true, clock);
        records = new ZeroTrustDecisionRecords(() -> jdbc, outcomes, null, ContexaJsonMappers.mapper(), clock);

        Instant at = now.minus(Duration.ofHours(2));
        String[] baselines = {"ESTABLISHED", "ESTABLISHED", "ESTABLISHED", "ESTABLISHED", "PROVISIONAL", "NONE"};
        for (int i = 0; i < 6; i++) {
            decision(Map.of("observation_id", "allow-" + i, "user_id", "u" + (i + 1), "final_action", "ALLOW",
                    "baseline_status", baselines[i], "context_coverage_level", i < 2 ? "BUSINESS_AWARE" : "SCOPE_AWARE"),
                    at);
        }
        decision(Map.of("observation_id", "challenge-1", "user_id", "u1", "final_action", "CHALLENGE",
                "most_likely_hypothesis", "H2", "resource_class", "SENSITIVE", "request_path", "/api/export",
                "enforcement_timing", "BEFORE_RESPONSE", "user_wait_ms", 1500L, "request_id", "request-c1",
                "decision_summary_json", "{\"reasons\":[{\"code\":\"DEVIATION_DEVICE\",\"fact\":\"F3\",\"factValue\":"
                        + "\"Chrome on Windows\"}],\"hypotheses\":[{\"id\":\"H2\",\"assessment\":\"MOST_LIKELY\"}],"
                        + "\"unknown\":{\"Approval\":\"NOT_INTEGRATED\"},\"reason\":\"A device never used.\"}"), at);
        decision(Map.of("observation_id", "challenge-2", "user_id", "u2", "final_action", "CHALLENGE",
                "most_likely_hypothesis", "H2", "resource_class", "SENSITIVE", "request_path", "/api/export",
                "enforcement_timing", "BEFORE_RESPONSE", "user_wait_ms", 3000L), at);
        decision(Map.of("observation_id", "block-1", "user_id", "u3", "final_action", "BLOCK",
                "decision_source", "MODEL_LESS", "decision_change_cause", "CONTRACT_FALLBACK",
                "most_likely_hypothesis", "H3", "request_id", "request-b1"), at);
        decision(Map.of("observation_id", "escalate-1", "user_id", "u4", "final_action", "ESCALATE",
                "decision_source", "ENGINE_CHANGED", "decision_change_cause", "ESCALATE_PROTECTION"), at);
        // A try that timed out without a decision, and a retry of a decision kept: neither is a decision.
        decision(Map.of("observation_id", "timeout-1", "user_id", "u5", "final_action", "PENDING_ANALYSIS",
                "attempt_kind", "TIMEOUT", "success", false, "failure_type", "EVENT_TIMEOUT", "request_path", "/api/slow"),
                at);
        decision(Map.of("observation_id", "retry-1", "user_id", "u1", "final_action", "CHALLENGE",
                "attempt_kind", "RETRY"), at);
        reason("challenge-1", "DEVIATION_DEVICE", "F3", at);
        reason("challenge-2", "DEVIATION_DEVICE", "F4", at);
        outcomes.record("challenge-1", "request-c1", "u1", null, ZeroTrustDecisionOutcomes.Kind.CHALLENGE_PASSED,
                null, "u1", null);
        outcomes.record("block-1", "request-b1", "u3", null, ZeroTrustDecisionOutcomes.Kind.ADMIN_RELEASED, null,
                "admin", "known user");

        ZeroTrustCoverageCounter counter = new ZeroTrustCoverageCounter(() -> jdbc, "node-1", Clock.fixed(at,
                ZoneId.systemDefault()));
        for (int i = 0; i < 15; i++) {
            counter.protectedCall();
        }
        counter.reused();
        counter.reused();
        counter.skipped(ZeroTrustCoverageCounter.SESSION_ALREADY_IN_LINE);
        counter.flush();
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
    }

    @Test
    @DisplayName("The overview counts decisions only and the coverage of the protected calls")
    void theOverviewCountsDecisionsOnlyAndTheCoverageOfTheProtectedCalls() {
        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);

        assertThat(overview.summary().decisions()).isEqualTo(10);
        assertThat(overview.summary().stopped()).isEqualTo(4);
        assertThat(overview.summary().challenges()).isEqualTo(2);
        assertThat(overview.summary().challengesPassed()).isEqualTo(1);
        assertThat(overview.summary().blocks()).isEqualTo(1);
        assertThat(overview.summary().blocksReleased()).isEqualTo(1);
        assertThat(overview.coverage().coverage().numerator()).isEqualTo(12);
        assertThat(overview.coverage().coverage().denominator()).isEqualTo(15);
        assertThat(overview.coverage().noDecision().value()).isEqualTo(4.0);
        assertThat(overview.coverage().noDecisionReasons()).extracting(Share::key)
                .contains("REUSED", "SESSION_ALREADY_IN_LINE", "TECHNICAL_FAILURE");
        assertThat(overview.stopped().stopped().numerator()).isEqualTo(4);
        assertThat(overview.stopped().stopped().denominator()).isEqualTo(10);
        assertThat(overview.stopped().beforeResponse().numerator()).isEqualTo(2);
        assertThat(overview.impact().challengePass().metric().numerator()).isEqualTo(1);
        assertThat(overview.impact().challengePass().lower95()).isNotNull();
        assertThat(overview.trust().modelDecided().numerator()).isEqualTo(8);
        assertThat(overview.trust().modelLess().numerator()).isEqualTo(1);
        assertThat(overview.trust().baselineEstablished().numerator()).isEqualTo(4);
        assertThat(overview.trust().reviewValid().metric().value()).as("nothing reviewed").isNull();
        assertThat(overview.trust().reviewValid().metric().noDataReason()).isNotNull();
        assertThat(overview.trend()).hasSize(1);
        assertThat(overview.trend().get(0).noDecision()).isEqualTo(1);
        assertThat(overview.header().decisions()).isEqualTo(10);
        assertThat(overview.header().users()).isEqualTo(6);
        assertThat(overview.header().standalone()).isTrue();
    }

    @Test
    @DisplayName("A tenant's coverage is not shown")
    void aTenantsCoverageIsNotShown() {
        Overview overview = service.overview("week", null, null, "tenant-a", Locale.ENGLISH);

        assertThat(overview.coverage().coverage().value()).isNull();
        assertThat(overview.coverage().coverage().noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.TENANT_FILTERED);
        assertThat(overview.summary().decisions()).as("no decision of that tenant").isZero();
        assertThat(overview.stopped().stopped().value()).as("no 0 for an empty denominator").isNull();
    }

    @Test
    @DisplayName("The impact names what was stopped and what it cost")
    void theImpactNamesWhatWasStoppedAndWhatItCost() {
        Impact impact = service.impact("week", null, null, null, Locale.ENGLISH);

        assertThat(impact.stopped().stopped()).isEqualTo(4);
        assertThat(impact.stopped().explained()).isEqualTo(3);
        assertThat(impact.stopped().hypotheses()).extracting(Share::key, Share::count)
                .contains(tuple("H2", 2L), tuple("H3", 1L));
        assertThat(impact.stopped().topReasons()).first().satisfies(item -> {
            assertThat(item.item()).isEqualTo("DEVIATION_DEVICE");
            assertThat(item.count()).isEqualTo(2);
            assertThat(item.note()).isEqualTo("DEVIATION");
        });
        assertThat(impact.stopped().topResources()).first().satisfies(item -> {
            assertThat(item.item()).isEqualTo("/api/export");
            assertThat(item.count()).isEqualTo(2);
        });
        assertThat(impact.cost().challenges().required()).isEqualTo(2);
        assertThat(impact.cost().challenges().passed()).isEqualTo(1);
        // The code requests are counted now; no code was mailed for these challenges
        assertThat(impact.cost().challenges().codeRequests().value()).isEqualTo(0.0);
        assertThat(impact.cost().userWaitP50().value()).isBetween(1000.0, 2000.0);
        assertThat(impact.cost().userWaitP95().value()).isBetween(2000.0, 5000.0);
        assertThat(impact.cost().blocks().released()).isEqualTo(1);
        assertThat(impact.cost().blocks().releaseMedian().value()).isNotNull();
        assertThat(impact.cost().topChallengedUsers()).extracting(user -> user.user())
                .containsExactlyInAnyOrder("u1", "u2");
        assertThat(impact.cost().topChallengedUsers()).filteredOn(user -> "u1".equals(user.user())).first()
                .satisfies(user -> {
                    assertThat(user.passed()).isEqualTo(1);
                    assertThat(user.mainReason()).isEqualTo("DEVIATION_DEVICE");
                });
    }

    @Test
    @DisplayName("The trust screen says who set the action and on what evidence")
    void theTrustScreenSaysWhoSetTheActionAndOnWhatEvidence() {
        Trust trust = service.trust("week", null, null, null, Locale.ENGLISH);

        assertThat(trust.source().model().numerator()).isEqualTo(8);
        assertThat(trust.source().engineChanged().numerator()).isEqualTo(1);
        assertThat(trust.source().engineCauses()).extracting(Share::key).containsExactly("ESCALATE_PROTECTION");
        assertThat(trust.source().modelLessCauses()).extracting(Share::key).containsExactly("CONTRACT_FALLBACK");
        assertThat(trust.source().modelLessBlocks()).isEqualTo(1);
        assertThat(trust.evidence().baseline()).extracting(Share::key, Share::count).contains(
                tuple("ESTABLISHED", 4L),
                tuple("PROVISIONAL", 1L), tuple("NONE", 1L));
        assertThat(trust.evidence().users()).isEqualTo(6);
        assertThat(trust.evidence().unknownFacts()).first().satisfies(fact -> {
            assertThat(fact.fact()).isEqualTo("Approval");
            assertThat(fact.reason()).isEqualTo("NOT_INTEGRATED");
        });
        assertThat(trust.quality().contractFallback().numerator()).isEqualTo(1);
        assertThat(trust.changes()).hasSize(1);
    }

    /**
     * The impact screen's most challenged users read their baseline by the trust screen's rule, the status of
     * each user's latest hour (the row counted most often, ESTABLISHED on a tie), not the status of the whole period:
     * the users it shows established are the users the trust screen counts established.
     */
    @Test
    @DisplayName("The challenged user's baseline is the trust screen's latest hour")
    void theChallengedUsersBaselineIsTheTrustScreensLatestHour() {
        String tenant = "tenant-k68";
        Instant earlier = now.minus(Duration.ofHours(30));
        Instant latest = now.minus(Duration.ofHours(2));
        // k1: established all day before, provisional in its latest hour; k2 the other way round.
        challenges("k1", "ESTABLISHED", 3, earlier, tenant);
        challenges("k1", "PROVISIONAL", 1, latest, tenant);
        challenges("k2", "PROVISIONAL", 3, earlier, tenant);
        challenges("k2", "ESTABLISHED", 1, latest, tenant);
        // k3: a tie in its latest hour goes to ESTABLISHED; k4: NONE counted most; k5: a tie without it, by order.
        challenges("k3", "NONE", 1, latest, tenant);
        challenges("k3", "ESTABLISHED", 1, latest, tenant);
        challenges("k4", "NONE", 2, latest, tenant);
        challenges("k4", "ESTABLISHED", 1, latest, tenant);
        challenges("k5", "PROVISIONAL", 1, latest, tenant);
        challenges("k5", "NONE", 1, latest, tenant);
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Impact impact = service.impact("week", null, null, tenant, Locale.ENGLISH);
        Trust trust = service.trust("week", null, null, tenant, Locale.ENGLISH);

        assertThat(impact.cost().topChallengedUsers()).extracting(user -> user.user(), user -> user.baseline())
                .containsExactlyInAnyOrder(tuple("k1", "PROVISIONAL"), tuple("k2", "ESTABLISHED"),
                        tuple("k3", "ESTABLISHED"), tuple("k4", "NONE"), tuple("k5", "NONE"));
        assertThat(trust.evidence().users()).as("every decided user is in the list").isEqualTo(5);
        assertThat(impact.cost().topChallengedUsers()).filteredOn(user -> "ESTABLISHED".equals(user.baseline()))
                .hasSize((int) trust.evidence().usersEstablished());
        // The base week's u1: an established allow and a challenge without a status in one hour, the trust screen's
        // established user, is established in the list too (the period's count picked the empty status before).
        assertThat(service.impact("week", null, null, null, Locale.ENGLISH).cost().topChallengedUsers())
                .filteredOn(user -> "u1".equals(user.user())).singleElement()
                .satisfies(user -> assertThat(user.baseline()).isEqualTo("ESTABLISHED"));
    }

    private static void challenges(String user, String baseline, int count, Instant at, String tenant) {
        for (int i = 0; i < count; i++) {
            decision(Map.of("observation_id", user + "-" + baseline + "-" + at.getEpochSecond() + "-" + i,
                    "user_id", user, "final_action", "CHALLENGE", "baseline_status", baseline, "tenant_id", tenant), at);
        }
    }

    @Test
    @DisplayName("The operations screen reads latency, failures and cost")
    void theOperationsScreenReadsLatencyFailuresAndCost() {
        properties.getConsole().setPromptTokenPricePerMillion(1.0);
        properties.getConsole().setOutputTokenPricePerMillion(2.0);

        Operations operations = service.operations("week", null, null, null, Locale.ENGLISH);

        assertThat(operations.latency()).filteredOn(stage -> "TOTAL".equals(stage.stage())).first()
                .satisfies(stage -> {
                    assertThat(stage.measured()).isEqualTo(10);
                    assertThat(stage.p50Ms()).isBetween(1000L, 2000L);
                    assertThat(stage.averageMs()).as("every decision took 1.5 s").isEqualTo(1500L);
                });
        // No provider was recorded; every decision came from a protected method
        assertThat(operations.providers()).singleElement().satisfies(provider -> {
            assertThat(provider.item()).isEqualTo("UNKNOWN");
            assertThat(provider.count()).isEqualTo(10);
            assertThat(provider.byDetail()).containsEntry("qwen3:8b", 10L);
        });
        assertThat(operations.triggers()).singleElement().satisfies(trigger -> {
            assertThat(trigger.key()).isEqualTo("PROTECTABLE");
            assertThat(trigger.count()).isEqualTo(10);
            assertThat(trigger.ratio()).isEqualTo(1.0);
        });
        assertThat(operations.failedPaths()).first().satisfies(path -> assertThat(path.item()).isEqualTo("/api/slow"));
        assertThat(operations.failureTrend()).hasSize(1);
        assertThat(operations.cost().tokensPerDecision().value()).isEqualTo(150.0);
        assertThat(operations.cost().costPerDay().value()).isNotNull();
        assertThat(operations.throughput().inLine()).as("no analysis line in this test").isNull();
    }

    @Test
    @DisplayName("The list reads decisions by time with a cursor and its filters")
    void theListReadsDecisionsByTimeWithACursorAndItsFilters() {
        Instant at = now.minus(Duration.ofHours(3));
        for (int i = 0; i < 50; i++) {
            decision(Map.of("observation_id", String.format("more-%02d", i), "final_action", "ALLOW"),
                    at.minusSeconds(i));
        }
        ZeroTrustConsoleRange week = service.range("week", null, null);

        // Every page read in turn: each but the last is a whole page, none repeats a row, all 60 decisions of the
        // week (the 50 above and the 10 the setup writes) are read once.
        List<DecisionPage> pages = new ArrayList<>();
        DecisionPage page = records.list(week, null, null, null);
        pages.add(page);
        while (page.nextCursor() != null) {
            page = records.list(week, null, null, page.nextCursor());
            pages.add(page);
        }

        assertThat(pages.size()).isGreaterThan(1);
        pages.subList(0, pages.size() - 1).forEach(whole -> assertThat(whole.rows())
                .hasSize(ZeroTrustDecisionRecords.PAGE));
        assertThat(pages.get(pages.size() - 1).rows()).isNotEmpty();
        assertThat(pages.stream().flatMap(read -> read.rows().stream()).map(row -> row.observationId()).toList())
                .doesNotHaveDuplicates().hasSize(60);
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, null), null).rows()).hasSize(2);
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("NO_DECISION", null, null, null, null,
                null, null, null), null).rows()).extracting(row -> row.observationId()).containsExactly("timeout-1");
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null,
                "ADMIN_RELEASED", null, null), null).rows()).extracting(row -> row.observationId())
                .containsExactly("block-1");
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null, null,
                null, "/api/exp"), null).rows()).hasSize(2);
    }

    /**
     * The dashboard opens a user's step-ups as the decision records' own filters read them (action=CHALLENGE and
     * the search q=user): the user's step-ups of the period, nobody else's and no other action.
     */
    @Test
    @DisplayName("The dashboard's step-up link opens the user's step-ups alone")
    void theDashboardsStepUpLinkOpensTheUsersStepUpsAlone() {
        ZeroTrustConsoleRange week = service.range("week", null, null);

        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, "u1"), null).rows()).extracting(DecisionRow::observationId, DecisionRow::user)
                .containsExactly(tuple("challenge-1", "u1"));
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, "u2"), null).rows()).extracting(DecisionRow::observationId, DecisionRow::user)
                .containsExactly(tuple("challenge-2", "u2"));
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, "u6"), null).rows()).isEmpty();
    }

    /**
     * The dashboard's step-up link names the user exactly (user=). Another user's step-up on the user's own page,
     * its path and its resource holding the name, stays out of the list, the slowest and the CSV; the search still finds
     * both, as it did.
     */
    @Test
    @DisplayName("The exact user leaves out another user's decision that holds the name")
    void theExactUserLeavesOutAnotherUsersDecisionThatHoldsTheName() {
        decision(Map.of("observation_id", "about-u1", "user_id", "u7", "final_action", "CHALLENGE",
                "request_path", "/api/users/u1", "resource_id", "u1"), now.minus(Duration.ofMinutes(20)));
        ZeroTrustConsoleRange week = service.range("week", null, null);
        ZeroTrustDecisionRecords.Filter exact = new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, null, null, null, null, null, " u1 ");

        assertThat(records.list(week, null, exact, null).rows()).extracting(DecisionRow::observationId, DecisionRow::user)
                .containsExactly(tuple("challenge-1", "u1"));
        assertThat(records.slowest(week, null, exact).rows()).extracting(DecisionRow::observationId)
                .containsExactly("challenge-1");
        assertThat(records.export(week, null, exact)).extracting(DecisionRow::observationId).containsExactly("challenge-1");
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, "u1"), null).rows()).extracting(DecisionRow::observationId)
                .containsExactlyInAnyOrder("challenge-1", "about-u1");
        assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                null, null, null, null, null, null, null, "u"), null).rows()).isEmpty();
    }

    @Test
    @DisplayName("The detail tells the conclusion, the reasons and what came of it")
    void theDetailTellsTheConclusionTheReasonsAndWhatCameOfIt() {
        DecisionDetail detail = records.detail("challenge-1", Locale.ENGLISH);

        assertThat(detail.action()).isEqualTo("CHALLENGE");
        assertThat(detail.explained()).isTrue();
        assertThat(detail.reasons()).singleElement().satisfies(reason -> {
            assertThat(reason.code()).isEqualTo("DEVIATION_DEVICE");
            assertThat(reason.factValue()).isEqualTo("Chrome on Windows");
        });
        assertThat(detail.modelReason()).isEqualTo("A device never used.");
        assertThat(detail.hypotheses()).hasSize(1);
        assertThat(detail.unknown()).containsEntry("Approval", "NOT_INTEGRATED");
        assertThat(detail.outcomes()).extracting(outcome -> outcome.kind()).containsExactly("CHALLENGE_PASSED");
        assertThat(detail.conclusion()).contains("CHALLENGE").contains("DEVIATION").contains("CHALLENGE_PASSED");
        assertThat(detail.timings()).containsEntry("USER_WAIT", 1500L);
        assertThat(records.detail("missing", Locale.ENGLISH)).isNull();
    }

    @Test
    @DisplayName("An evaluation is kept as an outcome and closes its review")
    void anEvaluationIsKeptAsAnOutcomeAndClosesItsReview() {
        jdbc.update("INSERT INTO ctxa_zt_review_queue (observation_id, sample_day) VALUES ('block-1', CURRENT_DATE)");
        assertThat(records.reviewQueue()).extracting(item -> item.observationId()).containsExactly("block-1");

        records.evaluate("block-1", new Evaluation(false, "overreaction", "known user"), "admin");

        assertThat(jdbc.queryForMap("SELECT outcome_kind, evaluation_reason, actor FROM ctxa_zt_decision_outcome "
                + "WHERE observation_id = 'block-1' AND outcome_kind LIKE 'EVALUATED%'"))
                .containsEntry("outcome_kind", "EVALUATED_INVALID").containsEntry("evaluation_reason", "OVERREACTION")
                .containsEntry("actor", "admin");
        assertThat(records.reviewQueue()).isEmpty();
        assertThat(records.evaluate("missing", new Evaluation(true, null, null), "admin")).isNull();
        assertThatThrownBy(() -> records.evaluate("block-1", new Evaluation(null, null, null), "admin"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> records.evaluate("block-1", new Evaluation(false, "nonsense", null), "admin"))
                .isInstanceOf(IllegalArgumentException.class);

        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        Trust trust = service.trust("week", null, null, null, Locale.ENGLISH);
        assertThat(trust.outcomes().reviewValid().metric().denominator()).isEqualTo(1);
        assertThat(trust.outcomes().invalidReasons()).extracting(Share::key).containsExactly("OVERREACTION");
    }

    /**
     * A decision evaluated again is counted and listed under its latest evaluation alone; an allowed request confirmed
     * a breach is counted as one whatever its evaluation, and the overview warns of it.
     */
    @Test
    @DisplayName("The latest evaluation counts and a confirmed breach is warned of")
    void theLatestEvaluationCountsAndAConfirmedBreachIsWarnedOf() {
        ZeroTrustDecisionOutcomes earlier = new ZeroTrustDecisionOutcomes(() -> jdbc,
                Clock.fixed(now.minusSeconds(600), ZoneId.systemDefault()));
        earlier.evaluate("allow-0", null, "u1", null, true, null, "admin", null);
        earlier.evaluate("challenge-1", null, "u1", null, false,
                ZeroTrustDecisionOutcomes.EvaluationReason.OVERREACTION, "admin", null);
        records.evaluate("allow-0", new Evaluation(false, "MISSED_SIGNAL", null), "admin");
        records.evaluate("allow-1", new Evaluation(true, null, null), "admin");
        records.evaluate("allow-2", new Evaluation(true, null, null), "admin");
        records.evaluate("challenge-1", new Evaluation(true, null, null), "admin");
        records.evaluate("block-1", new Evaluation(false, "FACTS_WRONG", null), "admin");
        assertThat(records.confirmBreach("request-allow-2", null, "admin").already()).isFalse();
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Trust trust = service.trust("week", null, null, null, Locale.ENGLISH);
        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);
        ZeroTrustConsoleRange week = service.range("week", null, null);

        assertThat(trust.outcomes().reviewValid().metric()).extracting("numerator", "denominator")
                .containsExactly(3L, 5L);
        assertThat(trust.outcomes().stoppedReviewValid().metric()).extracting("numerator", "denominator")
                .containsExactly(1L, 2L);
        assertThat(trust.outcomes().allowedMissed()).as("a breach and an allowed decision found wrong")
                .extracting("numerator", "denominator").containsExactly(2L, 3L);
        assertThat(trust.outcomes().invalidReasons()).extracting(Share::key)
                .containsExactlyInAnyOrder("MISSED_SIGNAL", "FACTS_WRONG");
        assertThat(overview.alerts()).filteredOn(alert -> "allowedBreaches".equals(alert.key())).singleElement()
                .satisfies(alert -> {
                    assertThat(alert.severity()).isEqualTo("WARN");
                    assertThat(alert.message()).startsWith("1 ");
                    assertThat(alert.link()).contains("/decisions?action=ALLOW&outcome=ALLOWED_BREACH_CONFIRMED");
                });
        for (Map.Entry<String, List<String>> listed : Map.of(
                "EVALUATED_VALID", List.of("allow-1", "allow-2", "challenge-1"),
                "EVALUATED_INVALID", List.of("allow-0", "block-1"),
                "ALLOWED_BREACH_CONFIRMED", List.of("allow-2")).entrySet()) {
            assertThat(records.list(week, null, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null,
                    listed.getKey(), null, null), null).rows()).as(listed.getKey())
                    .extracting(row -> row.observationId()).containsExactlyInAnyOrderElementsOf(listed.getValue());
        }
    }

    /**
     * Each user's baseline as it is now beside what an established one needs, those not established first; where the
     * baselines cannot be read, the status of the user's latest decision and no number.
     */
    @Test
    @DisplayName("The trust screen shows how far each user's baseline is from established")
    void theTrustScreenShowsHowFarEachUsersBaselineIsFromEstablished() {
        assertThat(service.trust("week", null, null, null, Locale.ENGLISH).evidence().userBaselines())
                .hasSize(6).allSatisfy(user -> assertThat(user.learned()).isNull())
                .extracting(user -> user.user(), user -> user.status(), user -> user.decisions())
                .startsWith(tuple("u5", "PROVISIONAL", 1L), tuple("u6", "NONE", 1L))
                .contains(tuple("u1", "ESTABLISHED", 2L));

        BaselineLearningService learning = mock(BaselineLearningService.class);
        BaselineLearningService.PersonalBaselineProgress none = new BaselineLearningService.PersonalBaselineProgress(
                false, 0, 20, 0, 5, 0, 10, 0, 2);
        for (String user : List.of("u1", "u2", "u3", "u4", "u5", "u6")) {
            when(learning.personalBaselineProgress(null, user)).thenReturn(none);
        }
        when(learning.personalBaselineProgress(null, "u1")).thenReturn(
                new BaselineLearningService.PersonalBaselineProgress(true, 41, 20, 6, 5, 10, 10, 1, 2));
        when(learning.personalBaselineProgress(null, "u5")).thenReturn(
                new BaselineLearningService.PersonalBaselineProgress(true, 25, 20, 3, 5, 10, 10, 4, 2));
        service.setBaselines(() -> learning);

        List<ZeroTrustConsoleDtos.UserBaseline> users = service.trust("week", null, null, null, Locale.ENGLISH)
                .evidence().userBaselines();

        assertThat(users).filteredOn(user -> "u1".equals(user.user())).containsExactly(
                new ZeroTrustConsoleDtos.UserBaseline("u1", null, "ESTABLISHED", 2, 41L, 20, 6, 5, 10, 10, 1, 2));
        assertThat(users).filteredOn(user -> "u5".equals(user.user())).containsExactly(
                new ZeroTrustConsoleDtos.UserBaseline("u5", null, "PROVISIONAL", 1, 25L, 20, 3, 5, 10, 10, 4, 2));
        assertThat(users).filteredOn(user -> "u6".equals(user.user())).singleElement()
                .satisfies(user -> assertThat(user.status()).isEqualTo("NONE"));
    }

    /** The band names the version decisions are made with now, whatever decided in the period. */
    @Test
    @DisplayName("The band names the version in use")
    void theBandNamesTheVersionInUse() {
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).header().versionInUse()).isNull();

        service.setVersionInUse(tenant -> tenant == null ? "v2.0" : "v3.0");

        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).header().versionInUse())
                .isEqualTo("v2.0");
        assertThat(service.overview("week", null, null, "tenant-a", Locale.ENGLISH).header().versionInUse())
                .isEqualTo("v3.0");
    }

    /** Only a fact the business records supply can be connected on the console; one the application gives cannot. */
    @Test
    @DisplayName("The overview names a fact to connect only when the business records supply it")
    void theOverviewNamesAFactToConnectOnlyWhenTheBusinessRecordsSupplyIt() {
        Instant at = now.minus(Duration.ofHours(1));
        for (int i = 0; i < 3; i++) {
            decision(Map.of("observation_id", "cohort-" + i, "final_action", "ALLOW", "decision_summary_json",
                    "{\"unknown\":{\"PeerCohort\":\"NOT_INTEGRATED\"}}"), at);
        }
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        assertThat(service.trust("week", null, null, null, Locale.ENGLISH).evidence().unknownFacts())
                .first().satisfies(fact -> assertThat(fact.fact()).isEqualTo("PeerCohort"));
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).alerts())
                .filteredOn(alert -> "notIntegrated".equals(alert.key())).singleElement()
                .satisfies(alert -> assertThat(alert.message()).endsWith("Approval"));
    }

    /** Console decision 11.5: the three verdicts, by the criteria an operator set. */
    @Test
    @DisplayName("The adoption verdict is one of three")
    void theAdoptionVerdictIsOneOfThree() {
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        Instant at = now.minus(Duration.ofHours(1));
        for (int i = 0; i < 4; i++) {
            decision(Map.of("observation_id", "shadow-" + i, "user_id", "s" + i, "final_action", i == 0 ? "BLOCK" : "ALLOW",
                    "decision_boundary_mode", "SHADOW", "baseline_status", "ESTABLISHED"), at);
        }
        outcomes.evaluate("shadow-0", null, "s0", null, true, null, "admin", null);
        outcomes.evaluate("shadow-1", null, "s1", null, false, ZeroTrustDecisionOutcomes.EvaluationReason.MISSED_SIGNAL,
                "admin", null);
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        SecurityZeroTrustProperties.Adoption criteria = properties.getConsole().getAdoption();

        assertThat(service.adoption(null, Locale.ENGLISH).verdict()).as("too few decisions").isEqualTo("DATA_INSUFFICIENT");

        criteria.setMinObservedDays(1);
        criteria.setMinDecisions(4);
        criteria.setMinReviewSample(1);
        criteria.setMinReviewValidLowerBound(0.0);
        // Every decision was the model's, so a bound above 100% is the one criterion not met.
        criteria.setMinModelDecidedRatio(1.01);
        Adoption unmet = service.adoption(null, Locale.ENGLISH);
        assertThat(unmet.verdict()).isEqualTo("CONDITIONS_UNMET");
        assertThat(unmet.unmet()).isEqualTo(1);
        assertThat(unmet.criteria()).filteredOn(criterion -> "UNMET".equals(criterion.status()))
                .extracting(criterion -> criterion.key()).containsExactly("modelDecided");
        assertThat(unmet.wouldHave().stopped()).isEqualTo(1);
        assertThat(unmet.wouldHave().blockedAccounts()).isEqualTo(1);

        criteria.setMinModelDecidedRatio(0.95);
        Adoption recommended = service.adoption(null, Locale.ENGLISH);
        assertThat(recommended.criteria()).filteredOn(criterion -> !"INFO".equals(criterion.status()))
                .allSatisfy(criterion -> assertThat(criterion.status()).as(criterion.key()).isEqualTo("MET"));
        assertThat(recommended.verdict()).isEqualTo("RECOMMENDED");
        // The share found valid is of the stopped decisions; an allowed one found wrong is told beside it.
        assertThat(recommended.criteria()).filteredOn(criterion -> "reviewValid".equals(criterion.key())).singleElement()
                .satisfies(criterion -> assertThat(criterion.current()).extracting("numerator", "denominator")
                        .containsExactly(1L, 1L));
        assertThat(recommended.criteria()).filteredOn(criterion -> "allowedMissed".equals(criterion.key()))
                .singleElement().satisfies(criterion -> {
                    assertThat(criterion.status()).isEqualTo("INFO");
                    assertThat(criterion.current()).extracting("numerator", "denominator").containsExactly(1L, 1L);
                });
        assertThat(recommended.header().decisions()).as("the SHADOW decisions alone").isEqualTo(4);
        assertThat(recommended.header().users()).isEqualTo(4);
        assertThat(recommended.versionChange()).isNull();

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        assertThat(service.adoption(null, Locale.ENGLISH).verdict()).as("nothing to recommend once enforced")
                .isEqualTo("ENFORCING");
    }

    /**
     * The requests of a user a block stands on are decided by that block and leave no decision of their own: the nodes
     * count them, and only the calls of the trial, over every tenant.
     */
    @Test
    @DisplayName("The adoption counts the requests a block would have gone on stopping")
    void theAdoptionCountsTheRequestsABlockWouldHaveGoneOnStopping() {
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        Instant at = now.minus(Duration.ofHours(1));
        decision(Map.of("observation_id", "shadow-block", "user_id", "s1", "final_action", "BLOCK",
                "decision_boundary_mode", "SHADOW"), at);
        ZeroTrustCoverageCounter counter = new ZeroTrustCoverageCounter(() -> jdbc, "node-2", Clock.fixed(at,
                ZoneId.systemDefault()));
        counter.setObserving(() -> true);
        for (int i = 0; i < 3; i++) {
            counter.settled(ZeroTrustCoverageCounter.REUSED_OUTCOME, ZeroTrustAction.BLOCK);
        }
        counter.settled(ZeroTrustCoverageCounter.REUSED_OUTCOME, ZeroTrustAction.ALLOW);
        counter.settled(ZeroTrustCoverageCounter.REUSED_OUTCOME, ZeroTrustAction.CHALLENGE);
        Overview before = service.overview("week", null, null, null, Locale.ENGLISH);
        counter.flush();
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Adoption adoption = service.adoption(null, Locale.ENGLISH);
        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);

        assertThat(adoption.wouldHave().stopped()).isEqualTo(1);
        assertThat(adoption.wouldHave().followed().value()).isEqualTo(3.0);
        assertThat(service.adoption("tenant-a", Locale.ENGLISH).wouldHave().followed().noDataReason())
                .isEqualTo(ZeroTrustConsoleMetrics.TENANT_FILTERED);
        assertThat(overview.coverage().coverage().denominator()).as("no call is counted twice")
                .isEqualTo(before.coverage().coverage().denominator());
        assertThat(overview.coverage().noDecisionReasons()).extracting(Share::key).doesNotContain("WOULD_STOP", "BLOCK");
        assertThat(overview.coverage().noDecision().value() - before.coverage().noDecision().value())
                .as("the five calls answered by a decision in force").isEqualTo(5.0);
    }

    /** A trial of a model or a prompt version no longer used says nothing of the one that would be enforced. */
    @Test
    @DisplayName("The adoption counts from the version in use")
    void theAdoptionCountsFromTheVersionInUse() {
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        Instant replaced = now.minus(Duration.ofHours(6));
        Instant inUse = now.minus(Duration.ofHours(3));
        for (int i = 0; i < 5; i++) {
            decision(Map.of("observation_id", "old-" + i, "final_action", "BLOCK", "decision_boundary_mode", "SHADOW",
                    "model_id", "model-old"), replaced);
        }
        for (int i = 0; i < 2; i++) {
            decision(Map.of("observation_id", "new-" + i, "final_action", "ALLOW", "decision_boundary_mode", "SHADOW",
                    "model_id", "model-new"), inUse);
        }
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Adoption adoption = service.adoption(null, Locale.ENGLISH);

        assertThat(adoption.versionChange().earlierDecisions()).isEqualTo(5);
        assertThat(Instant.parse(adoption.versionChange().since())).isAfter(replaced).isBeforeOrEqualTo(inUse);
        assertThat(adoption.header().decisions()).isEqualTo(2);
        assertThat(adoption.wouldHave().stopped()).as("the blocks of the model before are not counted").isZero();
    }

    /**
     * SHADOW decides on a blocked user no more until an administrator handles the block, as ENFORCE does: a block found
     * wrong is lifted and its request learned, one found right stands until it is ended, of that decision and no other.
     */
    @Test
    @DisplayName("A block of SHADOW found wrong is lifted and learned, and one found right stands until it is ended")
    void aBlockOfShadowFoundWrongIsLiftedAndOneFoundRightStands() {
        RecordedDecisionLearning learning = mock(RecordedDecisionLearning.class);
        records.setRecordedLearning(learning);
        ShadowDecisionMemory memory = new ShadowDecisionMemory(new InMemoryZeroTrustActionRepository(), () -> false);
        records.setShadowMemory(memory);
        for (String user : List.of("s1", "s2", "s3")) {
            decision(Map.of("observation_id", "shadow-" + user, "user_id", user, "final_action", "BLOCK",
                    "decision_boundary_mode", "SHADOW"), now.minus(Duration.ofHours(1)));
            memory.remembers().writeFinalAction(user, ZeroTrustAction.BLOCK, Map.of("requestId",
                    "s2".equals(user) ? "request-later" : "request-shadow-" + user, "observationId", "shadow-" + user,
                    "processingGeneration", "1"));
        }
        Evaluation valid = new Evaluation(true, null, null);
        Evaluation wrong = new Evaluation(false, "OVERREACTION", null);

        assertThat(records.detail("shadow-s1", Locale.ENGLISH).shadowBlockStands()).isTrue();
        assertThat(records.evaluate("shadow-s1", wrong, "admin")).satisfies(saved -> {
            assertThat(saved.observedAgain()).isTrue();
            assertThat(saved.blockStands()).isFalse();
        });
        assertThat(records.evaluate("shadow-s3", valid, "admin")).satisfies(saved -> {
            assertThat(saved.observedAgain()).isFalse();
            assertThat(saved.blockStands()).isTrue();
        });
        assertThat(records.evaluate("shadow-s2", wrong, "admin").observedAgain()).as("a later block stands").isFalse();
        assertThat(records.evaluate("block-1", wrong, "admin").observedAgain()).as("ENFORCE has its release").isFalse();

        assertThat(memory.remembers().getCurrentAction("s1")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(memory.remembers().getCurrentAction("s2")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(memory.remembers().getCurrentAction("s3")).isEqualTo(ZeroTrustAction.BLOCK);
        ArgumentCaptor<RecordedRequest> learned = ArgumentCaptor.forClass(RecordedRequest.class);
        verify(learning).learnReleased(learned.capture());
        assertThat(learned.getValue().userId()).isEqualTo("s1");

        assertThat(records.observeAgain("shadow-s3", "admin").observationId()).isEqualTo("shadow-s3");
        assertThat(memory.remembers().getCurrentAction("s3")).isNotEqualTo(ZeroTrustAction.BLOCK);
        assertThat(records.detail("shadow-s3", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.shadowBlockStands()).isFalse();
            assertThat(detail.outcomes()).extracting(outcome -> outcome.kind())
                    .containsExactlyInAnyOrder("EVALUATED_VALID", "OBSERVED_AGAIN");
        });
        assertThatThrownBy(() -> records.observeAgain("shadow-s3", "admin")).as("nothing left to end")
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(records.observeAgain("missing", "admin")).isNull();
        verifyNoMoreInteractions(learning);
    }

    /**
     * The store of SHADOW that does not answer neither keeps the evaluation from being saved nor lets the screen say the
     * block is gone, and once decisions are enforced what SHADOW remembers holds nobody back.
     */
    @Test
    @DisplayName("An evaluation says when the block it found wrong could not be lifted")
    void anEvaluationSaysWhenTheBlockItFoundWrongCouldNotBeLifted() {
        InMemoryZeroTrustActionRepository store = spy(new InMemoryZeroTrustActionRepository());
        AtomicBoolean enforcing = new AtomicBoolean();
        ShadowDecisionMemory memory = new ShadowDecisionMemory(store, enforcing::get);
        records.setShadowMemory(memory);
        decision(Map.of("observation_id", "shadow-s1", "user_id", "s1", "final_action", "BLOCK",
                "decision_boundary_mode", "SHADOW"), now.minus(Duration.ofHours(1)));
        memory.remembers().writeFinalAction("s1", ZeroTrustAction.BLOCK, Map.of("requestId", "request-shadow-s1",
                "observationId", "shadow-s1", "processingGeneration", "1"));
        Evaluation wrong = new Evaluation(false, "OVERREACTION", null);

        doNothing().when(store).removeAllUserData(anyString());
        assertThat(records.evaluate("shadow-s1", wrong, "admin")).satisfies(saved -> {
            assertThat(saved.blockStands()).as("the store kept the block").isTrue();
            assertThat(saved.liftFailed()).isTrue();
        });
        doThrow(new IllegalStateException("the store does not answer")).when(store).readStoredActionOrThrow(anyString());
        assertThat(records.evaluate("shadow-s1", wrong, "admin")).satisfies(saved -> {
            assertThat(saved.liftFailed()).as("whether it stands is not known").isTrue();
            assertThat(saved.kind()).isEqualTo("EVALUATED_INVALID");
        });
        assertThat(records.evaluate("shadow-s1", new Evaluation(true, null, null), "admin").liftFailed()).isFalse();
        doCallRealMethod().when(store).readStoredActionOrThrow(anyString());

        assertThat(records.detail("shadow-s1", Locale.ENGLISH).shadowBlockStands()).isTrue();
        enforcing.set(true);
        assertThat(records.detail("shadow-s1", Locale.ENGLISH).shadowBlockStands()).as("ENFORCE does not ask SHADOW")
                .isFalse();
    }

    /** What nobody decided names no one who decided it, and the days without a decision do not thin the cost of a day. */
    @Test
    @DisplayName("An undecided request names no source, and a day's cost is of the days that used tokens")
    void anUndecidedRequestNamesNoSourceAndADaysCostIsOfTheDaysThatUsedTokens() {
        properties.getConsole().setPromptTokenPricePerMillion(1.0);
        properties.getConsole().setOutputTokenPricePerMillion(2.0);

        assertThat(records.detail("timeout-1", Locale.ENGLISH).source()).isNull();
        assertThat(records.detail("block-1", Locale.ENGLISH).source()).isEqualTo("MODEL_LESS");
        Double week = service.operations("week", null, null, null, Locale.ENGLISH).cost().costPerDay().value();
        assertThat(week).isPositive();
        assertThat(service.operations("month", null, null, null, Locale.ENGLISH).cost().costPerDay().value())
                .as("the same one day of decisions").isEqualTo(week);
    }

    /** A block goes on stopping its user's requests with no decision of their own: they are told beside the blocks. */
    @Test
    @DisplayName("The impact tells the requests a block in force went on stopping")
    void theImpactTellsTheRequestsABlockInForceWentOnStopping() {
        Overview before = service.overview("week", null, null, null, Locale.ENGLISH);
        ZeroTrustCoverageCounter counter = new ZeroTrustCoverageCounter(() -> jdbc, "node-2", Clock.fixed(
                now.minus(Duration.ofHours(1)), ZoneId.systemDefault()));
        for (int i = 0; i < 4; i++) {
            counter.stoppedInForce(ZeroTrustAction.BLOCK);
        }
        counter.stoppedInForce(ZeroTrustAction.CHALLENGE);
        counter.stoppedInForce(ZeroTrustAction.ALLOW);
        counter.stoppedInForce(null);
        counter.flush();

        Impact impact = service.impact("week", null, null, null, Locale.ENGLISH);
        Overview after = service.overview("week", null, null, null, Locale.ENGLISH);

        assertThat(impact.cost().blocks().standing().value()).isEqualTo(4.0);
        assertThat(impact.stopped().stopped()).as("no decision is added").isEqualTo(4);
        assertThat(after.coverage().coverage().denominator()).as("no protected call either")
                .isEqualTo(before.coverage().coverage().denominator());
        assertThat(after.coverage().noDecision().value()).isEqualTo(before.coverage().noDecision().value());
        assertThat(service.impact("week", null, null, "tenant-a", Locale.ENGLISH).cost().blocks().standing()
                .noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.TENANT_FILTERED);
    }

    /**
     * A breach is not the user's usual behaviour, nor is what the same session was allowed: each of them is taken back
     * once, a store that fails leaves them to be taken back again, and the allowance they left standing ends.
     */
    @Test
    @DisplayName("A confirmed breach takes back what its session taught")
    void aConfirmedBreachTakesBackWhatItsSessionTaught() {
        RecordedDecisionLearning learning = mock(RecordedDecisionLearning.class);
        records.setRecordedLearning(learning);
        ZeroTrustActionRepository inForce = new InMemoryZeroTrustActionRepository();
        records.setDecisionsInForce(inForce);
        inForce.writeFinalAction("thief", ZeroTrustAction.ALLOW, Map.of("requestId", "request-later-allow"));
        Instant at = now.minus(Duration.ofHours(1));
        for (String id : List.of("breach", "same-session", "other-session", "kept-stricter", "stopped")) {
            decision(Map.of("observation_id", id, "user_id", "thief", "final_action", "stopped".equals(id) ? "BLOCK"
                    : "ALLOW", "session_id", "other-session".equals(id) ? "sid-other" : "sid-stolen", "enforcement_result",
                    "kept-stricter".equals(id) ? "KEPT_STRICTER" : "APPLIED"), at);
        }
        when(learning.reverse(anyList())).thenReturn(false, true);

        assertThat(records.confirmBreach("request-breach", "a stolen session", "admin")).satisfies(first -> {
            assertThat(first.already()).isFalse();
            assertThat(first.learningReversed()).as("a store failed").isFalse();
        });
        assertThat(records.detail("breach", Locale.ENGLISH).breachStillLearned()).isTrue();
        assertThat(records.confirmBreach("request-breach", null, "admin")).satisfies(again -> {
            assertThat(again.already()).isTrue();
            assertThat(again.reversed()).isEqualTo(2);
            assertThat(again.learningReversed()).isTrue();
        });
        assertThat(records.confirmBreach("request-breach", null, "admin").reversed()).as("each once").isZero();

        ArgumentCaptor<List<RecordedRequest>> reversed = ArgumentCaptor.captor();
        verify(learning, times(2)).reverse(reversed.capture());
        assertThat(reversed.getValue()).extracting(RecordedRequest::eventId)
                .containsExactlyInAnyOrder("event-breach", "event-same-session");
        assertThat(inForce.getCurrentAction("thief")).isNotEqualTo(ZeroTrustAction.ALLOW);
        assertThat(records.detail("breach", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.learningReversedAt()).isNotNull();
            assertThat(detail.breachStillLearned()).isFalse();
        });
        assertThat(records.detail("other-session", Locale.ENGLISH).learningReversedAt()).isNull();
    }

    /**
     * When the model fails, an action is set without it and the request is asked about again: the answer is a decision
     * of its own, which the numbers count, the list shows and the request opens. Asked again in vain it is a failure.
     */
    @Test
    @DisplayName("The decision made once the model came back is counted, listed and opened")
    void theDecisionMadeOnceTheModelCameBackIsCountedListedAndOpened() {
        Instant at = now.minus(Duration.ofHours(1));
        decision(Map.of("observation_id", "failed-first", "request_id", "request-outage", "final_action", "CHALLENGE",
                "decision_source", "MODEL_LESS", "decision_change_cause", "TECHNICAL_FALLBACK"), at);
        decision(Map.of("observation_id", "again-in-vain", "request_id", "request-outage", "final_action", "CHALLENGE",
                "decision_source", "MODEL_LESS", "decision_change_cause", "TECHNICAL_FALLBACK", "attempt_kind", "AGAIN"),
                at.plusSeconds(10));
        decision(Map.of("observation_id", "again-block", "request_id", "request-outage", "final_action", "BLOCK",
                "attempt_kind", "AGAIN"), at.plusSeconds(20));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        ZeroTrustConsoleRange week = service.range("week", null, null);

        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);
        List<String> blocks = rows(week, new ZeroTrustDecisionRecords.Filter("BLOCK", null, null, null, null, null, null,
                null));
        List<String> failed = rows(week, new ZeroTrustDecisionRecords.Filter(ZeroTrustDecisionRecords.FAILED, null, null,
                null, null, null, null, null));
        long failures = service.operations("week", null, null, null, Locale.ENGLISH).failureTrend().stream()
                .mapToLong(point -> point.byKind().values().stream().mapToLong(Long::longValue).sum()).sum();
        DecisionDetail again = records.detail("again-block", Locale.ENGLISH);

        assertThat(overview.summary().decisions()).as("the ten, the first and the answer").isEqualTo(12);
        assertThat(overview.summary().blocks()).isEqualTo(2);
        assertThat(overview.listed().decisions()).isEqualTo(12);
        assertThat(overview.listed().byAction()).containsEntry("BLOCK", (long) blocks.size());
        assertThat(blocks).containsExactlyInAnyOrder("block-1", "again-block");
        assertThat(failed).containsExactlyInAnyOrder("timeout-1", "block-1", "failed-first", "again-in-vain");
        assertThat(failures).isEqualTo(failed.size());
        assertThat(records.observationOfRequest("request-outage")).as("what applies now").isEqualTo("again-block");
        assertThat(again.action()).isEqualTo("BLOCK");
        assertThat(again.attempt()).isEqualTo("AGAIN");
        assertThat(again.sameRequest()).as("every judgement of the request, the asking that failed too")
                .extracting(other -> other.observationId()).containsExactly("failed-first", "again-in-vain");
    }

    /** SHADOW stops nothing: its decisions are never added to those that did stop a request, and are said beside them. */
    @Test
    @DisplayName("A screen counts the decisions of one mode and says what it leaves out")
    void aScreenCountsTheDecisionsOfOneModeAndSaysWhatItLeavesOut() {
        Instant at = now.minus(Duration.ofHours(1));
        for (int i = 0; i < 3; i++) {
            decision(Map.of("observation_id", "shadow-" + i, "user_id", "s" + i, "final_action", i == 0 ? "BLOCK" : "ALLOW",
                    "decision_boundary_mode", "SHADOW"), at);
        }
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Overview enforce = service.overview("week", null, null, null, Locale.ENGLISH);
        assertThat(enforce.summary().stopped()).isEqualTo(4);
        assertThat(enforce.header().countedMode()).isEqualTo("ENFORCE");
        assertThat(enforce.header().otherModes()).singleElement().satisfies(other -> {
            assertThat(other.mode()).isEqualTo("SHADOW");
            assertThat(other.decisions()).isEqualTo(3);
            assertThat(other.stopped()).isEqualTo(1);
        });
        assertThat(enforce.listed().decisions()).as("the list shows every mode's").isEqualTo(13);
        assertThat(service.impact("week", null, null, null, Locale.ENGLISH).header().decisions()).isEqualTo(10);
        assertThat(service.trust("week", null, null, null, Locale.ENGLISH).header().decisions()).isEqualTo(10);

        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH)).satisfies(shadow -> {
            assertThat(shadow.summary().decisions()).isEqualTo(3);
            assertThat(shadow.summary().stopped()).isEqualTo(1);
        });
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.DISABLED);
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).header().countedMode())
                .as("off: the mode that decided last").isEqualTo("SHADOW");
    }

    /** An outage leaves most requests without any decision, which is what is warned of. */
    @Test
    @DisplayName("Requests the model left undecided are warned of")
    void requestsTheModelLeftUndecidedAreWarnedOf() {
        Instant at = now.minus(Duration.ofMinutes(20));
        // With the time-out and the decision without the model every test has: nine failures.
        for (int i = 0; i < 7; i++) {
            decision(Map.of("observation_id", "timeout-out-" + i, "final_action", "PENDING_ANALYSIS", "attempt_kind",
                    "TIMEOUT", "success", false, "failure_type", "EVENT_TIMEOUT"), at);
        }
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).alerts()).extracting(Alert::key)
                .doesNotContain("decisionFailures");

        decision(Map.of("observation_id", "again-in-vain", "final_action", "CHALLENGE", "attempt_kind", "AGAIN",
                "decision_source", "MODEL_LESS", "decision_change_cause", "TECHNICAL_FALLBACK"), at);
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        assertThat(service.overview("week", null, null, null, Locale.ENGLISH).alerts())
                .filteredOn(alert -> "decisionFailures".equals(alert.key())).singleElement().satisfies(alert -> {
                    assertThat(alert.severity()).isEqualTo("WARN");
                    assertThat(alert.message()).startsWith("10 ");
                    assertThat(alert.link()).endsWith("/decisions?period=day&action=FAILED");
                });
    }

    /** While the store the decisions are kept in does not answer, the calls go on: the screens say so. */
    @Test
    @DisplayName("A store that does not answer is shown, and the calls it let through once it is back")
    void aStoreThatDoesNotAnswerIsShownAndTheCallsItLetThroughOnceItIsBack() {
        StoreGate redis = mock(StoreGate.class);
        ContexaStores stores = mock(ContexaStores.class);
        when(stores.redis()).thenReturn(redis);
        when(redis.isDown()).thenReturn(true);
        ZeroTrustConsoleService distributed = new ZeroTrustConsoleService(() -> jdbc, properties, null,
                ContexaJsonMappers.mapper(), () -> null, false, clock);
        distributed.setStores(() -> stores);

        assertThat(distributed.overview("week", null, null, null, Locale.ENGLISH).alerts()).first().satisfies(alert -> {
            assertThat(alert.key()).isEqualTo("storeDown");
            assertThat(alert.severity()).isEqualTo("BAD");
        });
        assertThat(stateStore(distributed)).isEqualTo("BAD REDIS_DOWN");

        when(redis.isDown()).thenReturn(false);
        assertThat(stateStore(distributed)).isEqualTo("GOOD REDIS");
        assertThat(distributed.overview("week", null, null, null, Locale.ENGLISH).alerts()).extracting(Alert::key)
                .doesNotContain("storeDown", "storeWasDown");
        jdbc.update("INSERT INTO ctxa_audit_log (timestamp, principal_name, resource_identifier, decision, event_category, "
                + "action, details) VALUES (?, 'SYSTEM', 'ContexaStores', 'NO_DECISION', 'SECURITY_ERROR', ?, "
                + "'{\"calls\":7}')", Timestamp.from(now.minus(Duration.ofHours(3))), UndecidedCallsAudit.ACTION);
        try {
            assertThat(distributed.overview("week", null, null, null, Locale.ENGLISH).alerts()).first()
                    .satisfies(alert -> {
                        assertThat(alert.key()).isEqualTo("storeWasDown");
                        assertThat(alert.message()).startsWith("7 ");
                    });
        } finally {
            // The audit log is no table the other tests empty.
            jdbc.update("DELETE FROM ctxa_audit_log WHERE action = ?", UndecidedCallsAudit.ACTION);
        }
    }

    private static String stateStore(ZeroTrustConsoleService console) {
        return console.operations("week", null, null, null, Locale.ENGLISH).components().stream()
                .filter(component -> "STATE_STORE".equals(component.key()))
                .map(component -> component.status() + " " + component.value()).findFirst().orElseThrow();
    }

    /** The trial shown while ENFORCE is in effect ended when it took over: nothing after that was observed. */
    @Test
    @DisplayName("The trial before ENFORCE ends where ENFORCE took over")
    void theTrialBeforeEnforceEndsWhereEnforceTookOver() {
        Instant started = now.minus(Duration.ofDays(6));
        Instant ended = now.minus(Duration.ofDays(2));
        modeChange(started, "ENFORCE", "SHADOW");
        modeChange(ended, "SHADOW", "ENFORCE");
        try {
            decision(Map.of("observation_id", "trial-allow", "final_action", "ALLOW", "decision_boundary_mode", "SHADOW"),
                    started.plus(Duration.ofHours(2)));
            decision(Map.of("observation_id", "trial-block", "final_action", "BLOCK", "decision_boundary_mode", "SHADOW"),
                    ended.minus(Duration.ofHours(3)));
            decision(Map.of("observation_id", "trial-block-2", "final_action", "BLOCK", "decision_boundary_mode", "SHADOW"),
                    ended.minus(Duration.ofHours(2)));
            decision(Map.of("observation_id", "before-trial", "final_action", "BLOCK", "decision_boundary_mode", "SHADOW"),
                    started.minus(Duration.ofDays(3)));
            // A first run rebuilds the last 48 hours alone, so each part of the time before is counted by a run of its day
            for (Instant run : List.of(started.minus(Duration.ofDays(2)), started.plus(Duration.ofHours(3)), ended)) {
                new ZeroTrustHourlyStats(() -> jdbc, properties, null, Clock.fixed(run, ZoneId.systemDefault()))
                        .rebuildOnce();
            }

            Adoption adoption = service.adoption(null, Locale.ENGLISH);

            assertThat(Instant.parse(adoption.observedUntil())).isEqualTo(ended);
            assertThat(adoption.observedDays()).as("the days up to the change").isEqualTo(3);
            assertThat(adoption.header().decisions()).isEqualTo(3);
            assertThat(adoption.wouldHave().blockedAccounts()).as("one user").isEqualTo(1);
            assertThat(adoption.wouldHave().blocks()).isEqualTo(2);
            ZeroTrustConsoleRange linked = service.range("custom", adoption.header().period().from(),
                    adoption.header().period().to());
            assertThat(rows(linked, new ZeroTrustDecisionRecords.Filter("BLOCK", null, null, null, null, null, "SHADOW",
                    null))).containsExactlyInAnyOrder("trial-block", "trial-block-2");
        } finally {
            jdbc.update("DELETE FROM ctxa_audit_log WHERE event_category = 'ZERO_TRUST_MODE_CHANGED'");
        }
    }

    private static void modeChange(Instant at, String from, String to) {
        jdbc.update("INSERT INTO ctxa_audit_log (timestamp, principal_name, resource_identifier, decision, event_category, "
                + "details) VALUES (?, 'admin', 'contexa.security.zerotrust.mode', ?, 'ZERO_TRUST_MODE_CHANGED', ?)",
                Timestamp.from(at), to, "{\"previousMode\":\"" + from + "\"}");
    }

    /** What a reason cites is read from the row, or from the sealed prompt for a row stored before it was kept. */
    @Test
    @DisplayName("Every reason says what its fact stated")
    void everyReasonSaysWhatItsFactStated() {
        Instant at = now.minus(Duration.ofMinutes(20));
        decision(Map.of("observation_id", "cited", "request_id", "request-cited", "idempotency_key", "identity-cited",
                "decision_summary_json", "{\"reasons\":[{\"code\":\"NEW_USER\",\"fact\":\"B1\"},"
                        + "{\"code\":\"MISSING_EVIDENCE\",\"fact\":\"U1\"},{\"code\":\"DEVIATION_DEVICE\",\"fact\":\"S6\"}]}"), at);
        String[][] cited = {{"NEW_USER", "B1"}, {"MISSING_EVIDENCE", "U1"}, {"DEVIATION_DEVICE", "S6"}};
        for (int i = 0; i < cited.length; i++) {
            jdbc.update("INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, "
                    + "fact_id, created_at) VALUES ('cited', ?, ?, 'OTHER', ?, ?)", i + 1, cited[i][0], cited[i][1],
                    Timestamp.from(at));
        }
        sealedPackage("package-cited", "request-cited", "identity-cited", at);
        jdbc.update("UPDATE ctxa_sealed_evidence_package SET user_prompt_text = ? WHERE package_id = 'package-cited'",
                "=== USER BASELINE (learned) ===\n[B1] BaselineStatus: NONE (no learned requests)\n"
                        + "=== UNKNOWN ===\nUnknown: unavailable-now: [U1] RoleScope (no peers besides the user)\n");

        List<ZeroTrustConsoleDtos.ReasonView> reasons = new ZeroTrustDecisionRecords(() -> jdbc, outcomes,
                I18nTestSupport.englishMessageSource(), ContexaJsonMappers.mapper(), clock).detail("cited", Locale.ENGLISH)
                .reasons();

        assertThat(reasons).extracting(ZeroTrustConsoleDtos.ReasonView::factName)
                .containsExactly("BaselineStatus", "RoleScope", null);
        assertThat(reasons).extracting(ZeroTrustConsoleDtos.ReasonView::factText).as("none stands without words")
                .doesNotContainNull().doesNotHaveDuplicates();
    }

    /** The slowest decisions first, decisions only, as the AI monitor's slow requests. */
    @Test
    @DisplayName("The slowest decisions come first")
    void theSlowestDecisionsComeFirst() {
        jdbc.update("UPDATE ctxa_ai_security_decision_observation SET total_analysis_ms = 9000 "
                + "WHERE observation_id IN ('challenge-2', 'retry-1', 'timeout-1')");
        jdbc.update("UPDATE ctxa_ai_security_decision_observation SET total_analysis_ms = 5000 "
                + "WHERE observation_id = 'block-1'");

        DecisionPage slowest = records.slowest(service.range("week", null, null), null, null);

        assertThat(slowest.nextCursor()).isNull();
        assertThat(slowest.rows()).hasSize(10);
        assertThat(slowest.rows()).extracting(DecisionRow::observationId).startsWith("challenge-2", "block-1")
                .doesNotContain("retry-1", "timeout-1");
        assertThat(slowest.rows().get(0).totalMs()).isEqualTo(9000L);
    }

    /** The AI monitor's past windows, newest first, for all tenants only. */
    @Test
    @DisplayName("The AI monitor's past windows are shown")
    void theAiMonitorsPastWindowsAreShown() {
        jdbc.execute("TRUNCATE ctxa_ai_security_monitoring_session_summary");
        Instant end = now.minus(Duration.ofDays(3));
        for (String[] window : new String[][] {{"window-old", "10"}, {"window-new", "2"}}) {
            Instant ended = window[0].equals("window-new") ? end : end.minus(Duration.ofDays(Long.parseLong(window[1])));
            jdbc.update("INSERT INTO ctxa_ai_security_monitoring_session_summary (session_id, started_at, ended_at, "
                    + "llm_decision_count, failure_rate, timeout_rate, p95_latency_ms, recommendation, reset_by, "
                    + "reset_reason) VALUES (?, ?, ?, 120, 0.12, 0.04, 6400, 'DO_NOT_RECOMMEND', 'admin', 'trial')",
                    window[0], Timestamp.from(ended.minus(Duration.ofDays(1))), Timestamp.from(ended));
        }

        Adoption adoption = service.adoption(null, Locale.ENGLISH);

        assertThat(adoption.pastWindows()).hasSize(2);
        assertThat(adoption.pastWindows().get(0).endedAt()).isEqualTo(end.toString());
        assertThat(adoption.pastWindows().get(0)).satisfies(window -> {
            assertThat(window.decisions()).isEqualTo(120);
            assertThat(window.failureRate()).isEqualTo(0.12);
            assertThat(window.p95LatencyMs()).isEqualTo(6400.0);
            assertThat(window.recommendation()).isEqualTo("DO_NOT_RECOMMEND");
            assertThat(window.closedBy()).isEqualTo("admin");
        });
        assertThat(service.adoption("tenant-a", Locale.ENGLISH).pastWindows()).as("the windows have no tenant").isEmpty();
    }

    /** The security event log and the blocked users open a request's decision by its request. */
    @Test
    @DisplayName("A request opens its first decision")
    void aRequestOpensItsFirstDecision() {
        decision(Map.of("observation_id", "challenge-1-again", "user_id", "u1", "final_action", "CHALLENGE",
                "attempt_kind", "RETRY", "request_id", "request-c1"), now.minus(Duration.ofMinutes(10)));

        assertThat(records.observationOfRequest("request-c1")).isEqualTo("challenge-1");
        assertThat(records.observationOfRequest("request-timeout-1")).isEqualTo("timeout-1");
        assertThat(records.observationOfRequest("request-nobody-sent")).isNull();
        assertThat(records.observationOfRequest(" ")).isNull();
    }

    /**
     * A request judged again has a decision, an audit record and a sealed package per judgement; each decision
     * opens its own, by its event, not the newest of the request.
     */
    @Test
    @DisplayName("A decision judged again opens its own audit record and sealed package")
    void aDecisionJudgedAgainOpensItsOwnAuditRecordAndSealedPackage() {
        Instant at = now.minus(Duration.ofMinutes(20));
        decision(Map.of("observation_id", "judged-first", "request_id", "request-again", "event_id", "event-again",
                "idempotency_key", "identity-first", "decision_source", "MODEL_LESS"), at);
        decision(Map.of("observation_id", "judged-again", "request_id", "request-again", "event_id",
                "event-again-again-1", "attempt_kind", "AGAIN", "idempotency_key", "identity-again"), at.plusSeconds(60));
        decision(Map.of("observation_id", "judged-unkeyed", "request_id", "request-unkeyed", "event_id", "event-unkeyed",
                "metadata_json", "{\"eventProcessingIdentity\":\"identity-unkeyed\"}"), at);
        long firstAudit = audit("request-again", "event-again", at);
        long againAudit = audit("request-again", "event-again-again-1", at.plusSeconds(60));
        sealedPackage("package-first", "request-again", "identity-first", at);
        sealedPackage("package-again", "request-again", "identity-again", at.plusSeconds(60));
        sealedPackage("package-unkeyed", "request-unkeyed", "identity-unkeyed", at);

        DecisionDetail first = records.detail("judged-first", Locale.ENGLISH);
        DecisionDetail again = records.detail("judged-again", Locale.ENGLISH);

        assertThat(first.auditId()).isEqualTo(firstAudit);
        assertThat(first.packageId()).isEqualTo("package-first");
        assertThat(again.auditId()).isEqualTo(againAudit);
        assertThat(again.packageId()).isEqualTo("package-again");
        assertThat(records.detail("judged-unkeyed", Locale.ENGLISH).packageId())
                .as("a row without the identity column finds it in its metadata").isEqualTo("package-unkeyed");
        assertThat(records.detail("judged-unkeyed", Locale.ENGLISH).auditId()).as("no audit record of its event")
                .isNull();
    }

    /**
     * The model's sentence and the engine's are apart; a row stored before kept one sentence, read by who set the
     * action.
     */
    @Test
    @DisplayName("The model's words are never the engine's")
    void theModelsWordsAreNeverTheEngines() {
        Instant at = now.minus(Duration.ofMinutes(20));
        String ended = "Layer2 returned ESCALATE, so final autonomous action was terminalized to CHALLENGE by tiered "
                + "strategy policy.";
        decision(Map.of("observation_id", "kept-apart", "decision_summary_json",
                "{\"modelReason\":\"A device the user never used.\",\"engineReason\":\"" + ended + "\"}",
                "decision_source", "ENGINE_CHANGED", "decision_change_cause", "LAYER2_ESCALATE_TERMINALIZED"), at);
        decision(Map.of("observation_id", "older-model-less", "decision_source", "MODEL_LESS", "decision_summary_json",
                "{\"reason\":\"[AI Native] Layer 2 LLM call failed\"}"), at);
        decision(Map.of("observation_id", "older-ended", "decision_source", "MODEL_LESS",
                "decision_change_cause", "LAYER2_ESCALATE_TERMINALIZED", "decision_summary_json",
                "{\"reason\":\"" + ended + "\"}"), at);
        decision(Map.of("observation_id", "older-changed", "decision_source", "ENGINE_CHANGED",
                "decision_summary_json", "{\"reason\":\"A device the user never used.\\n" + ended + "\"}"), at);
        decision(Map.of("observation_id", "older-model", "decision_summary_json",
                "{\"reason\":\"A device the user never used.\"}"), at);

        assertThat(records.detail("kept-apart", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.modelReason()).isEqualTo("A device the user never used.");
            assertThat(detail.engineReason()).isEqualTo(ended);
        });
        assertThat(records.detail("older-model-less", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.modelReason()).isNull();
            assertThat(detail.engineReason()).isEqualTo("[AI Native] Layer 2 LLM call failed");
        });
        assertThat(records.detail("older-ended", Locale.ENGLISH).modelReason()).isNull();
        assertThat(records.detail("older-changed", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.modelReason()).isEqualTo("A device the user never used.");
            assertThat(detail.engineReason()).isEqualTo(ended);
        });
        assertThat(records.detail("older-model", Locale.ENGLISH)).satisfies(detail -> {
            assertThat(detail.modelReason()).isEqualTo("A device the user never used.");
            assertThat(detail.engineReason()).isNull();
        });
    }

    /** The comparison with the usual reads in words, with the usual values the newer rows keep. */
    @Test
    @DisplayName("The comparison with the usual reads in words")
    void theComparisonWithTheUsualReadsInWords() {
        ZeroTrustDecisionRecords worded = new ZeroTrustDecisionRecords(() -> jdbc, outcomes,
                I18nTestSupport.englishMessageSource(), ContexaJsonMappers.mapper(), clock);
        Instant at = now.minus(Duration.ofMinutes(20));
        decision(Map.of("observation_id", "with-usual", "decision_summary_json", "{\"usualKept\":true,\"deviations\":["
                + "{\"dimension\":\"DAY\",\"current\":\"Mon\",\"compared\":true,\"different\":true,"
                + "\"explanation\":\"UNEXPLAINED\",\"usualValues\":[\"Tue\",\"Wed\"],\"seen\":0,\"of\":12},"
                + "{\"dimension\":\"LOGIN_METHOD\",\"current\":\"PASSWORD+ONE_TIME_CODE\",\"compared\":true,"
                + "\"different\":false,\"usual\":\"PASSWORD\",\"usualValues\":[\"PASSWORD\"]}]}"), at);
        decision(Map.of("observation_id", "without-usual", "decision_summary_json", "{\"deviations\":["
                + "{\"dimension\":\"ACTION\",\"current\":\"WRITE\",\"compared\":true,\"different\":false}]}"), at);

        DecisionDetail with = worded.detail("with-usual", Locale.KOREAN);
        DecisionDetail without = worded.detail("without-usual", Locale.KOREAN);

        assertThat(with.usualKept()).isTrue();
        assertThat(with.deviations()).extracting(row -> row.get("currentText"), row -> row.get("usualText"))
                .containsExactly(tuple("월요일", "화, 수 · 이번 값은 12번 중 0번"), tuple("비밀번호 + 일회용 코드", "비밀번호"));
        assertThat(without.usualKept()).as("stored before the usual values were kept").isFalse();
        assertThat(without.deviations()).singleElement().satisfies(row -> {
            assertThat(row.get("currentText")).isEqualTo("쓰기");
            assertThat(row.get("usualText")).isNull();
        });
    }

    /**
     * The role scope fact a reason cites reads in words of the request's language, its category code
     * included, and the session's repeat with its action's word; the value the engine gave the model stays as it was.
     */
    @Test
    @DisplayName("The role scope fact reads in words")
    void theRoleScopeFactReadsInWords() {
        ZeroTrustDecisionRecords worded = new ZeroTrustDecisionRecords(() -> jdbc, outcomes,
                I18nTestSupport.englishMessageSource(), ContexaJsonMappers.mapper(), clock);
        Instant at = now.minus(Duration.ofMinutes(20));
        String roleScope = "action EXPORT against the scope group's actions (READ); category CUSTOMER_RECORDS against"
                + " the scope group's categories (CUSTOMER_RECORDS); scope group of 25 other users; evidence PROVISIONAL";
        decision(Map.of("observation_id", "role-scope", "final_action", "CHALLENGE", "decision_summary_json",
                "{\"reasons\":[{\"code\":\"DATA_NATURE_MISMATCH\",\"fact\":\"F3\",\"factValue\":\"" + roleScope + "\"},"
                        + "{\"code\":\"REPEAT_IN_SESSION\",\"fact\":\"F2\",\"factValue\":\"5th EXPORT in this session\"}]}"),
                at);
        jdbc.update("INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, fact_id,"
                + " fact_name, created_at) VALUES ('role-scope', 1, 'DATA_NATURE_MISMATCH', ?, 'F3', 'RoleScope', ?),"
                + " ('role-scope', 2, 'REPEAT_IN_SESSION', ?, 'F2', 'RepeatInSession', ?)",
                ZeroTrustConsoleService.groupOf("DATA_NATURE_MISMATCH"), Timestamp.from(at),
                ZeroTrustConsoleService.groupOf("REPEAT_IN_SESSION"), Timestamp.from(at));

        DecisionDetail korean = worded.detail("role-scope", Locale.KOREAN);
        DecisionDetail english = worded.detail("role-scope", Locale.ENGLISH);

        assertThat(korean.reasons()).extracting(reason -> reason.factValue(), reason -> reason.factText()).containsExactly(
                tuple(roleScope, "요청한 행동 내보내기, 범위 그룹의 행동 읽기 · 요청한 업무 범주 customer records, 범위 그룹의"
                        + " 업무 범주 customer records · 범위 그룹의 다른 사용자 25명 · 근거가 아직 잠정적임"),
                tuple("5th EXPORT in this session", "이 세션의 5번째 내보내기"));
        assertThat(english.reasons().get(0).factText()).startsWith("requested action Export, the scope group actions Read")
                .doesNotContain("CUSTOMER_RECORDS");
        assertThat(english.reasons().get(1).factText()).isEqualTo("5th Export in this session");
    }

    /**
     * An older decision's approval fact (v20 notation) reads each line whole in words, the notes after its dash
     * included, and its policy by its name; the engine's value stays as it was.
     */
    @Test
    @DisplayName("An older approval fact reads its notes in words")
    void anOlderApprovalFactReadsItsNotesInWords() {
        ZeroTrustDecisionRecords worded = new ZeroTrustDecisionRecords(() -> jdbc, outcomes,
                I18nTestSupport.englishMessageSource(), ContexaJsonMappers.mapper(), clock);
        Instant at = now.minus(Duration.ofMinutes(20));
        String approval = "APR-2 by pm-12, PENDING, GB-500 — does not cover: is PENDING; covers another target (host)";
        String policy = "EXPORT_APPROVAL requires a covering approval";
        decision(Map.of("observation_id", "older-approval", "final_action", "BLOCK", "decision_summary_json",
                "{\"reasons\":[{\"code\":\"APPROVAL_MISSING\",\"fact\":\"F4\",\"factValue\":\"" + approval + "\"},"
                        + "{\"code\":\"POLICY_UNMET\",\"fact\":\"F2\",\"factValue\":\"" + policy + "\"}]}"), at);
        jdbc.update("INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, fact_id,"
                + " fact_name, created_at) VALUES ('older-approval', 1, 'APPROVAL_MISSING', ?, 'F4', 'Approval', ?),"
                + " ('older-approval', 2, 'POLICY_UNMET', ?, 'F2', 'Policy', ?)",
                ZeroTrustConsoleService.groupOf("APPROVAL_MISSING"), Timestamp.from(at),
                ZeroTrustConsoleService.groupOf("POLICY_UNMET"), Timestamp.from(at));

        DecisionDetail korean = worded.detail("older-approval", Locale.KOREAN);

        assertThat(korean.reasons()).extracting(reason -> reason.factValue(), reason -> reason.factText()).containsExactly(
                tuple(approval, "APR-2 · 승인자 pm-12 · 대기 · GB-500 — 이 요청을 덮지 않음: 상태 대기, 다른 대상용(호스트)"),
                tuple(policy, "\"export approval\" 정책: 이 일을 덮는 승인 필요"));
    }

    /**
     * The comparison of a CHALLENGE decision as its summary kept it, cut at 300 characters, reads in
     * words up to its last whole part; the engine's words are gone from the words and kept in the value.
     */
    @Test
    @DisplayName("The comparison fact the summary cut reads in words")
    void theComparisonFactTheSummaryCutReadsInWords() {
        ZeroTrustDecisionRecords worded = new ZeroTrustDecisionRecords(() -> jdbc, outcomes,
                I18nTestSupport.englishMessageSource(), ContexaJsonMappers.mapper(), clock);
        Instant at = now.minus(Duration.ofMinutes(20));
        String deviations = "4 of 7 compared -> network 203.0.113.0/24 seen 0 of 1 on 0 of 1 days, first time (baseline"
                + " not established); device Firefox/118 on LINUX seen 0 of 1 on 0 of 1 days, first time (baseline not"
                + " established); action EXPORT seen 0 of 1 on 0 of 1 days, first time (baseline not established); class"
                + " SENSITIVE";
        decision(Map.of("observation_id", "cut-comparison", "final_action", "CHALLENGE", "decision_summary_json",
                "{\"reasons\":[{\"code\":\"DEVIATION_DEVICE\",\"fact\":\"F1\",\"factValue\":\"" + deviations + "\"}]}"),
                at);
        jdbc.update("INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, fact_id,"
                + " fact_name, created_at) VALUES ('cut-comparison', 1, 'DEVIATION_DEVICE', ?, 'F1',"
                + " 'DeviationsFromBaseline', ?)", ZeroTrustConsoleService.groupOf("DEVIATION_DEVICE"), Timestamp.from(at));

        DecisionDetail korean = worded.detail("cut-comparison", Locale.KOREAN);
        DecisionDetail english = worded.detail("cut-comparison", Locale.ENGLISH);

        assertThat(deviations).hasSize(ZeroTrustFactWords.KEPT_LENGTH);
        assertThat(korean.reasons()).singleElement().satisfies(reason -> {
            assertThat(reason.factValue()).isEqualTo(deviations);
            assertThat(reason.factText()).startsWith("비교한 7개 중 4개 다름: 네트워크 203.0.113.0/24 (1번 중 0번,")
                    .contains("기기 Firefox/118 · Linux").contains("작업 내보내기").endsWith("대상 등급 민감 …")
                    .doesNotContainPattern("\\b(LINUX|EXPORT|SENSITIVE)\\b");
        });
        assertThat(english.reasons().get(0).factText()).contains("Device Firefox/118 · Linux", "Action Export")
                .endsWith("Resource class Sensitive …").doesNotContainPattern("\\b(LINUX|EXPORT|SENSITIVE)\\b");
    }

    /** A decision whose model answer still broke a rule shows it and waits in the review queue for it. */
    @Test
    @DisplayName("A decision that broke a rule shows it and waits for review")
    void aDecisionThatBrokeARuleShowsItAndWaitsForReview() {
        decision(Map.of("observation_id", "broke-a-rule", "final_action", "ALLOW", "decision_summary_json",
                "{\"ruleBreaches\":[{\"layer\":\"Layer1\",\"rule\":\"REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH\","
                        + "\"codes\":[\"REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH\"]}]}"), now.minus(Duration.ofMinutes(20)));
        jdbc.update("INSERT INTO ctxa_zt_review_queue (observation_id, sample_day, review_reason) "
                + "VALUES ('broke-a-rule', CURRENT_DATE, 'RULE_BREACH')");
        jdbc.update("INSERT INTO ctxa_zt_review_queue (observation_id, sample_day) VALUES ('block-1', CURRENT_DATE)");

        DecisionDetail detail = records.detail("broke-a-rule", Locale.ENGLISH);

        assertThat(detail.ruleBreaches()).singleElement()
                .satisfies(breach -> assertThat(breach).containsEntry("layer", "Layer1"));
        assertThat(detail.inReview()).isTrue();
        assertThat(detail.reviewReason()).isEqualTo("RULE_BREACH");
        assertThat(records.reviewQueue()).extracting(item -> item.observationId(), item -> item.reason())
                .containsExactlyInAnyOrder(tuple("broke-a-rule", "RULE_BREACH"), tuple("block-1", "SAMPLE"));
    }

    /**
     * The store of the decisions is measured once the rows keep their store time; a period whose decisions were
     * stored before says so, not that it had no decision.
     */
    @Test
    @DisplayName("The decision store says why it has no time")
    void theDecisionStoreSaysWhyItHasNoTime() {
        Operations before = service.operations("week", null, null, null, Locale.ENGLISH);
        assertThat(before.components()).filteredOn(component -> "DECISION_STORE".equals(component.key())).singleElement()
                .satisfies(component -> {
                    assertThat(component.status()).isEqualTo("UNKNOWN");
                    assertThat(component.noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.NOT_MEASURED);
                });

        jdbc.update("UPDATE ctxa_ai_security_decision_observation SET persist_ms = 4");
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        Operations after = service.operations("week", null, null, null, Locale.ENGLISH);

        assertThat(after.components()).filteredOn(component -> "DECISION_STORE".equals(component.key())).singleElement()
                .satisfies(component -> {
                    assertThat(component.status()).isEqualTo("GOOD");
                    assertThat(component.noDataReason()).isNull();
                });
        assertThat(after.latency()).filteredOn(stage -> "PERSIST".equals(stage.stage())).singleElement()
                .satisfies(stage -> assertThat(stage.measured()).isEqualTo(10));
    }

    /**
     * The screens' remaining elements: the change from the period before, every "no decision" of a
     * day, the base of the main reasons, the release median and the code requests from the hourly table, the daily
     * sources, the user's wait among the stages, the past records, the storage.
     */
    @Test
    @DisplayName("The screens fill their remaining elements")
    void theScreensFillTheirRemainingElements() {
        outcomes.record("challenge-1", "request-c1", "u1", null, ZeroTrustDecisionOutcomes.Kind.CHALLENGE_CODE_REQUESTED,
                null, "u1", null);
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);
        assertThat(overview.previous().period()).isNotNull();
        assertThat(overview.previous().stopped()).as("no decision the week before").isNull();
        assertThat(overview.trend()).anySatisfy(day -> assertThat(day.skipped()).isEqualTo(1L));

        Impact impact = service.impact("week", null, null, null, Locale.ENGLISH);
        assertThat(impact.stopped().reasoned()).as("the stopped decisions with a reason code").isEqualTo(2);
        // block-1 was decided two hours ago and released a minute ago: in the bucket of 60 to 120 minutes (index 3)
        assertThat(impact.cost().blocks().releaseMedian().value()).isEqualTo(3.0);
        assertThat(impact.cost().blocks().releaseMedian().unit()).isEqualTo(ZeroTrustConsoleService.RELEASE_BUCKET);
        assertThat(impact.cost().challenges().codeRequests().value()).isEqualTo(1.0);

        Trust trust = service.trust("week", null, null, null, Locale.ENGLISH);
        assertThat(trust.trend()).isNotEmpty();
        assertThat(trust.trend().stream().mapToLong(day -> day.model() + day.engineChanged() + day.modelLess()).sum())
                .isEqualTo(10);

        Operations operations = service.operations("week", null, null, null, Locale.ENGLISH);
        assertThat(operations.latency()).filteredOn(stage -> "USER_WAIT".equals(stage.stage())).singleElement()
                .satisfies(stage -> assertThat(stage.measured()).isEqualTo(2));
        assertThat(operations.components()).filteredOn(component -> "PAST_RECORDS".equals(component.key()))
                .singleElement().satisfies(component -> assertThat(component.noDataReason())
                        .isEqualTo(ZeroTrustConsoleMetrics.NOT_MEASURED));
        assertThat(operations.storage().nextCleanup()).isNotNull();
        assertThat(operations.throughput().lineBound()).as("no analysis line in this test").isNull();
    }

    /** The filters the screens link the decision list with. */
    @Test
    @DisplayName("The list takes the filters the screens link with")
    void theListTakesTheFiltersTheScreensLinkWith() {
        decision(Map.of("observation_id", "named-resource", "final_action", "ALLOW", "resource_id", "res-77"),
                now.minus(Duration.ofHours(3)));
        ZeroTrustConsoleRange week = service.range("week", null, null);
        Instant at = now.minus(Duration.ofHours(2));
        int weekday = at.atZone(ZoneId.systemDefault()).getDayOfWeek().getValue();
        int band = at.atZone(ZoneId.systemDefault()).getHour() / 4;

        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, null, null, null, null, null, null)))
                .containsExactlyInAnyOrder("challenge-1", "challenge-2", "block-1", "escalate-1");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null, null, null, null,
                ZeroTrustDecisionRecords.BASELINE_NOT_ESTABLISHED, null, null, null)))
                .contains("allow-4", "allow-5", "challenge-1").doesNotContain("allow-0", "allow-3");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, null, null, null, null, null, null,
                null, weekday, band, null))).hasSize(4);
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null, null, null, null,
                null, null, null, 1))).containsExactlyInAnyOrder("challenge-1", "challenge-2");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null, null, null, null,
                null, null, null, 2))).as("nobody was challenged twice").isEmpty();
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null, null, null, "res-77")))
                .containsExactly("named-resource");
    }

    /**
     * One definition of an unreviewed block, no release, no kept block and no evaluation. The
     * overview's warning counts each such block once, a request to be unblocked or not, and the list it opens holds
     * the same decisions; "no outcome yet" stays its own filter.
     */
    @Test
    @DisplayName("The overview and the list count the same unreviewed blocks")
    void theOverviewAndTheListCountTheSameUnreviewedBlocks() {
        Instant at = now.minus(Duration.ofHours(3));
        for (String id : List.of("block-asked", "block-open", "block-twice", "block-kept", "block-judged")) {
            decision(Map.of("observation_id", id, "final_action", "BLOCK"), at);
        }
        outcomes.record("block-asked", "request-block-asked", "u0", null,
                ZeroTrustDecisionOutcomes.Kind.UNBLOCK_REQUESTED, null, "u0", "let me in");
        outcomes.record("block-twice", "request-block-twice", "u0", null, ZeroTrustDecisionOutcomes.Kind.ADMIN_RELEASED,
                null, "admin", null);
        outcomes.evaluate("block-twice", "request-block-twice", "u0", null, true, null, "admin", null);
        outcomes.record("block-kept", "request-block-kept", "u0", null, ZeroTrustDecisionOutcomes.Kind.BLOCK_KEPT, null,
                "admin", null);
        outcomes.evaluate("block-judged", "request-block-judged", "u0", null, false,
                ZeroTrustDecisionOutcomes.EvaluationReason.OVERREACTION, "admin", null);
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        ZeroTrustConsoleRange week = service.range("week", null, null);

        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);
        Alert alert = overview.alerts().stream()
                .filter(candidate -> "unreviewedBlocks".equals(candidate.key())).findFirst().orElseThrow();
        List<String> listed = rows(week, new ZeroTrustDecisionRecords.Filter("BLOCK", null, null, null, null,
                ZeroTrustDecisionRecords.UNREVIEWED, null, null));

        // block-1 of every test was released; block-twice was released and evaluated, and counts once.
        assertThat(listed).containsExactlyInAnyOrder("block-asked", "block-open");
        assertThat(alert.message()).isEqualTo("2 blocks no administrator has reviewed");
        assertThat(alert.link())
                .isEqualTo("/contexa/admin/zero-trust/decisions?action=BLOCK&outcome=UNREVIEWED&mode=ENFORCE");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("BLOCK", null, null, null, null, "NONE", null, null)))
                .containsExactly("block-open");
    }

    /**
     * The period before ends where the first hour of the period starts, so the hour a period starts in is counted
     * in that period alone and not again in the one before.
     */
    @Test
    @DisplayName("The hour a period starts in is not counted in the period before")
    void theHourAPeriodStartsInIsNotCountedInThePeriodBefore() {
        Instant firstHour = now.minus(Duration.ofHours(24)).truncatedTo(ChronoUnit.HOURS);
        // Before the period's first moment (now - 24 h, half past the hour) but in its first hour.
        decision(Map.of("observation_id", "boundary-block", "final_action", "BLOCK"), firstHour.plus(Duration.ofMinutes(10)));
        decision(Map.of("observation_id", "before-allow", "final_action", "ALLOW"), firstHour.minus(Duration.ofHours(6)));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Overview overview = service.overview("day", null, null, null, Locale.ENGLISH);

        assertThat(overview.summary().decisions()).as("ten decisions and the hour's block").isEqualTo(11);
        assertThat(Instant.parse(overview.previous().period().to())).isEqualTo(firstHour);
        assertThat(overview.previous().stopped()).as("one decision before, an allow").isEqualTo(0.0);
    }

    /** The adoption trend's daily p95 is of the SHADOW decisions, as the other values of the day are. */
    @Test
    @DisplayName("The adoption trend's daily p95 is of the SHADOW decisions")
    void theAdoptionTrendsDailyP95IsOfTheShadowDecisions() {
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        Instant at = now.minus(Duration.ofHours(1));
        for (int i = 0; i < 4; i++) {
            decision(Map.of("observation_id", "shadow-" + i, "final_action", "ALLOW", "decision_boundary_mode", "SHADOW"),
                    at);
        }
        for (int i = 0; i < 10; i++) {
            decision(Map.of("observation_id", "slow-" + i, "final_action", "ALLOW", "total_analysis_ms", 55_000L), at);
        }
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        String day = LocalDate.ofInstant(at, ZoneId.systemDefault()).toString();

        Adoption adoption = service.adoption(null, Locale.ENGLISH);
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.ENFORCE);
        Overview overview = service.overview("week", null, null, null, Locale.ENGLISH);

        assertThat(adoption.trend()).filteredOn(point -> day.equals(point.day())).singleElement().satisfies(point -> {
            assertThat(point.allow()).as("the SHADOW decisions alone").isEqualTo(4);
            assertThat(point.totalP95Ms()).as("the SHADOW decisions took 1.5 s").isNotNull().isLessThanOrEqualTo(2_000L);
        });
        assertThat(overview.trend()).filteredOn(point -> day.equals(point.day())).singleElement()
                .satisfies(point -> assertThat(point.totalP95Ms()).as("the ENFORCE decisions").isGreaterThan(30_000L));
    }

    /** A challenge's code request is a value of the outcome filter. */
    @Test
    @DisplayName("The list filters the challenges whose code was requested")
    void theListFiltersTheChallengesWhoseCodeWasRequested() {
        outcomes.record("challenge-2", "request-challenge-2", "u2", null,
                ZeroTrustDecisionOutcomes.Kind.CHALLENGE_CODE_REQUESTED, null, "u2", null);
        ZeroTrustConsoleRange week = service.range("week", null, null);

        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("CHALLENGE", null, null, null, null,
                "CHALLENGE_CODE_REQUESTED", null, null))).containsExactly("challenge-2");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null,
                "CHALLENGE_CODE_REQUESTED", null, null))).containsExactly("challenge-2");
    }

    /**
     * The links of the threats and impact screen to the stopped decisions of an explanation, a resource class, a
     * user or a resource open those stopped decisions alone.
     */
    @Test
    @DisplayName("The impact links open the stopped decisions alone")
    void theImpactLinksOpenTheStoppedDecisionsAlone() {
        ZeroTrustConsoleRange week = service.range("week", null, null);

        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, "H2", null, null, null, null, null)))
                .containsExactlyInAnyOrder("challenge-1", "challenge-2");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, null, null, "SENSITIVE", null, null,
                null))).containsExactlyInAnyOrder("challenge-1", "challenge-2");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, null, null, null, null, null, "u1")))
                .containsExactly("challenge-1");
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter("STOPPED", null, null, null, null, null, null,
                "/api/export"))).containsExactlyInAnyOrder("challenge-1", "challenge-2");
        // Without it the user's link opened the user's allowed decisions too.
        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(null, null, null, null, null, null, null, "u1")))
                .containsExactlyInAnyOrder("allow-0", "challenge-1");
    }

    /**
     * A number of a screen counts whole hours from the hour its period starts in, and the decision list it opens
     * starts there too: a block between that hour and the period's first moment is in the overview's unreviewed blocks
     * and in the list the warning opens, as the decisions of the period are.
     */
    @Test
    @DisplayName("A number opens the decisions it counted from the hour the period starts in")
    void aNumberOpensTheDecisionsItCountedFromTheHourThePeriodStartsIn() {
        Instant firstHour = now.minus(Duration.ofHours(24)).truncatedTo(ChronoUnit.HOURS);
        decision(Map.of("observation_id", "boundary-block", "final_action", "BLOCK"), firstHour.plus(Duration.ofMinutes(10)));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        ZeroTrustConsoleRange day = service.range("day", null, null);
        assertThat(day.from()).as("the period starts after the block").isAfter(firstHour.plus(Duration.ofMinutes(10)));

        Overview overview = service.overview("day", null, null, null, Locale.ENGLISH);
        Alert alert = overview.alerts().stream().filter(candidate -> "unreviewedBlocks".equals(candidate.key()))
                .findFirst().orElseThrow();
        List<String> unreviewed = rows(day, new ZeroTrustDecisionRecords.Filter("BLOCK", null, null, null, null,
                ZeroTrustDecisionRecords.UNREVIEWED, null, null));

        assertThat(unreviewed).containsExactly("boundary-block");
        assertThat(alert.message()).isEqualTo("1 blocks no administrator has reviewed");
        assertThat(records.export(day, null, null)).as("every decision the overview counted")
                .hasSize((int) overview.summary().decisions());
    }

    /**
     * The operations screen's links: "no decision" lists the requests the hourly table counts as such (a timed out try
     * of a request decided later is none), and the failures open both kinds the number counts.
     */
    @Test
    @DisplayName("The operations failures open the requests they count")
    void theOperationsFailuresOpenTheRequestsTheyCount() {
        Instant at = now.minus(Duration.ofHours(2));
        decision(Map.of("observation_id", "timeout-decided", "event_id", "event-later", "final_action", "PENDING_ANALYSIS",
                "attempt_kind", "TIMEOUT", "success", false, "failure_type", "EVENT_TIMEOUT"), at);
        decision(Map.of("observation_id", "later-allow", "event_id", "event-later", "final_action", "ALLOW"),
                at.plus(Duration.ofMinutes(1)));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        ZeroTrustConsoleRange week = service.range("week", null, null);

        Operations operations = service.operations("week", null, null, null, Locale.ENGLISH);
        long failures = operations.failureTrend().stream().mapToLong(point -> point.byKind().values().stream()
                .mapToLong(Long::longValue).sum()).sum();
        List<String> noDecision = rows(week, new ZeroTrustDecisionRecords.Filter(ZeroTrustConsoleService.NO_DECISION,
                null, null, null, null, null, null, null));
        List<String> failed = rows(week, new ZeroTrustDecisionRecords.Filter(ZeroTrustDecisionRecords.FAILED, null, null,
                null, null, null, null, null));

        assertThat(noDecision).containsExactly("timeout-1");
        assertThat(operations.noDecisionReasons()).filteredOn(share -> "TECHNICAL_FAILURE".equals(share.key()))
                .singleElement().satisfies(share -> assertThat(share.count()).isEqualTo(noDecision.size()));
        // block-1 was set without the model
        assertThat(failed).containsExactlyInAnyOrder("timeout-1", "block-1");
        assertThat(failures).isEqualTo(failed.size());
    }

    /**
     * A question asked again has an event of its own. When it times out, the request still has the action its first
     * analysis gave it: it is an asking that failed too, not a request without a decision.
     */
    @Test
    @DisplayName("A question asked again that times out is an asking that failed, not a request without a decision")
    void aQuestionAskedAgainThatTimesOutIsNotARequestWithoutADecision() {
        Instant at = now.minus(Duration.ofHours(2));
        decision(Map.of("observation_id", "first-challenge", "event_id", "event-first", "final_action", "CHALLENGE",
                "request_path", "/api/again"), at);
        decision(Map.of("observation_id", "again-timeout", "event_id", "event-again", "original_event_id", "event-first",
                "request_path", "/api/again", "final_action", "PENDING_ANALYSIS", "attempt_kind", "TIMEOUT", "success", false,
                "failure_type", "EVENT_TIMEOUT"), at.plusSeconds(30));
        // One whose first analysis reached no action either: the request has no decision.
        decision(Map.of("observation_id", "again-undecided", "event_id", "event-again-2", "original_event_id", "event-none",
                "request_path", "/api/never", "final_action", "PENDING_ANALYSIS", "attempt_kind", "TIMEOUT", "success", false,
                "failure_type", "EVENT_TIMEOUT"), at.plusSeconds(40));
        // One a later try of the same event answered: neither.
        decision(Map.of("observation_id", "again-slow", "event_id", "event-again-3", "original_event_id", "event-first",
                "request_path", "/api/again", "final_action", "PENDING_ANALYSIS", "attempt_kind", "TIMEOUT", "success", false,
                "failure_type", "EVENT_TIMEOUT"), at.plusSeconds(50));
        decision(Map.of("observation_id", "again-answered", "event_id", "event-again-3", "original_event_id", "event-first",
                "request_path", "/api/again", "final_action", "ALLOW", "attempt_kind", "AGAIN"), at.plusSeconds(60));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        ZeroTrustConsoleRange week = service.range("week", null, null);

        assertThat(rows(week, new ZeroTrustDecisionRecords.Filter(ZeroTrustConsoleService.NO_DECISION, null, null, null,
                null, null, null, null))).containsExactlyInAnyOrder("timeout-1", "again-undecided");
        List<String> failed = rows(week, new ZeroTrustDecisionRecords.Filter(ZeroTrustDecisionRecords.FAILED, null, null,
                null, null, null, null, null));
        assertThat(failed).containsExactlyInAnyOrder("timeout-1", "again-undecided", "again-timeout", "block-1");

        Operations operations = service.operations("week", null, null, null, Locale.ENGLISH);
        assertThat(operations.failureTrend().stream().mapToLong(point -> point.byKind().values().stream()
                .mapToLong(Long::longValue).sum()).sum()).isEqualTo(failed.size());
        assertThat(operations.noDecisionReasons()).filteredOn(share -> "TECHNICAL_FAILURE".equals(share.key()))
                .singleElement().satisfies(share -> assertThat(share.count()).isEqualTo(2));
        assertThat(operations.failedPaths()).extracting(ZeroTrustConsoleDtos.RankedItem::item)
                .contains("/api/never").doesNotContain("/api/again");
    }

    /**
     * The adoption's "would have stopped" counts from the hour SHADOW started in, and its link names that moment,
     * so the list opens the same SHADOW decisions and not those of the day before SHADOW started.
     */
    @Test
    @DisplayName("The adoption's stopped requests open from the moment SHADOW started")
    void theAdoptionsStoppedRequestsOpenFromTheMomentShadowStarted() {
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        Instant shadowHour = now.minus(Duration.ofHours(10)).truncatedTo(ChronoUnit.HOURS);
        Instant since = shadowHour.plus(Duration.ofMinutes(40));
        String details = "{\"previousMode\":\"ENFORCE\",\"reason\":\"trial since " + since + "\"}";
        jdbc.update("INSERT INTO ctxa_audit_log (timestamp, principal_name, resource_identifier, decision, event_category, "
                + "details) VALUES (?, 'admin', 'contexa.security.zerotrust.mode', 'SHADOW', 'ZERO_TRUST_MODE_CHANGED', ?)",
                Timestamp.from(since), details);
        try {
            adoptionFromTheMomentShadowStarted(shadowHour, since);
        } finally {
            // The audit log is no table the other tests empty: the mode change is this test's alone.
            jdbc.update("DELETE FROM ctxa_audit_log WHERE event_category = 'ZERO_TRUST_MODE_CHANGED' AND details = ?",
                    details);
        }
    }

    private void adoptionFromTheMomentShadowStarted(Instant shadowHour, Instant since) {
        decision(Map.of("observation_id", "shadow-early", "final_action", "CHALLENGE", "decision_boundary_mode", "SHADOW"),
                shadowHour.minus(Duration.ofHours(4)));
        decision(Map.of("observation_id", "shadow-hour", "final_action", "BLOCK", "decision_boundary_mode", "SHADOW"),
                shadowHour.plus(Duration.ofMinutes(20)));
        decision(Map.of("observation_id", "shadow-after", "final_action", "CHALLENGE", "decision_boundary_mode", "SHADOW"),
                since.plus(Duration.ofHours(1)));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Adoption adoption = service.adoption(null, Locale.ENGLISH);
        ZeroTrustConsoleRange linked = service.range("custom", adoption.header().period().from(), null);
        List<String> listed = rows(linked, new ZeroTrustDecisionRecords.Filter(ZeroTrustDecisionRecords.STOPPED, null,
                null, null, null, null, "SHADOW", null));

        assertThat(Instant.parse(adoption.header().period().from())).isEqualTo(since);
        assertThat(listed).containsExactlyInAnyOrder("shadow-hour", "shadow-after");
        assertThat(adoption.wouldHave().stopped()).isEqualTo(listed.size());
    }

    /** The review queue is read a page of 20 at a time, by its reason when one is asked. */
    @Test
    @DisplayName("The review queue reads on page by page")
    void theReviewQueueReadsOnPageByPage() {
        Instant at = now.minus(Duration.ofHours(5));
        for (int i = 0; i < 25; i++) {
            String id = String.format("queued-%02d", i);
            decision(Map.of("observation_id", id, "final_action", "BLOCK", "decision_boundary_mode",
                    i < 6 ? "SHADOW" : "ENFORCE"), at.minusSeconds(i));
            jdbc.update("INSERT INTO ctxa_zt_review_queue (observation_id, sample_day, review_reason) VALUES (?, "
                    + "CURRENT_DATE, ?)", id, i < 5 ? "SHADOW_BLOCK" : i == 5 ? "RULE_BREACH" : "SAMPLE");
        }

        ZeroTrustConsoleDtos.ReviewPage first = records.reviewPage(null, null);
        ZeroTrustConsoleDtos.ReviewPage second = records.reviewPage(first.nextCursor(), null);

        assertThat(first.pending()).isEqualTo(25);
        assertThat(first.items()).hasSize(ZeroTrustDecisionRecords.REVIEW_PAGE);
        assertThat(second.items()).hasSize(5);
        assertThat(second.nextCursor()).isNull();
        assertThat(first.items().stream().map(ZeroTrustConsoleDtos.ReviewItem::observationId))
                .doesNotContainAnyElementsOf(second.items().stream().map(ZeroTrustConsoleDtos.ReviewItem::observationId)
                        .toList());
        ZeroTrustConsoleDtos.ReviewPage shadowBlocks = records.reviewPage(null, "SHADOW_BLOCK");
        assertThat(shadowBlocks.pending()).isEqualTo(6);
        assertThat(shadowBlocks.items()).as("a block of SHADOW that also broke a rule is one of them").hasSize(6)
                .extracting(ZeroTrustConsoleDtos.ReviewItem::reason).contains("RULE_BREACH").doesNotContain("SAMPLE");
        assertThat(records.reviewPage(null, "RULE_BREACH").pending()).isEqualTo(1);
        assertThat(first.items().get(0)).extracting(ZeroTrustConsoleDtos.ReviewItem::method,
                ZeroTrustConsoleDtos.ReviewItem::path).containsExactly(null, "/api/records");
    }

    /** Where the decision ended, what its model calls cost, what it was learned from, which version. */
    @Test
    @DisplayName("The detail says where it ended, what it cost and what it learned")
    void theDetailSaysWhereItEndedWhatItCostAndWhatItLearned() {
        decision(Map.of("observation_id", "costed", "decision_stage", "LAYER1", "model_call_count", 2,
                "prompt_tokens", 900L, "output_tokens", 120L, "prompt_bundle_version", "v3.0", "decision_summary_json",
                "{\"usualKept\":true,\"baselineLearned\":46,\"baselineDays\":12}"), now.minus(Duration.ofMinutes(20)));
        records.setStandalone(true);

        DecisionDetail costed = records.detail("costed", Locale.ENGLISH);
        DecisionDetail passed = records.detail("challenge-1", Locale.ENGLISH);

        assertThat(costed.stage()).isEqualTo("LAYER1");
        assertThat(costed.modelCalls()).isEqualTo(2);
        assertThat(costed.retried()).as("two calls on the first analysis: asked again once").isTrue();
        assertThat(costed.promptTokens()).isEqualTo(900L);
        assertThat(costed.outputTokens()).isEqualTo(120L);
        assertThat(costed.baselineLearned()).isEqualTo(46L);
        assertThat(costed.baselineDays()).isEqualTo(12);
        assertThat(costed.bundleNumber()).isEqualTo(3);
        assertThat(costed.standalone()).isTrue();
        assertThat(costed.learned()).isFalse();
        assertThat(passed.learned()).as("a passed step-up learns its request").isTrue();
    }

    /** The mode history names the reason its operator gave. */
    @Test
    @DisplayName("The mode history names its reason")
    void theModeHistoryNamesItsReason() {
        jdbc.update("INSERT INTO ctxa_audit_log (timestamp, principal_name, resource_identifier, decision, event_category, "
                + "details) VALUES (?, 'admin', 'contexa.security.zerotrust.mode', 'ENFORCE', 'ZERO_TRUST_MODE_CHANGED', ?)",
                Timestamp.from(now.minus(Duration.ofDays(1))), "{\"previousMode\":\"SHADOW\",\"reason\":\"pilot done\"}");

        assertThat(service.modeHistory()).first().satisfies(change -> {
            assertThat(change.from()).isEqualTo("SHADOW");
            assertThat(change.reason()).isEqualTo("pilot done");
        });
    }

    /**
     * The user's choice (2026-11-17): a release at exactly 60 minutes is in the bucket up to an hour, at 61 minutes in
     * the one up to two hours, past 7 days in the last; of the four releases of the week (60, 61 and 119 minutes and
     * past 7 days) the median is the lower middle one, between 1 and 2 hours. A week without a release has no bucket.
     */
    @Test
    @DisplayName("The release median is the bucket it falls in and its buckets have their edges")
    void theReleaseMedianIsTheBucketItFallsInAndItsBucketsHaveTheirEdges() {
        Instant decided = now.minus(Duration.ofHours(5)).truncatedTo(ChronoUnit.HOURS);
        released("released-60", decided, Duration.ofMinutes(60));
        released("released-61", decided, Duration.ofMinutes(61));
        released("released-late", decided, Duration.ofDays(7).plusMinutes(1));
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();

        Map<String, Object> hour = jdbc.queryForMap("SELECT SUM(release_le_1h) AS le_1h, SUM(release_le_2h) AS le_2h, "
                + "SUM(release_gt_7d) AS gt_7d, SUM(release_le_7d) AS le_7d FROM ctxa_zt_stats_hourly WHERE bucket_start = ?",
                Timestamp.from(decided));
        assertThat(((Number) hour.get("le_1h")).longValue()).as("exactly 60 minutes").isEqualTo(1);
        assertThat(((Number) hour.get("le_2h")).longValue()).as("61 minutes").isEqualTo(1);
        assertThat(((Number) hour.get("gt_7d")).longValue()).as("past 7 days").isEqualTo(1);
        assertThat(((Number) hour.get("le_7d")).longValue()).isZero();

        Impact impact = service.impact("week", null, null, null, Locale.ENGLISH);
        assertThat(impact.cost().blocks().releaseMedian().value()).as("the second of four: 61 minutes").isEqualTo(3.0);
        assertThat(impact.cost().blocks().releaseMedian().numerator()).isEqualTo(4L);

        jdbc.update("DELETE FROM ctxa_zt_decision_outcome WHERE outcome_kind = 'ADMIN_RELEASED'");
        new ZeroTrustHourlyStats(() -> jdbc, properties, null, clock).rebuildOnce();
        assertThat(service.impact("week", null, null, null, Locale.ENGLISH).cost().blocks().releaseMedian())
                .satisfies(median -> {
                    assertThat(median.value()).isNull();
                    assertThat(median.noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
                });
    }

    /** A block decided at the time given, released by an administrator after the time given. */
    private static void released(String observationId, Instant decided, Duration after) {
        decision(Map.of("observation_id", observationId, "final_action", "BLOCK"), decided);
        Instant at = decided.plus(after);
        jdbc.update("INSERT INTO ctxa_zt_decision_outcome (outcome_id, observation_id, request_id, user_id, outcome_kind, "
                + "actor, occurred_at, created_at) VALUES (?, ?, ?, 'u0', 'ADMIN_RELEASED', 'admin', ?, ?)",
                "outcome-" + observationId, observationId, "request-" + observationId, Timestamp.from(at), Timestamp.from(at));
    }

    private List<String> rows(ZeroTrustConsoleRange range, ZeroTrustDecisionRecords.Filter filter) {
        return records.list(range, null, filter, null).rows().stream().map(DecisionRow::observationId).toList();
    }

    private static long audit(String requestId, String eventId, Instant at) {
        return jdbc.queryForObject("INSERT INTO ctxa_audit_log (timestamp, principal_name, resource_identifier, decision, "
                + "correlation_id, event_category, details) VALUES (?, 'u0', 'resource', 'CHALLENGE', ?, "
                + "'SECURITY_DECISION', ?) RETURNING id", Long.class, Timestamp.from(at), requestId,
                "{\"eventId\":\"" + eventId + "\",\"decision\":\"CHALLENGE\"}");
    }

    private static void sealedPackage(String packageId, String requestId, String identity, Instant at) {
        jdbc.update("INSERT INTO ctxa_sealed_evidence_package (package_id, correlation_id, idempotency_key, captured_at, "
                + "package_hash) VALUES (?, ?, ?, ?, 'hash')", packageId, requestId, identity, Timestamp.from(at));
    }

    private static void decision(Map<String, Object> values, Instant createdAt) {
        Map<String, Object> row = new HashMap<>(Map.ofEntries(
                Map.entry("event_id", "event-" + values.get("observation_id")),
                Map.entry("request_id", "request-" + values.get("observation_id")),
                Map.entry("user_id", "u0"), Map.entry("attempt_kind", "FIRST"), Map.entry("decision_source", "MODEL"),
                Map.entry("success", true), Map.entry("decision_boundary_mode", "ENFORCE"),
                Map.entry("trigger_source", "PROTECTABLE"), Map.entry("enforcement_timing", "NEXT_REQUEST"),
                Map.entry("prompt_bundle_version", "2026.11.15-v1.0"), Map.entry("model_id", "qwen3:8b"),
                Map.entry("total_analysis_ms", 1500L), Map.entry("openai_call_ms", 1200L),
                Map.entry("prompt_tokens", 100L), Map.entry("output_tokens", 50L), Map.entry("model_call_count", 1),
                Map.entry("decision_stage", "LAYER1"), Map.entry("request_path", "/api/records")));
        row.putAll(values);
        row.put("created_at", Timestamp.from(createdAt));
        List<String> columns = List.copyOf(row.keySet());
        jdbc.update("INSERT INTO ctxa_ai_security_decision_observation (" + String.join(", ", columns) + ") VALUES ("
                + String.join(", ", columns.stream().map(column -> "?").toList()) + ")",
                columns.stream().map(row::get).toArray());
    }

    private static void reason(String observationId, String code, String fact, Instant at) {
        jdbc.update("INSERT INTO ctxa_zt_decision_reason (observation_id, reason_rank, reason_code, reason_group, fact_id, "
                + "created_at) VALUES (?, 1, ?, ?, ?, ?)", observationId, code, ZeroTrustConsoleService.groupOf(code), fact,
                Timestamp.from(at));
    }
}
