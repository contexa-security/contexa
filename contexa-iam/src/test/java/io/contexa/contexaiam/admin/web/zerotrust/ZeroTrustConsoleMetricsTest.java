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

import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.MetricValue;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.RangedMetric;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.within;

/** A metric's value, its numerator and denominator, its range and its reason when it has none. */
class ZeroTrustConsoleMetricsTest {

    private final ZeroTrustConsoleMetrics metrics = new ZeroTrustConsoleMetrics(null, Locale.ENGLISH);

    @Test
    void aRatioKeepsItsNumeratorAndDenominatorAndAnEmptyOneHasNoValue() {
        MetricValue ratio = metrics.ratio("stopped", 3, 12, ZeroTrustConsoleMetrics.NO_DECISIONS);
        MetricValue empty = metrics.ratio("stopped", 0, 0, ZeroTrustConsoleMetrics.NO_DECISIONS);

        assertThat(ratio.value()).isEqualTo(0.25);
        assertThat(ratio.numerator()).isEqualTo(3);
        assertThat(ratio.denominator()).isEqualTo(12);
        assertThat(ratio.noDataReason()).isNull();
        assertThat(empty.value()).as("never 0 for nothing").isNull();
        assertThat(empty.noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.NO_DECISIONS);
    }

    /** The Wilson interval: 47 of 50 is 94% with 84% to 98% around it. */
    @Test
    void theRangeIsTheWilsonInterval() {
        RangedMetric ranged = metrics.ranged("reviewValid", 47, 50, null);

        assertThat(ranged.metric().value()).isEqualTo(0.94);
        assertThat(ranged.lower95()).isCloseTo(0.838, within(0.005));
        assertThat(ranged.upper95()).isCloseTo(0.979, within(0.005));
        assertThat(ranged.sample()).isEqualTo(50);
        assertThat(ZeroTrustConsoleMetrics.wilson(0, 0)).isNull();
        double[] none = ZeroTrustConsoleMetrics.wilson(0, 10);
        assertThat(none[0]).isZero();
        assertThat(none[1]).isBetween(0.2, 0.35);
    }

    @Test
    void aPercentileIsReadInsideItsBucket() {
        long[] buckets = new long[10];
        buckets[3] = 50;
        buckets[4] = 50;

        assertThat(ZeroTrustConsoleMetrics.percentile(buckets, 0.5)).isEqualTo(1000L);
        assertThat(ZeroTrustConsoleMetrics.percentile(buckets, 0.95)).isEqualTo(1900L);
        assertThat(ZeroTrustConsoleMetrics.percentile(new long[10], 0.5)).isNull();
        long[] slow = new long[10];
        slow[9] = 4;
        assertThat(ZeroTrustConsoleMetrics.percentile(slow, 0.95)).as("past the last bound").isEqualTo(60_000L);
        assertThat(ZeroTrustConsoleMetrics.percentileOf(List.of(0.0, 0.0, 1.0, 3.0), 0.5)).isEqualTo(0.0);
        assertThat(ZeroTrustConsoleMetrics.percentileOf(List.of(0.0, 0.0, 1.0, 3.0), 0.95)).isEqualTo(3.0);
        assertThat(ZeroTrustConsoleMetrics.percentileOf(List.of(), 0.5)).isNull();
    }

    /** A bound no number of reviews of the sample chosen reaches asks for as many as can reach it. */
    @Test
    void theReviewSampleIsLargeEnoughToReachItsLowerBound() {
        assertThat(ZeroTrustConsoleService.reviewSample(30, 0.90)).as("30 of 30 give 88.6%").isEqualTo(35);
        assertThat(ZeroTrustConsoleMetrics.wilson(34, 34)[0]).isLessThan(0.90);
        assertThat(ZeroTrustConsoleMetrics.wilson(35, 35)[0]).isGreaterThanOrEqualTo(0.90);
        assertThat(ZeroTrustConsoleService.reviewSample(100, 0.90)).as("the larger sample chosen stays").isEqualTo(100);
        assertThat(ZeroTrustConsoleService.reviewSample(1, 0.95)).isEqualTo(73);
        assertThat(ZeroTrustConsoleService.reviewSample(1, 0.0)).isEqualTo(1);
        assertThat(ZeroTrustConsoleService.reviewSample(1, 1.0)).as("no number reaches 100%").isEqualTo(1);
    }

    /** The trial counts from the version in use when it replaced another, not when two decide side by side. */
    @Test
    void theVersionInUseStartsWhereItReplacedAnother() {
        assertThat(ZeroTrustConsoleService.versionSince(List.of())).isNull();
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 50)))).isNull();
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 20), decided("v1", "b", 30, 50))))
                .as("another model").isEqualTo(hour(30));
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 20), decided("v2", "a", 21, 50))))
                .as("another version").isEqualTo(hour(21));
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 50), decided("v1", "b", 10, 45))))
                .as("two models side by side").isNull();
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 50), decided("v1", null, 60, 60))))
                .as("a decision without the model names none").isNull();
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 0, 10), decided("v1", "b", 12, 20),
                decided("v1", "a", 22, 50)))).as("the first came back: it was in use throughout").isNull();
    }

    /** What is replaced a part at a time: one analysis's model, a version tried on a part of the users first. */
    @Test
    void theVersionInUseStartsWhereTheLastPartOfItWasReplaced() {
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 1, 50), decided("v1", "b", 50, 100),
                decided("LAYER2", "MODEL", "v1", "c", 1, 95)))).as("the first analysis alone changed its model")
                .isEqualTo(hour(50));
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 1, 50), decided("v1", "b", 50, 100),
                decided("LAYER2", "MODEL", "v1", "c", 5, 95)))).as("the second analysis began later")
                .isEqualTo(hour(50));
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 1, 60), decided("v2", "a", 20, 100))))
                .as("tried on a part of the users, then given to all").isEqualTo(hour(60));
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 1, 50), decided("v2", "a", 50, 50))))
                .as("only just being tried on a part of the users").isNull();
        assertThat(ZeroTrustConsoleService.versionSince(List.of(decided("v1", "a", 1, 99),
                decided("LAYER1", "MODEL_LESS", "v1", "asked", 100, 105)))).as("an outage names the model asked").isNull();
    }

    private static Instant hour(int hour) {
        return Instant.parse("2026-12-01T00:00:00Z").plus(Duration.ofHours(hour));
    }

    private static ZeroTrustConsoleReader.StatsRow decided(String bundle, String model, int from, int to) {
        return decided("LAYER1", "MODEL", bundle, model, from, to);
    }

    private static ZeroTrustConsoleReader.StatsRow decided(String stage, String source, String bundle, String model,
                                                           int from, int to) {
        return new ZeroTrustConsoleReader.StatsRow("SHADOW", "ALLOW", source, null, stage, null, null, "HUMAN", null,
                bundle, model, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, hour(from), hour(to),
                new long[0], 0, 0);
    }

    @Test
    void sharesAreLargestFirstWithTheirPartOfTheWhole() {
        assertThat(ZeroTrustConsoleMetrics.shares(Map.of("A", 1L, "B", 3L)))
                .extracting(share -> share.key() + "=" + share.ratio()).containsExactly("B=0.75", "A=0.25");
        assertThat(ZeroTrustConsoleMetrics.sharesOf(Map.of("A", 0L), 0)).first()
                .satisfies(share -> assertThat(share.ratio()).isNull());
    }

    @Test
    void aPeriodIsTheLastDayWeekMonthOrQuarterOrTheDaysChosen() {
        Instant now = Instant.parse("2026-11-15T10:30:00Z");
        Clock clock = Clock.fixed(now, ZoneOffset.UTC);

        assertThat(ZeroTrustConsoleRange.of(null, null, null, clock).key()).isEqualTo("week");
        assertThat(ZeroTrustConsoleRange.of("day", null, null, clock).from()).isEqualTo(now.minus(Duration.ofHours(24)));
        assertThat(ZeroTrustConsoleRange.of("quarter", null, null, clock).days()).isEqualTo(90);
        assertThat(ZeroTrustConsoleRange.of("nonsense", null, null, clock).key()).isEqualTo("week");
        ZeroTrustConsoleRange custom = ZeroTrustConsoleRange.of("custom", "2026-11-01", "2026-11-14", clock);
        assertThat(custom.from()).isEqualTo(Instant.parse("2026-11-01T00:00:00Z"));
        assertThat(custom.to()).isEqualTo(Instant.parse("2026-11-15T00:00:00Z"));
        assertThat(ZeroTrustConsoleRange.of("week", null, null, clock).fromHour().toInstant())
                .isEqualTo(Instant.parse("2026-11-08T10:00:00Z"));
        assertThatThrownBy(() -> ZeroTrustConsoleRange.of("custom", "2026-11-14", "2026-11-01", clock))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ZeroTrustConsoleRange.of("custom", "yesterday", null, clock))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> ZeroTrustConsoleRange.of("custom", "2025-01-01", "2026-11-14", clock))
                .isInstanceOf(IllegalArgumentException.class);
        // A screen's link names the first moment of a period of no whole days; the hourly rule reads its hour.
        ZeroTrustConsoleRange since = ZeroTrustConsoleRange.of("custom", "2026-11-10T09:30:00Z", null, clock);
        assertThat(since.from()).isEqualTo(Instant.parse("2026-11-10T09:30:00Z"));
        assertThat(since.fromHour().toInstant()).isEqualTo(Instant.parse("2026-11-10T09:00:00Z"));
        assertThat(since.to()).isEqualTo(Instant.parse("2026-11-16T00:00:00Z"));
        assertThat(ZeroTrustConsoleRange.of("custom", "2026-11-14", "2026-11-14", clock).to())
                .isEqualTo(Instant.parse("2026-11-15T00:00:00Z"));
        assertThatThrownBy(() -> ZeroTrustConsoleRange.of("custom", "2026-11-14T10:00:00Z", "2026-11-14T09:00:00Z",
                clock)).isInstanceOf(IllegalArgumentException.class);
    }

    /**
     * The user's choice (2026-11-17): the release median is the bucket it falls in; of an even count the bucket of the
     * lower of the two middle values; no release, no bucket and the reason.
     */
    @Test
    void theReleaseMedianIsTheBucketItFallsIn() {
        // 1, 2 and 3 releases in buckets 2, 3 and 9: the second of three is in bucket 3
        assertThat(ZeroTrustConsoleMetrics.bucketOf(new long[] {0, 0, 1, 1, 0, 0, 0, 0, 0, 1}, 0.5)).isEqualTo(3);
        // an even count: the lower middle value (the second of four) is in bucket 3, the third in bucket 9
        assertThat(ZeroTrustConsoleMetrics.bucketOf(new long[] {0, 0, 1, 1, 0, 0, 0, 0, 0, 2}, 0.5)).isEqualTo(3);
        assertThat(ZeroTrustConsoleMetrics.bucketOf(new long[] {0, 1, 0, 0, 0, 0, 0, 0, 0, 1}, 0.5)).isEqualTo(1);
        assertThat(ZeroTrustConsoleMetrics.bucketOf(new long[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 3}, 0.5)).isEqualTo(9);
        assertThat(ZeroTrustConsoleMetrics.bucketOf(new long[10], 0.5)).isNull();

        MetricValue none = metrics.bucket("releaseMedian", null, 0, ZeroTrustConsoleService.RELEASE_BUCKET,
                ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
        MetricValue some = metrics.bucket("releaseMedian", 3, 4, ZeroTrustConsoleService.RELEASE_BUCKET,
                ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
        assertThat(none.value()).isNull();
        assertThat(none.noDataReason()).isEqualTo(ZeroTrustConsoleMetrics.EMPTY_DENOMINATOR);
        assertThat(some.value()).isEqualTo(3.0);
        assertThat(some.numerator()).isEqualTo(4L);
        assertThat(some.unit()).isEqualTo("RELEASE_BUCKET");
        assertThat(some.noDataReason()).isNull();
    }
}
