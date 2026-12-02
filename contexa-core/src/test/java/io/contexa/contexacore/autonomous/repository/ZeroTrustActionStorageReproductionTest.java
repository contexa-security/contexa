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
package io.contexa.contexacore.autonomous.repository;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import io.contexa.contexacore.testsupport.RedisTestTemplates;
import org.awaitility.Awaitility;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Storage of the final decision in both repository implementations. The decision is stored per
 * user while analysis runs per user session. CHALLENGE and ESCALATE restrict the user like BLOCK:
 * the analysis of another session, a re-analysis or the logout of one session cannot lift them.
 * MFA success, an approved override or a stricter decision still replace them. A CHALLENGE lapses
 * with its TTL; an ESCALATE whose TTL ends unresolved keeps reading as ESCALATE so that the access
 * filter promotes it to BLOCK. ALLOW stays bound to the analysed context and lapses after its 15
 * second TTL.
 */
class ZeroTrustActionStorageReproductionTest {

    private static final String REDIS_PORT = "CONTEXA_BACKLOG_REDIS_PORT";
    private static final String SESSION_A = "context-hash-session-a";
    private static final String SESSION_B = "context-hash-session-b";
    private static final int CALLS_AT_ONCE = 8;
    private static final int ROUNDS_AT_ONCE = 50;

    private static LettuceConnectionFactory factory;
    private static StringRedisTemplate strings;
    private static ZeroTrustActionRedisRepository redis;

    @BeforeAll
    static void connect() {
        String port = System.getenv(REDIS_PORT);
        if (port == null || !port.matches("[0-9]+")) {
            return;
        }
        factory = new LettuceConnectionFactory("127.0.0.1", Integer.parseInt(port));
        factory.afterPropertiesSet();
        strings = RedisTestTemplates.newStringRedisTemplate(factory);
        redis = new ZeroTrustActionRedisRepository(
                RedisTestTemplates.newProductionAlignedRedisTemplate(factory), strings);
    }

    @AfterAll
    static void close() {
        if (factory != null) {
            factory.destroy();
        }
    }

    @ParameterizedTest
    @DisplayName("In memory another session cannot lift restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    void inMemoryAnotherSessionCannotLiftRestriction(String restriction) {
        assertAnotherSessionCannotLift(new InMemoryZeroTrustActionRepository(), ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis another session cannot lift restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAnotherSessionCannotLiftRestriction(String restriction) {
        assertAnotherSessionCannotLift(redis, ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("In memory concurrent less strict writes cannot lift restriction")
    @ValueSource(strings = {"CHALLENGE", "BLOCK"})
    void inMemoryConcurrentLessStrictWritesCannotLiftRestriction(String restriction) throws Exception {
        assertConcurrentLessStrictWritesCannotLift(new InMemoryZeroTrustActionRepository(),
                ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis concurrent less strict writes cannot lift restriction")
    @ValueSource(strings = {"CHALLENGE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisConcurrentLessStrictWritesCannotLiftRestriction(String restriction) throws Exception {
        assertConcurrentLessStrictWritesCannotLift(redis, ZeroTrustAction.valueOf(restriction));
    }

    @Test
    @DisplayName("In memory escalate is not replaced by challenge")
    void inMemoryEscalateIsNotReplacedByChallenge() {
        assertEscalateIsNotReplacedByChallenge(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis escalate is not replaced by challenge")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisEscalateIsNotReplacedByChallenge() {
        assertEscalateIsNotReplacedByChallenge(redis);
    }

    @Test
    @DisplayName("In memory stricter decision replaces restriction")
    void inMemoryStricterDecisionReplacesRestriction() {
        assertStricterDecisionReplaces(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis stricter decision replaces restriction")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisStricterDecisionReplacesRestriction() {
        assertStricterDecisionReplaces(redis);
    }

    @Test
    @DisplayName("In memory allow stays bound to its context")
    void inMemoryAllowStaysBoundToItsContext() {
        assertAllowStaysBoundToItsContext(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis allow stays bound to its context")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAllowStaysBoundToItsContext() {
        assertAllowStaysBoundToItsContext(redis);
    }

    @Test
    @DisplayName("In memory allow lapses to pending after analysis TTL")
    void inMemoryAllowLapsesToPendingAfterAnalysisTtl() {
        InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository();
        repository.setAllowValidity(Duration.ofSeconds(15));
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ALLOW);
        Awaitility.await().atMost(Duration.ofSeconds(20)).pollInterval(Duration.ofMillis(250)).untilAsserted(() -> {
            assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
            assertThat(repository.getCurrentAction(user)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        });
    }

    @Test
    @DisplayName("Redis allow lapses to pending after analysis TTL")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAllowLapsesToPendingAfterAnalysisTtl() {
        String user = user();
        redis.setAllowValidity(Duration.ofSeconds(15));
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A))).isTrue();
        redis.setAllowValidity(ZeroTrustAction.ALLOW.getDefaultTtl());
        assertThat(redis.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ALLOW);
        Awaitility.await().atMost(Duration.ofSeconds(20)).pollInterval(Duration.ofMillis(250)).untilAsserted(() -> {
            assertThat(redis.getAnalysisData(user).action()).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS.name());
            assertThat(redis.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
            // Outside a request too, as the in-memory repository answers.
            assertThat(redis.getCurrentAction(user)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        });
    }

    @Test
    @DisplayName("In memory MFA success releases challenge")
    void inMemoryMfaSuccessReleasesChallenge() {
        assertMfaSuccessReleasesChallenge(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis MFA success releases challenge")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisMfaSuccessReleasesChallenge() {
        assertMfaSuccessReleasesChallenge(redis);
    }

    @ParameterizedTest
    @DisplayName("In memory approved override releases restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    void inMemoryApprovedOverrideReleasesRestriction(String restriction) {
        assertApprovedOverrideReleases(new InMemoryZeroTrustActionRepository(), ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis approved override releases restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisApprovedOverrideReleasesRestriction(String restriction) {
        assertApprovedOverrideReleases(redis, ZeroTrustAction.valueOf(restriction));
    }

    @Test
    @DisplayName("In memory escalate promotion to block still applies")
    void inMemoryEscalatePromotionToBlockStillApplies() {
        assertEscalatePromotionToBlockStillApplies(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis escalate promotion to block still applies")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisEscalatePromotionToBlockStillApplies() {
        assertEscalatePromotionToBlockStillApplies(redis);
    }

    @Test
    @DisplayName("In memory escalate that expires unresolved stays escalate for promotion")
    void inMemoryEscalateThatExpiresUnresolvedStaysEscalateForPromotion() {
        AdjustableClock clock = new AdjustableClock();
        InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository(Duration.ofHours(24), clock);
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();

        clock.advance(ZeroTrustAction.ESCALATE.getDefaultTtl().plusSeconds(1));

        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.getCurrentAction(user)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.getActionFromHash(user)).isNull();
    }

    @Test
    @DisplayName("In memory expired challenge reads as pending analysis")
    void inMemoryExpiredChallengeReadsAsPendingAnalysis() {
        AdjustableClock clock = new AdjustableClock();
        InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository(Duration.ofHours(24), clock);
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_A))).isTrue();

        clock.advance(ZeroTrustAction.CHALLENGE.getDefaultTtl().plusSeconds(1));

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(repository.getCurrentAction(user)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(repository.getActionFromHash(user)).isNull();
    }

    @Test
    @DisplayName("In memory resolved escalate is not promoted after expiry")
    void inMemoryResolvedEscalateIsNotPromotedAfterExpiry() {
        AdjustableClock clock = new AdjustableClock();
        InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository(Duration.ofHours(24), clock);
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        repository.approveOverrideAtomically(user, ZeroTrustAction.ALLOW);

        clock.advance(ZeroTrustAction.ALLOW.getDefaultTtl().plusSeconds(1));

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    @Test
    @DisplayName("Redis escalate that expires unresolved stays escalate for promotion")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisEscalateThatExpiresUnresolvedStaysEscalateForPromotion() {
        String user = user();
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        strings.expire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), Duration.ofMillis(300));
        Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.getActionFromHash(user)).isNull());

        assertThat(redis.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(redis.getCurrentAction(user)).isEqualTo(ZeroTrustAction.ESCALATE);
    }

    /** A CHALLENGE past its TTL lapses outside a request too, as in the in-memory repository. */
    @Test
    @DisplayName("Redis expired challenge reads as pending analysis")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisExpiredChallengeReadsAsPendingAnalysis() {
        String user = user();
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_A))).isTrue();
        strings.expire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), Duration.ofMillis(300));
        Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.getActionFromHash(user)).isNull());

        assertThat(redis.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(redis.getCurrentAction(user)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        redis.removeAllUserData(user);
    }

    /** A logout leaves an ESCALATE whose analysis expired unresolved, as it still reads as ESCALATE. */
    @Test
    @DisplayName("In memory logout keeps an unresolved escalate")
    void inMemoryLogoutKeepsAnUnresolvedEscalate() {
        AdjustableClock clock = new AdjustableClock();
        InMemoryZeroTrustActionRepository repository =
                new InMemoryZeroTrustActionRepository(Duration.ofHours(24), clock);
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        clock.advance(ZeroTrustAction.ESCALATE.getDefaultTtl().plusSeconds(1));
        assertThat(repository.getActionFromHash(user)).isNull();

        assertLogoutKeepsUnresolvedEscalate(repository, user);
    }

    @Test
    @DisplayName("Redis logout keeps an unresolved escalate")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisLogoutKeepsAnUnresolvedEscalate() {
        String user = user();
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        strings.expire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), Duration.ofMillis(300));
        Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.getActionFromHash(user)).isNull());

        assertLogoutKeepsUnresolvedEscalate(redis, user);
    }

    @Test
    @DisplayName("Redis resolved escalate is not promoted after expiry")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisResolvedEscalateIsNotPromotedAfterExpiry() {
        String user = user();
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        redis.approveOverrideAtomically(user, ZeroTrustAction.ALLOW);
        strings.expire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), Duration.ofMillis(300));
        Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.getActionFromHash(user)).isNull());

        assertThat(redis.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    @Test
    @DisplayName("Redis expired restriction no longer applies")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisExpiredRestrictionNoLongerApplies() {
        String user = user();
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_A))).isTrue();
        strings.expire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), Duration.ofMillis(300));
        Awaitility.await().atMost(Duration.ofSeconds(5)).untilAsserted(() ->
                assertThat(redis.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS));
        assertThat(redis.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B))).isTrue();
        assertThat(redis.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ALLOW);
    }

    @ParameterizedTest
    @DisplayName("In memory logout keeps restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    void inMemoryLogoutKeepsRestriction(String restriction) {
        assertLogoutKeepsRestriction(new InMemoryZeroTrustActionRepository(), ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis logout keeps restriction")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisLogoutKeepsRestriction(String restriction) {
        assertLogoutKeepsRestriction(redis, ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("In memory less strict final write tells the stricter action was kept")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    void inMemoryLessStrictFinalWriteTellsTheStricterActionWasKept(String restriction) {
        assertLessStrictWriteTellsKept(new InMemoryZeroTrustActionRepository(), ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis less strict final write tells the stricter action was kept")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisLessStrictFinalWriteTellsTheStricterActionWasKept(String restriction) {
        assertLessStrictWriteTellsKept(redis, ZeroTrustAction.valueOf(restriction));
    }

    /** A BLOCK written again is applied (same strength), and it replaces the recorded analysis. */
    @Test
    @DisplayName("In memory block written again is applied")
    void inMemoryBlockWrittenAgainIsApplied() {
        assertBlockWrittenAgainIsApplied(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis block written again is applied")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisBlockWrittenAgainIsApplied() {
        assertBlockWrittenAgainIsApplied(redis);
    }

    /** A BLOCK that only its flag holds (the analysis expired) is kept against a less strict write. */
    @ParameterizedTest
    @DisplayName("In memory block held only by its flag is kept")
    @ValueSource(strings = {"ALLOW", "CHALLENGE", "ESCALATE"})
    void inMemoryBlockHeldOnlyByItsFlagIsKept(String incoming) {
        assertBlockHeldOnlyByItsFlagIsKept(new InMemoryZeroTrustActionRepository(), ZeroTrustAction.valueOf(incoming));
    }

    @ParameterizedTest
    @DisplayName("Redis block held only by its flag is kept")
    @ValueSource(strings = {"ALLOW", "CHALLENGE", "ESCALATE"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisBlockHeldOnlyByItsFlagIsKept(String incoming) {
        assertBlockHeldOnlyByItsFlagIsKept(redis, ZeroTrustAction.valueOf(incoming));
    }

    /** The administrator's release is not a final write, so an ALLOW after it takes effect. */
    @Test
    @DisplayName("In memory allow after administrator release of block is applied")
    void inMemoryAllowAfterAdministratorReleaseOfBlockIsApplied() {
        assertAllowAfterAdministratorReleaseIsApplied(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis allow after administrator release of block is applied")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAllowAfterAdministratorReleaseOfBlockIsApplied() {
        assertAllowAfterAdministratorReleaseIsApplied(redis);
    }

    /** Decisions of one user at one moment are each applied or kept out, as in the in-memory repository. */
    @Test
    @DisplayName("In memory decisions of one user at once never fail")
    void inMemoryDecisionsOfOneUserAtOnceNeverFail() throws Exception {
        assertDecisionsAtOnceNeverFail(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis decisions of one user at once never fail")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisDecisionsOfOneUserAtOnceNeverFail() throws Exception {
        assertDecisionsAtOnceNeverFail(redis);
    }

    @ParameterizedTest
    @DisplayName("In memory: a restriction among decisions at once is the one in force")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    void inMemoryARestrictionAmongDecisionsAtOnceIsTheOneInForce(String restriction) throws Exception {
        assertRestrictionAmongDecisionsAtOnceIsInForce(new InMemoryZeroTrustActionRepository(),
                ZeroTrustAction.valueOf(restriction));
    }

    @ParameterizedTest
    @DisplayName("Redis: a restriction among decisions at once is the one in force")
    @ValueSource(strings = {"CHALLENGE", "ESCALATE", "BLOCK"})
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisARestrictionAmongDecisionsAtOnceIsTheOneInForce(String restriction) throws Exception {
        assertRestrictionAmongDecisionsAtOnceIsInForce(redis, ZeroTrustAction.valueOf(restriction));
    }

    @Test
    @DisplayName("In memory: the strictest of decisions at once is the one in force")
    void inMemoryTheStrictestOfDecisionsAtOnceIsTheOneInForce() throws Exception {
        assertStrictestOfDecisionsAtOnceIsInForce(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis: the strictest of decisions at once is the one in force")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisTheStrictestOfDecisionsAtOnceIsTheOneInForce() throws Exception {
        assertStrictestOfDecisionsAtOnceIsInForce(redis);
    }

    private static void assertDecisionsAtOnceNeverFail(ZeroTrustActionRepository repository) throws Exception {
        for (int round = 0; round < ROUNDS_AT_ONCE; round++) {
            String user = user();
            List<ZeroTrustActionRepository.FinalActionWrite> writes = writeAtOnce(repository, user,
                    Collections.nCopies(CALLS_AT_ONCE, ZeroTrustAction.ALLOW));

            assertThat(writes).as("round %d", round).containsOnly(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
            assertThat(repository.getActionFromHash(user)).isEqualTo(ZeroTrustAction.ALLOW);
            repository.removeAllUserData(user);
        }
    }

    private static void assertRestrictionAmongDecisionsAtOnceIsInForce(ZeroTrustActionRepository repository,
                                                                       ZeroTrustAction restriction) throws Exception {
        List<ZeroTrustAction> decisions = new ArrayList<>(Collections.nCopies(CALLS_AT_ONCE - 1, ZeroTrustAction.ALLOW));
        decisions.add(CALLS_AT_ONCE / 2, restriction);
        for (int round = 0; round < ROUNDS_AT_ONCE; round++) {
            String user = user();
            List<ZeroTrustActionRepository.FinalActionWrite> writes = writeAtOnce(repository, user, decisions);

            assertThat(writes).as("round %d", round).doesNotContain(ZeroTrustActionRepository.FinalActionWrite.FAILED);
            assertThat(writes.get(CALLS_AT_ONCE / 2)).as("nothing keeps a restriction out")
                    .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
            assertThat(repository.getActionFromHash(user)).as("round %d", round).isEqualTo(restriction);
            assertThat(repository.getLastVerifiedAction(user)).as("round %d", round).isEqualTo(restriction);
            assertThat(repository.getCurrentAction(user)).as("round %d", round).isEqualTo(restriction);
            repository.removeAllUserData(user);
        }
    }

    private static void assertStrictestOfDecisionsAtOnceIsInForce(ZeroTrustActionRepository repository) throws Exception {
        List<ZeroTrustAction> decisions = List.of(ZeroTrustAction.ALLOW, ZeroTrustAction.BLOCK, ZeroTrustAction.CHALLENGE,
                ZeroTrustAction.ESCALATE, ZeroTrustAction.ALLOW, ZeroTrustAction.CHALLENGE, ZeroTrustAction.ESCALATE,
                ZeroTrustAction.ALLOW);
        for (int round = 0; round < ROUNDS_AT_ONCE; round++) {
            String user = user();
            List<ZeroTrustActionRepository.FinalActionWrite> writes = writeAtOnce(repository, user, decisions);

            assertThat(writes).as("round %d", round).doesNotContain(ZeroTrustActionRepository.FinalActionWrite.FAILED);
            assertThat(repository.getActionFromHash(user)).as("round %d", round).isEqualTo(ZeroTrustAction.BLOCK);
            assertThat(repository.getLastVerifiedAction(user)).as("round %d", round).isEqualTo(ZeroTrustAction.BLOCK);
            repository.removeAllUserData(user);
        }
    }

    /** Each decision written by a thread of its own, all released at once; the outcomes in the decisions' order. */
    private static List<ZeroTrustActionRepository.FinalActionWrite> writeAtOnce(
            ZeroTrustActionRepository repository, String user, List<ZeroTrustAction> decisions) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(decisions.size());
        try {
            CyclicBarrier start = new CyclicBarrier(decisions.size());
            List<Future<ZeroTrustActionRepository.FinalActionWrite>> writes = new ArrayList<>();
            for (int writer = 0; writer < decisions.size(); writer++) {
                ZeroTrustAction decision = decisions.get(writer);
                String context = "context-hash-writer-" + writer;
                writes.add(pool.submit(() -> {
                    start.await();
                    return repository.writeFinalAction(user, decision, fields(context));
                }));
            }
            List<ZeroTrustActionRepository.FinalActionWrite> outcomes = new ArrayList<>();
            for (Future<ZeroTrustActionRepository.FinalActionWrite> write : writes) {
                outcomes.add(write.get(30, TimeUnit.SECONDS));
            }
            return outcomes;
        } finally {
            pool.shutdownNow();
        }
    }

    private static void assertBlockWrittenAgainIsApplied(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.BLOCK, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.BLOCK, fields(SESSION_B)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repository.getAnalysisData(user).contextBindingHash()).isEqualTo(SESSION_B);
        repository.removeAllUserData(user);
    }

    private static void assertBlockHeldOnlyByItsFlagIsKept(ZeroTrustActionRepository repository,
                                                           ZeroTrustAction incoming) {
        String user = user();
        repository.setBlockedFlag(user);
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.BLOCK);

        assertThat(repository.writeFinalAction(user, incoming, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repository.getCurrentAction(user)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repository.getActionFromHash(user)).as("nothing was written under the flag")
                .isNotEqualTo(incoming);
        repository.removeAllUserData(user);
    }

    private static void assertAllowAfterAdministratorReleaseIsApplied(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.BLOCK, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        repository.setBlockedFlag(user);
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);

        // What the administrator's approval does (BlockedUserService): the flag goes, the action is written anew.
        repository.removeBlockedFlag(user);
        repository.saveAction(user, ZeroTrustAction.ALLOW, null);

        assertThat(repository.writeFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ALLOW);
        repository.removeAllUserData(user);
    }

    /** A final write without its observation, processing generation, user or action fails in both. */
    @Test
    @DisplayName("In memory final write without its observation fails")
    void inMemoryFinalWriteWithoutItsObservationFails() {
        assertFinalWriteWithoutItsObservationFails(new InMemoryZeroTrustActionRepository());
    }

    @Test
    @DisplayName("Redis final write without its observation fails")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisFinalWriteWithoutItsObservationFails() {
        assertFinalWriteWithoutItsObservationFails(redis);
    }

    private static void assertFinalWriteWithoutItsObservationFails(ZeroTrustActionRepository repository) {
        String user = user();
        for (Map<String, Object> incomplete : List.<Map<String, Object>>of(
                Map.of("contextBindingHash", SESSION_A),
                Map.of("contextBindingHash", SESSION_A, "observationId", "observation-1"),
                Map.of("contextBindingHash", SESSION_A, "processingGeneration", "generation-1"),
                Map.of("contextBindingHash", SESSION_A, "observationId", " ",
                        "processingGeneration", "generation-1"))) {
            assertThat(repository.writeFinalAction(user, ZeroTrustAction.ALLOW, incomplete)).as("%s", incomplete)
                    .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.FAILED);
        }
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.ALLOW, null))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.FAILED);
        assertThat(repository.writeFinalAction(user, null, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.FAILED);
        assertThat(repository.writeFinalAction(" ", ZeroTrustAction.ALLOW, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.FAILED);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, Map.of("contextBindingHash", SESSION_A)))
                .isFalse();
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    private static void assertLogoutKeepsUnresolvedEscalate(ZeroTrustActionRepository repository, String user) {
        repository.removeLogoutData(user);

        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.getCurrentAction(user)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.getLastVerifiedAction(user)).isEqualTo(ZeroTrustAction.ESCALATE);
        repository.removeAllUserData(user);
    }

    /**
     * A final write kept out by a stricter user-level action in effect is told apart from one that took effect, so
     * that the refused ALLOW is not learned. It still counts as written for a caller that only asks whether
     * to retry.
     */
    private static void assertLessStrictWriteTellsKept(
            ZeroTrustActionRepository repository, ZeroTrustAction restriction) {
        String user = user();
        assertThat(repository.writeFinalAction(user, restriction, fields(SESSION_A)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.APPLIED);
        assertThat(repository.writeFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B)))
                .isEqualTo(ZeroTrustActionRepository.FinalActionWrite.KEPT_STRICTER);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B))).isTrue();
        assertThat(repository.getCurrentAction(user)).isEqualTo(restriction);
    }

    private static void assertAnotherSessionCannotLift(
            ZeroTrustActionRepository repository, ZeroTrustAction restriction) {
        String user = user();
        assertThat(repository.saveFinalAction(user, restriction, fields(SESSION_A))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(restriction);

        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B))).isTrue();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.PENDING_ANALYSIS, fields(SESSION_B))).isTrue();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A))).isTrue();

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(restriction);
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(restriction);
        assertThat(repository.getCurrentAction(user)).isEqualTo(restriction);
        assertThat(repository.getActionFromHash(user)).isEqualTo(restriction);
        assertThat(repository.getAnalysisData(user).contextBindingHash()).isEqualTo(SESSION_A);
    }

    /**
     * Writers of other contexts keep storing ALLOW while one writer stores CHALLENGE in the middle of
     * its own ALLOW stream. Every ALLOW that was not overwritten by the CHALLENGE must be refused.
     */
    private static void assertConcurrentLessStrictWritesCannotLift(ZeroTrustActionRepository repository,
                                                                   ZeroTrustAction restriction) throws Exception {
        int writers = 8;
        int writesPerWriter = 20;
        ExecutorService pool = Executors.newFixedThreadPool(writers + 1);
        try {
            for (int round = 0; round < 20; round++) {
                String user = user();
                CyclicBarrier start = new CyclicBarrier(writers + 1);
                List<Future<?>> allowWriters = new ArrayList<>();
                for (int writer = 0; writer < writers; writer++) {
                    String context = "context-hash-writer-" + writer;
                    allowWriters.add(pool.submit(() -> {
                        start.await();
                        for (int write = 0; write < writesPerWriter; write++) {
                            repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(context));
                        }
                        return null;
                    }));
                }
                Future<Boolean> challengeWriter = pool.submit(() -> {
                    start.await();
                    for (int write = 0; write < writesPerWriter / 2; write++) {
                        repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A));
                    }
                    boolean saved = repository.saveFinalAction(user, restriction, fields(SESSION_A));
                    for (int write = 0; write < writesPerWriter / 2; write++) {
                        repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A));
                    }
                    return saved;
                });

                assertThat(challengeWriter.get(30, TimeUnit.SECONDS)).isTrue();
                for (Future<?> allowWriter : allowWriters) {
                    allowWriter.get(30, TimeUnit.SECONDS);
                }

                assertThat(repository.getActionFromHash(user)).as("round %d", round).isEqualTo(restriction);
                assertThat(repository.getCurrentAction(user, "context-hash-writer-0")).isEqualTo(restriction);
                assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(restriction);
                assertThat(repository.getLastVerifiedAction(user)).isEqualTo(restriction);
                assertThat(repository.getAnalysisData(user).contextBindingHash()).isEqualTo(SESSION_A);
                repository.removeAllUserData(user);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    private static void assertEscalateIsNotReplacedByChallenge(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_B))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.getActionFromHash(user)).isEqualTo(ZeroTrustAction.ESCALATE);
    }

    private static void assertStricterDecisionReplaces(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_A))).isTrue();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_B))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.BLOCK, fields(SESSION_A))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repository.getActionFromHash(user)).isEqualTo(ZeroTrustAction.BLOCK);
        repository.removeAllUserData(user);
    }

    private static void assertAllowStaysBoundToItsContext(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    private static void assertMfaSuccessReleasesChallenge(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.CHALLENGE, fields(SESSION_A))).isTrue();
        assertThat(repository.getActionFromHash(user)).isEqualTo(ZeroTrustAction.CHALLENGE);

        repository.saveActionWithPrevious(user, ZeroTrustAction.ALLOW, SESSION_B);

        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_A))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ALLOW);
    }

    private static void assertApprovedOverrideReleases(
            ZeroTrustActionRepository repository, ZeroTrustAction restriction) {
        String user = user();
        assertThat(repository.saveFinalAction(user, restriction, fields(SESSION_A))).isTrue();

        repository.approveOverrideAtomically(user, ZeroTrustAction.ALLOW);

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ALLOW, fields(SESSION_B))).isTrue();
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(ZeroTrustAction.ALLOW);
    }

    private static void assertEscalatePromotionToBlockStillApplies(ZeroTrustActionRepository repository) {
        String user = user();
        assertThat(repository.saveFinalAction(user, ZeroTrustAction.ESCALATE, fields(SESSION_A))).isTrue();

        repository.saveAction(user, ZeroTrustAction.BLOCK, Map.of(
                "promotedFrom", "ESCALATE", "contextBindingHash", SESSION_B));
        repository.setBlockedFlag(user);

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.BLOCK);
        repository.removeAllUserData(user);
    }

    private static void assertLogoutKeepsRestriction(
            ZeroTrustActionRepository repository, ZeroTrustAction restriction) {
        String user = user();
        assertThat(repository.saveFinalAction(user, restriction, fields(SESSION_A))).isTrue();

        repository.removeLogoutData(user);

        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(restriction);
        assertThat(repository.getCurrentAction(user, SESSION_B)).isEqualTo(restriction);
        repository.removeAllUserData(user);
        assertThat(repository.getCurrentAction(user, SESSION_A)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }

    /** System clock that a test can move forward to expire stored decisions. */
    private static final class AdjustableClock extends Clock {

        private volatile Duration offset = Duration.ZERO;

        void advance(Duration amount) {
            offset = offset.plus(amount);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return Instant.now().plus(offset);
        }
    }

    private static String user() {
        return "repro-" + UUID.randomUUID();
    }

    private static Map<String, Object> fields(String contextBindingHash) {
        return Map.of(
                "contextBindingHash", contextBindingHash,
                "observationId", UUID.randomUUID().toString(),
                "processingGeneration", UUID.randomUUID().toString());
    }
}
