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
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository.FinalActionWrite;
import io.contexa.contexacore.autonomous.utils.ZeroTrustRedisKeys;
import io.contexa.contexacore.testsupport.AdjustableClock;
import io.contexa.contexacore.testsupport.RedisTestTemplates;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A CHALLENGE no model decided lasts a short time, gives way to what the model decides and never shortens
 * a restriction the model decided. Both repositories answer alike: every scenario runs on the in-memory repository and
 * on a real Redis (set CONTEXA_BACKLOG_REDIS_PORT), under keys of their own.
 */
class TechnicalChallengeStoreTest {

    private static final String REDIS_PORT = "CONTEXA_BACKLOG_REDIS_PORT";
    private static final String CONTEXT = "context-hash-a";

    private static LettuceConnectionFactory factory;
    private static StringRedisTemplate strings;

    @BeforeAll
    static void connect() {
        String port = System.getenv(REDIS_PORT);
        if (port == null || !port.matches("[0-9]+")) {
            return;
        }
        factory = new LettuceConnectionFactory("127.0.0.1", Integer.parseInt(port));
        factory.afterPropertiesSet();
        strings = RedisTestTemplates.newStringRedisTemplate(factory);
    }

    @AfterAll
    static void close() {
        if (factory != null) {
            factory.destroy();
        }
    }

    private interface Store {
        ZeroTrustActionRepository repository();

        /** The action of the user is in force a little before the time and gone a little after it. */
        void assertLasts(String user, Duration time);

        /** What is held for the sessions that did not answer still stops the given one a little after the time. */
        void assertHeldBeyond(String user, Duration time, String context);
    }

    private static Store inMemory() {
        AdjustableClock clock = new AdjustableClock();
        InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository(Duration.ofHours(24), clock);
        return new Store() {
            @Override
            public ZeroTrustActionRepository repository() {
                return repository;
            }

            @Override
            public void assertLasts(String user, Duration time) {
                clock.advance(time.minusSeconds(5));
                assertThat(repository.getActionFromHash(user)).as("before its time").isNotNull();
                clock.advance(Duration.ofSeconds(6));
                assertThat(repository.getActionFromHash(user)).as("after its time").isNull();
                assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
            }

            @Override
            public void assertHeldBeyond(String user, Duration time, String context) {
                clock.advance(time.plusSeconds(5));
                assertThat(repository.getCurrentAction(user, context)).isEqualTo(ZeroTrustAction.CHALLENGE);
            }
        };
    }

    private static Store redis() {
        ZeroTrustActionRedisRepository repository = new ZeroTrustActionRedisRepository(
                RedisTestTemplates.newProductionAlignedRedisTemplate(factory), strings);
        return new Store() {
            @Override
            public ZeroTrustActionRepository repository() {
                return repository;
            }

            @Override
            public void assertLasts(String user, Duration time) {
                Long left = strings.getExpire(ZeroTrustRedisKeys.autonomousActionAnalysis(user), TimeUnit.MILLISECONDS);
                assertThat(left).isBetween(time.minusSeconds(5).toMillis(), time.toMillis());
            }

            @Override
            public void assertHeldBeyond(String user, Duration time, String context) {
                Long left = strings.getExpire(ZeroTrustRedisKeys.autonomousChallengeHold(user), TimeUnit.MILLISECONDS);
                assertThat(left).isGreaterThan(time.plusSeconds(5).toMillis());
                assertThat(repository.getCurrentAction(user, context)).isEqualTo(ZeroTrustAction.CHALLENGE);
            }
        };
    }

    private static String user() {
        return "q5-" + UUID.randomUUID();
    }

    private static Map<String, Object> modelDecided() {
        Map<String, Object> fields = new HashMap<>();
        fields.put("observationId", "observation-" + UUID.randomUUID());
        fields.put("processingGeneration", "generation-" + UUID.randomUUID());
        fields.put("contextBindingHash", CONTEXT);
        fields.put("llmDecisionPresent", true);
        return fields;
    }

    private static Map<String, Object> noModel() {
        Map<String, Object> fields = modelDecided();
        fields.put("llmDecisionPresent", false);
        return fields;
    }

    private static Map<String, Object> technical() {
        Map<String, Object> fields = noModel();
        fields.put(ZeroTrustActionRepository.TECHNICAL_CHALLENGE, true);
        return fields;
    }

    private static void assertWrite(ZeroTrustActionRepository repository, String user, ZeroTrustAction action,
                                    Map<String, Object> fields, FinalActionWrite expected) {
        assertThat(repository.writeFinalAction(user, action, fields)).as(action.name()).isEqualTo(expected);
    }

    // ----- it is short and it is marked -----

    private static void assertShortAndMarked(Store store) {
        String user = user();
        assertWrite(store.repository(), user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertThat(store.repository().getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(store.repository().isTechnicalChallenge(user)).isTrue();
        store.assertLasts(user, ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL);
    }

    @Test
    @DisplayName("In memory: it is short and marked")
    void inMemoryItIsShortAndMarked() {
        assertShortAndMarked(inMemory());
    }

    @Test
    @DisplayName("Redis: it is short and marked")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisItIsShortAndMarked() {
        assertShortAndMarked(redis());
    }

    /** On a real Redis, where the mark comes back through the hash's serializers. */
    @Test
    @DisplayName("Redis: what a server keeps of it is as short as it is")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisWhatAServerKeepsOfItIsAsShortAsItIs() {
        ZeroTrustActionRedisRepository repository = new ZeroTrustActionRedisRepository(
                RedisTestTemplates.newProductionAlignedRedisTemplate(factory), strings);
        String technicalUser = user();
        String modelUser = user();
        assertWrite(repository, technicalUser, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);
        assertWrite(repository, modelUser, ZeroTrustAction.CHALLENGE, modelDecided(), FinalActionWrite.APPLIED);

        assertThat(repository.getCurrentAction(technicalUser, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(repository.getCurrentAction(modelUser, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);

        assertThat(repository.restrictionHeldMillis(technicalUser))
                .isBetween(1L, ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL.toMillis());
        assertThat(repository.restrictionHeldMillis(modelUser))
                .isGreaterThan(ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL.toMillis());
    }

    private static void assertTheModelsChallengeKeepsItsOwnTime(Store store) {
        String user = user();
        assertWrite(store.repository(), user, ZeroTrustAction.CHALLENGE, modelDecided(), FinalActionWrite.APPLIED);

        assertThat(store.repository().isTechnicalChallenge(user)).isFalse();
        store.assertLasts(user, ZeroTrustAction.CHALLENGE.getDefaultTtl());
    }

    @Test
    @DisplayName("In memory: the models challenge keeps its own time")
    void inMemoryTheModelsChallengeKeepsItsOwnTime() {
        assertTheModelsChallengeKeepsItsOwnTime(inMemory());
    }

    @Test
    @DisplayName("Redis: the models challenge keeps its own time")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisTheModelsChallengeKeepsItsOwnTime() {
        assertTheModelsChallengeKeepsItsOwnTime(redis());
    }

    // ----- it gives way to what the model decides -----

    private static void assertAnAllowOfTheModelReplacesIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.ALLOW, modelDecided(), FinalActionWrite.APPLIED);

        assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        store.assertLasts(user, ZeroTrustAction.ALLOW.getDefaultTtl());
    }

    @Test
    @DisplayName("In memory: an allow of the model replaces it")
    void inMemoryAnAllowOfTheModelReplacesIt() {
        assertAnAllowOfTheModelReplacesIt(inMemory());
    }

    @Test
    @DisplayName("Redis: an allow of the model replaces it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAnAllowOfTheModelReplacesIt() {
        assertAnAllowOfTheModelReplacesIt(redis());
    }

    private static void assertWhatNoModelReachedDoesNotLiftIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.ALLOW, noModel(), FinalActionWrite.KEPT_STRICTER);
        Map<String, Object> unstated = modelDecided();
        unstated.remove("llmDecisionPresent");
        assertWrite(repository, user, ZeroTrustAction.ALLOW, unstated, FinalActionWrite.KEPT_STRICTER);
        assertWrite(repository, user, ZeroTrustAction.PENDING_ANALYSIS, noModel(), FinalActionWrite.KEPT_STRICTER);

        assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(repository.isTechnicalChallenge(user)).isTrue();
        repository.removeAllUserData(user);
    }

    @Test
    @DisplayName("In memory: what no model reached does not lift it")
    void inMemoryWhatNoModelReachedDoesNotLiftIt() {
        assertWhatNoModelReachedDoesNotLiftIt(inMemory());
    }

    @Test
    @DisplayName("Redis: what no model reached does not lift it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisWhatNoModelReachedDoesNotLiftIt() {
        assertWhatNoModelReachedDoesNotLiftIt(redis());
    }

    private static void assertAChallengeOfTheModelReplacesItWithItsOwnTime(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, modelDecided(), FinalActionWrite.APPLIED);

        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        store.assertLasts(user, ZeroTrustAction.CHALLENGE.getDefaultTtl());
    }

    @Test
    @DisplayName("In memory: a challenge of the model replaces it with its own time")
    void inMemoryAChallengeOfTheModelReplacesItWithItsOwnTime() {
        assertAChallengeOfTheModelReplacesItWithItsOwnTime(inMemory());
    }

    @Test
    @DisplayName("Redis: a challenge of the model replaces it with its own time")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAChallengeOfTheModelReplacesItWithItsOwnTime() {
        assertAChallengeOfTheModelReplacesItWithItsOwnTime(redis());
    }

    private static void assertABlockReplacesIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.BLOCK, modelDecided(), FinalActionWrite.APPLIED);

        assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        repository.removeAllUserData(user);
    }

    @Test
    @DisplayName("In memory: a block replaces it")
    void inMemoryABlockReplacesIt() {
        assertABlockReplacesIt(inMemory());
    }

    @Test
    @DisplayName("Redis: a block replaces it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisABlockReplacesIt() {
        assertABlockReplacesIt(redis());
    }

    // ----- a restriction the model decided is never lowered by it -----

    private static void assertItNeverShortensTheModelsChallenge(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, modelDecided(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.KEPT_STRICTER);

        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        store.assertLasts(user, ZeroTrustAction.CHALLENGE.getDefaultTtl());
    }

    @Test
    @DisplayName("In memory: it never shortens the models challenge")
    void inMemoryItNeverShortensTheModelsChallenge() {
        assertItNeverShortensTheModelsChallenge(inMemory());
    }

    @Test
    @DisplayName("Redis: it never shortens the models challenge")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisItNeverShortensTheModelsChallenge() {
        assertItNeverShortensTheModelsChallenge(redis());
    }

    private static void assertItNeverReplacesABlockOrAnEscalate(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        for (ZeroTrustAction stricter : new ZeroTrustAction[] {ZeroTrustAction.BLOCK, ZeroTrustAction.ESCALATE}) {
            String user = user();
            assertWrite(repository, user, stricter, modelDecided(), FinalActionWrite.APPLIED);

            assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.KEPT_STRICTER);

            assertThat(repository.getActionFromHash(user)).isEqualTo(stricter);
            repository.removeAllUserData(user);
        }
    }

    @Test
    @DisplayName("In memory: it never replaces a block or an escalate")
    void inMemoryItNeverReplacesABlockOrAnEscalate() {
        assertItNeverReplacesABlockOrAnEscalate(inMemory());
    }

    @Test
    @DisplayName("Redis: it never replaces a block or an escalate")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisItNeverReplacesABlockOrAnEscalate() {
        assertItNeverReplacesABlockOrAnEscalate(redis());
    }

    private static void assertTheBlockFlagKeepsItOut(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        repository.setBlockedFlag(user);

        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.KEPT_STRICTER);

        assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.BLOCK);
        repository.removeAllUserData(user);
    }

    @Test
    @DisplayName("In memory: the block flag keeps it out")
    void inMemoryTheBlockFlagKeepsItOut() {
        assertTheBlockFlagKeepsItOut(inMemory());
    }

    @Test
    @DisplayName("Redis: the block flag keeps it out")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisTheBlockFlagKeepsItOut() {
        assertTheBlockFlagKeepsItOut(redis());
    }

    private static void assertTheNextFailureRenewsIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        assertThat(repository.isTechnicalChallenge(user)).isTrue();
        store.assertLasts(user, ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL);
    }

    @Test
    @DisplayName("In memory: the next failure renews it")
    void inMemoryTheNextFailureRenewsIt() {
        assertTheNextFailureRenewsIt(inMemory());
    }

    @Test
    @DisplayName("Redis: the next failure renews it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisTheNextFailureRenewsIt() {
        assertTheNextFailureRenewsIt(redis());
    }

    // ----- a passed step-up -----

    private static void assertAPassedStepUpTakesTheMarkWithIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        repository.saveActionWithPrevious(user, ZeroTrustAction.ALLOW, CONTEXT);

        assertThat(repository.getCurrentAction(user, CONTEXT)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        // What the ALLOW left behind must not make a later CHALLENGE of the model give way.
        repository.saveActionWithPrevious(user, ZeroTrustAction.CHALLENGE, CONTEXT);
        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        assertWrite(repository, user, ZeroTrustAction.ALLOW, modelDecided(), FinalActionWrite.KEPT_STRICTER);
        repository.removeAllUserData(user);
    }

    @Test
    @DisplayName("In memory: a passed step up takes the mark with it")
    void inMemoryAPassedStepUpTakesTheMarkWithIt() {
        assertAPassedStepUpTakesTheMarkWithIt(inMemory());
    }

    @Test
    @DisplayName("Redis: a passed step up takes the mark with it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAPassedStepUpTakesTheMarkWithIt() {
        assertAPassedStepUpTakesTheMarkWithIt(redis());
    }

    private static void assertAnApprovedOverrideTakesTheMarkWithIt(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        repository.approveOverrideAtomically(user, ZeroTrustAction.CHALLENGE);

        assertThat(repository.isTechnicalChallenge(user)).isFalse();
        store.assertLasts(user, ZeroTrustAction.CHALLENGE.getDefaultTtl());
    }

    @Test
    @DisplayName("In memory: an approved override takes the mark with it")
    void inMemoryAnApprovedOverrideTakesTheMarkWithIt() {
        assertAnApprovedOverrideTakesTheMarkWithIt(inMemory());
    }

    @Test
    @DisplayName("Redis: an approved override takes the mark with it")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAnApprovedOverrideTakesTheMarkWithIt() {
        assertAnApprovedOverrideTakesTheMarkWithIt(redis());
    }

    /*
     * The model challenged a person; a session that answered went on, its next request
     * got a CHALLENGE no model decided, and another session answered that one. What the model's CHALLENGE held for the
     * sessions that never answered was then cut to the short one's time, and a new sign-in went on a minute later.
     */
    private static void assertAnAnswerUnderItNeverShortensWhatTheModelsChallengeHolds(Store store) {
        ZeroTrustActionRepository repository = store.repository();
        String user = user();
        String secondContext = "context-hash-b";
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, modelDecided(), FinalActionWrite.APPLIED);
        repository.holdChallengeForOtherSessions(user, CONTEXT);
        repository.saveActionWithPrevious(user, ZeroTrustAction.ALLOW, CONTEXT);
        assertWrite(repository, user, ZeroTrustAction.CHALLENGE, technical(), FinalActionWrite.APPLIED);

        repository.holdChallengeForOtherSessions(user, secondContext);
        repository.saveActionWithPrevious(user, ZeroTrustAction.ALLOW, secondContext);

        assertThat(repository.getCurrentAction(user, secondContext)).isEqualTo(ZeroTrustAction.ALLOW);
        store.assertHeldBeyond(user, ZeroTrustActionRepository.TECHNICAL_CHALLENGE_TTL, "context-new-sign-in");
        repository.removeAllUserData(user);
    }

    @Test
    @DisplayName("In memory: an answer under it never shortens what the models challenge holds")
    void inMemoryAnAnswerUnderItNeverShortensWhatTheModelsChallengeHolds() {
        assertAnAnswerUnderItNeverShortensWhatTheModelsChallengeHolds(inMemory());
    }

    @Test
    @DisplayName("Redis: an answer under it never shortens what the models challenge holds")
    @EnabledIfEnvironmentVariable(named = REDIS_PORT, matches = "[0-9]+")
    void redisAnAnswerUnderItNeverShortensWhatTheModelsChallengeHolds() {
        assertAnAnswerUnderItNeverShortensWhatTheModelsChallengeHolds(redis());
    }
}
