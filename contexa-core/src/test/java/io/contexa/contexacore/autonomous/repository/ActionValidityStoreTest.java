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
import io.contexa.contexacore.testsupport.TestStores;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * K-1: how long a CHALLENGE, an ESCALATE and a CHALLENGE no model decided last comes from a setting, as the time of an
 * ALLOW does (Q-28). Without a setting the times are those of production; a setting that is not a positive time reads
 * as the default. Every scenario runs on the in-memory repository and, when CONTEXA_TEST_REDIS_PORT names a throwaway
 * Redis, on the Redis repository under keys of its own.
 */
@DisplayName("K-1 판정 유지 시간 설정: CHALLENGE, ESCALATE, 기술 대체 CHALLENGE")
class ActionValidityStoreTest {

    private static final String CONTEXT = "context-hash-a";
    private static final String OTHER_CONTEXT = "context-hash-b";
    private static final Duration PRODUCTION_ALLOW = Duration.ofSeconds(900);
    private static final Duration PRODUCTION_CHALLENGE = Duration.ofSeconds(1800);
    private static final Duration PRODUCTION_ESCALATE = Duration.ofSeconds(300);
    private static final Duration PRODUCTION_TECHNICAL_CHALLENGE = Duration.ofSeconds(60);
    /** Times no default has and no two settings share, so that only the setting can give each. */
    private static final Duration CHALLENGE_SET = Duration.ofSeconds(40);
    private static final Duration ESCALATE_SET = Duration.ofSeconds(20);
    private static final Duration TECHNICAL_SET = Duration.ofSeconds(13);

    private static LettuceConnectionFactory factory;
    private static StringRedisTemplate strings;

    @BeforeAll
    static void connect() {
        Optional<TestStores.Redis> redis = TestStores.findRedis();
        if (redis.isEmpty()) {
            return;
        }
        factory = new LettuceConnectionFactory(new RedisStandaloneConfiguration(redis.get().host(), redis.get().port()));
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

        void setChallenge(Duration validity);

        void setEscalate(Duration validity);

        void setTechnicalChallenge(Duration validity);

        /** The decision of the user is stored a little before the time and gone a little after it. */
        void assertLasts(String user, Duration time);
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
            public void setChallenge(Duration validity) {
                repository.setChallengeValidity(validity);
            }

            @Override
            public void setEscalate(Duration validity) {
                repository.setEscalateValidity(validity);
            }

            @Override
            public void setTechnicalChallenge(Duration validity) {
                repository.setTechnicalChallengeValidity(validity);
            }

            @Override
            public void assertLasts(String user, Duration time) {
                clock.advance(time.minusSeconds(2));
                assertThat(repository.getActionFromHash(user)).as("before its time").isNotNull();
                clock.advance(Duration.ofSeconds(3));
                assertThat(repository.getActionFromHash(user)).as("after its time").isNull();
            }
        };
    }

    private static ZeroTrustActionRedisRepository redisRepository() {
        TestStores.redis();
        return new ZeroTrustActionRedisRepository(RedisTestTemplates.newProductionAlignedRedisTemplate(factory), strings);
    }

    private static Store redis() {
        ZeroTrustActionRedisRepository repository = redisRepository();
        return new Store() {
            @Override
            public ZeroTrustActionRepository repository() {
                return repository;
            }

            @Override
            public void setChallenge(Duration validity) {
                repository.setChallengeValidity(validity);
            }

            @Override
            public void setEscalate(Duration validity) {
                repository.setEscalateValidity(validity);
            }

            @Override
            public void setTechnicalChallenge(Duration validity) {
                repository.setTechnicalChallengeValidity(validity);
            }

            @Override
            public void assertLasts(String user, Duration time) {
                assertMillisLeft(ZeroTrustRedisKeys.autonomousActionAnalysis(user), time);
            }
        };
    }

    private static void assertMillisLeft(String key, Duration time) {
        Long left = strings.getExpire(key, TimeUnit.MILLISECONDS);
        assertThat(left).as(key).isBetween(time.minusSeconds(5).toMillis(), time.toMillis());
    }

    private static String user() {
        return "k1-validity-" + UUID.randomUUID();
    }

    private static Map<String, Object> bound() {
        return Map.of("contextBindingHash", CONTEXT);
    }

    private static Map<String, Object> modelDecided() {
        Map<String, Object> fields = new HashMap<>();
        fields.put("observationId", "observation-" + UUID.randomUUID());
        fields.put("processingGeneration", "generation-" + UUID.randomUUID());
        fields.put("contextBindingHash", CONTEXT);
        fields.put("llmDecisionPresent", true);
        return fields;
    }

    private static Map<String, Object> technical() {
        Map<String, Object> fields = modelDecided();
        fields.put("llmDecisionPresent", false);
        fields.put(ZeroTrustActionRepository.TECHNICAL_CHALLENGE, true);
        return fields;
    }

    private static void assertTheThreeLast(Store store, Duration challenge, Duration escalate, Duration technical) {
        ZeroTrustActionRepository repository = store.repository();
        String challenged = user();
        repository.saveAction(challenged, ZeroTrustAction.CHALLENGE, bound());
        store.assertLasts(challenged, challenge);

        String escalated = user();
        repository.saveAction(escalated, ZeroTrustAction.ESCALATE, bound());
        store.assertLasts(escalated, escalate);

        String undecided = user();
        assertThat(repository.writeFinalAction(undecided, ZeroTrustAction.CHALLENGE, technical()))
                .isEqualTo(FinalActionWrite.APPLIED);
        store.assertLasts(undecided, technical);
    }

    private static void withoutSettingsTheProductionTimesHold(Store store) {
        assertTheThreeLast(store, PRODUCTION_CHALLENGE, PRODUCTION_ESCALATE, PRODUCTION_TECHNICAL_CHALLENGE);
    }

    private static void everyWriteLastsTheTimeSet(Store store) {
        store.setChallenge(CHALLENGE_SET);
        store.setEscalate(ESCALATE_SET);
        store.setTechnicalChallenge(TECHNICAL_SET);
        assertTheThreeLast(store, CHALLENGE_SET, ESCALATE_SET, TECHNICAL_SET);
        ZeroTrustActionRepository repository = store.repository();

        String decided = user();
        assertThat(repository.writeFinalAction(decided, ZeroTrustAction.CHALLENGE, modelDecided()))
                .isEqualTo(FinalActionWrite.APPLIED);
        store.assertLasts(decided, CHALLENGE_SET);

        String asked = user();
        assertThat(repository.writeUndecidedChallenge(asked, bound())).isEqualTo(FinalActionWrite.APPLIED);
        store.assertLasts(asked, CHALLENGE_SET);

        String withContext = user();
        repository.saveActionWithPrevious(withContext, ZeroTrustAction.CHALLENGE, CONTEXT);
        store.assertLasts(withContext, CHALLENGE_SET);

        String withoutContext = user();
        repository.saveActionWithPrevious(withoutContext, ZeroTrustAction.CHALLENGE);
        store.assertLasts(withoutContext, CHALLENGE_SET);

        String approved = user();
        repository.approveOverrideAtomically(approved, ZeroTrustAction.CHALLENGE);
        store.assertLasts(approved, CHALLENGE_SET);

        String ended = user();
        repository.setEscalateTerminalAction(ZeroTrustAction.CHALLENGE);
        repository.saveAction(ended, ZeroTrustAction.ESCALATE, bound());
        assertThat(repository.getCurrentAction(ended, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        store.assertLasts(ended, CHALLENGE_SET);
    }

    private static void aSettingThatIsNotAPositiveTimeReadsAsTheDefault(Store store) {
        for (Duration invalid : new Duration[] {Duration.ZERO, Duration.ofSeconds(-1), null}) {
            store.setChallenge(CHALLENGE_SET);
            store.setEscalate(ESCALATE_SET);
            store.setTechnicalChallenge(TECHNICAL_SET);
            store.setChallenge(invalid);
            store.setEscalate(invalid);
            store.setTechnicalChallenge(invalid);
            assertTheThreeLast(store, PRODUCTION_CHALLENGE, PRODUCTION_ESCALATE, PRODUCTION_TECHNICAL_CHALLENGE);
        }
    }

    private static void theChallengeSettingLeavesTheOtherActionsAlone(Store store) {
        store.setChallenge(CHALLENGE_SET);
        assertTheThreeLast(store, CHALLENGE_SET, PRODUCTION_ESCALATE, PRODUCTION_TECHNICAL_CHALLENGE);

        String allowed = user();
        store.repository().saveAction(allowed, ZeroTrustAction.ALLOW, bound());
        store.assertLasts(allowed, PRODUCTION_ALLOW);
    }

    private static void theTechnicalSettingLeavesTheModelsChallengeAlone(Store store) {
        store.setTechnicalChallenge(TECHNICAL_SET);
        assertTheThreeLast(store, PRODUCTION_CHALLENGE, PRODUCTION_ESCALATE, TECHNICAL_SET);

        String decided = user();
        assertThat(store.repository().writeFinalAction(decided, ZeroTrustAction.CHALLENGE, modelDecided()))
                .isEqualTo(FinalActionWrite.APPLIED);
        store.assertLasts(decided, PRODUCTION_CHALLENGE);
    }

    /** The analysis of a CHALLENGE shows no time (an earlier writer kept none): the hold takes the CHALLENGE's time. */
    private static void assertTheHoldOfAChallengeWithoutATimeLasts(ZeroTrustActionRedisRepository repository,
                                                                  Duration expected) {
        String user = user();
        repository.saveAction(user, ZeroTrustAction.CHALLENGE, bound());
        strings.persist(ZeroTrustRedisKeys.autonomousActionAnalysis(user));

        repository.holdChallengeForOtherSessions(user, CONTEXT);

        assertMillisLeft(ZeroTrustRedisKeys.autonomousChallengeHold(user), expected);
    }

    /** What is held shows no time: what a server keeps of it stands for the CHALLENGE's time. */
    private static void assertAHoldWithoutATimeStands(ZeroTrustActionRedisRepository repository, Duration expected) {
        String user = user();
        repository.saveAction(user, ZeroTrustAction.CHALLENGE, bound());
        repository.holdChallengeForOtherSessions(user, CONTEXT);
        strings.persist(ZeroTrustRedisKeys.autonomousChallengeHold(user));
        strings.delete(ZeroTrustRedisKeys.autonomousActionAnalysis(user));

        assertThat(repository.getCurrentAction(user, OTHER_CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(repository.restrictionHeldMillis(user))
                .isBetween(expected.minusSeconds(5).toMillis(), expected.toMillis());
    }

    /** What a server read of a restriction stands while Redis does not answer: as long as the restriction lasts. */
    private static void assertWhatAReadKeepsLasts(ZeroTrustActionRedisRepository repository, Duration challenge,
                                                  Duration escalate, Duration technical) {
        String challenged = user();
        repository.saveAction(challenged, ZeroTrustAction.CHALLENGE, bound());
        assertThat(repository.getCurrentAction(challenged, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(repository.restrictionHeldMillis(challenged))
                .isBetween(challenge.minusSeconds(5).toMillis(), challenge.toMillis());

        String escalated = user();
        repository.saveAction(escalated, ZeroTrustAction.ESCALATE, bound());
        assertThat(repository.getCurrentAction(escalated, CONTEXT)).isEqualTo(ZeroTrustAction.ESCALATE);
        assertThat(repository.restrictionHeldMillis(escalated))
                .isBetween(escalate.minusSeconds(5).toMillis(), escalate.toMillis());

        String undecided = user();
        assertThat(repository.writeFinalAction(undecided, ZeroTrustAction.CHALLENGE, technical()))
                .isEqualTo(FinalActionWrite.APPLIED);
        assertThat(repository.getCurrentAction(undecided, CONTEXT)).isEqualTo(ZeroTrustAction.CHALLENGE);
        assertThat(repository.restrictionHeldMillis(undecided))
                .isBetween(technical.minusSeconds(5).toMillis(), technical.toMillis());
    }

    private static ZeroTrustActionRedisRepository withTheSettings(ZeroTrustActionRedisRepository repository) {
        repository.setChallengeValidity(CHALLENGE_SET);
        repository.setEscalateValidity(ESCALATE_SET);
        repository.setTechnicalChallengeValidity(TECHNICAL_SET);
        return repository;
    }

    @Test
    @DisplayName("메모리: 설정이 없으면 CHALLENGE 1800초, ESCALATE 300초, 기술 대체 CHALLENGE 60초 동안 남는다")
    void inMemoryWithoutSettings() {
        withoutSettingsTheProductionTimesHold(inMemory());
    }

    @Test
    @DisplayName("메모리: 설정하면 모든 쓰기 경로가 설정한 시간 동안 남고 그 뒤에는 없다")
    void inMemoryUnderSettings() {
        everyWriteLastsTheTimeSet(inMemory());
    }

    @Test
    @DisplayName("메모리: 0, 음수, 빈 설정은 기본값으로 읽는다")
    void inMemoryUnderInvalidSettings() {
        aSettingThatIsNotAPositiveTimeReadsAsTheDefault(inMemory());
    }

    @Test
    @DisplayName("메모리: CHALLENGE 설정은 ESCALATE, 기술 대체 CHALLENGE, ALLOW의 시간을 바꾸지 않는다")
    void inMemoryChallengeSettingAlone() {
        theChallengeSettingLeavesTheOtherActionsAlone(inMemory());
    }

    @Test
    @DisplayName("메모리: 기술 대체 CHALLENGE 설정은 모델이 정한 CHALLENGE의 시간을 바꾸지 않는다")
    void inMemoryTechnicalSettingAlone() {
        theTechnicalSettingLeavesTheModelsChallengeAlone(inMemory());
    }

    @Test
    @DisplayName("Redis: 설정이 없으면 CHALLENGE 1800초, ESCALATE 300초, 기술 대체 CHALLENGE 60초 동안 남는다")
    void redisWithoutSettings() {
        withoutSettingsTheProductionTimesHold(redis());
    }

    @Test
    @DisplayName("Redis: 설정하면 모든 쓰기 경로가 설정한 시간으로 저장된다")
    void redisUnderSettings() {
        everyWriteLastsTheTimeSet(redis());
    }

    @Test
    @DisplayName("Redis: 0, 음수, 빈 설정은 기본값으로 읽는다")
    void redisUnderInvalidSettings() {
        aSettingThatIsNotAPositiveTimeReadsAsTheDefault(redis());
    }

    @Test
    @DisplayName("Redis: CHALLENGE 설정은 ESCALATE, 기술 대체 CHALLENGE, ALLOW의 시간을 바꾸지 않는다")
    void redisChallengeSettingAlone() {
        theChallengeSettingLeavesTheOtherActionsAlone(redis());
    }

    @Test
    @DisplayName("Redis: 기술 대체 CHALLENGE 설정은 모델이 정한 CHALLENGE의 시간을 바꾸지 않는다")
    void redisTechnicalSettingAlone() {
        theTechnicalSettingLeavesTheModelsChallengeAlone(redis());
    }

    @Test
    @DisplayName("Redis: 시간 없는 CHALLENGE에서 시작한 붙잡기는 설정이 없으면 1800초 동안 남는다(붙잡기 스크립트 인자)")
    void redisHoldScriptArgumentWithoutASetting() {
        assertTheHoldOfAChallengeWithoutATimeLasts(redisRepository(), PRODUCTION_CHALLENGE);
    }

    @Test
    @DisplayName("Redis: 시간 없는 CHALLENGE에서 시작한 붙잡기는 설정한 CHALLENGE 시간 동안 남는다(붙잡기 스크립트 인자)")
    void redisHoldScriptArgumentUnderASetting() {
        assertTheHoldOfAChallengeWithoutATimeLasts(withTheSettings(redisRepository()), CHALLENGE_SET);
    }

    @Test
    @DisplayName("Redis: 시간 없는 붙잡기를 읽은 서버는 설정이 없으면 1800초 동안 그것을 기억한다")
    void redisHoldWithoutATimeWithoutASetting() {
        assertAHoldWithoutATimeStands(redisRepository(), PRODUCTION_CHALLENGE);
    }

    @Test
    @DisplayName("Redis: 시간 없는 붙잡기를 읽은 서버는 설정한 CHALLENGE 시간 동안 그것을 기억한다")
    void redisHoldWithoutATimeUnderASetting() {
        assertAHoldWithoutATimeStands(withTheSettings(redisRepository()), CHALLENGE_SET);
    }

    @Test
    @DisplayName("Redis: 장애 때 쓰려고 기억한 제한은 설정이 없으면 지금 운영 시간 동안 선다")
    void redisWhatAReadKeepsWithoutSettings() {
        assertWhatAReadKeepsLasts(redisRepository(), PRODUCTION_CHALLENGE, PRODUCTION_ESCALATE,
                PRODUCTION_TECHNICAL_CHALLENGE);
    }

    @Test
    @DisplayName("Redis: 장애 때 쓰려고 기억한 제한은 설정한 시간 동안 선다")
    void redisWhatAReadKeepsUnderSettings() {
        assertWhatAReadKeepsLasts(withTheSettings(redisRepository()), CHALLENGE_SET, ESCALATE_SET, TECHNICAL_SET);
    }
}
