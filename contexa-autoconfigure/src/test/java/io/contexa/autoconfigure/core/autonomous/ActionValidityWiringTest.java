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
package io.contexa.autoconfigure.core.autonomous;

import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.RedisSecurityContextDataStore;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The decision stores take how long a CHALLENGE, an ESCALATE and a CHALLENGE no model decided last from
 * contexa.security.zerotrust, as they take the time of an ALLOW; without a setting, or without the properties,
 * they keep the production times.
 */
@DisplayName("Auto-configuration wiring of the decision validity time settings")
class ActionValidityWiringTest {

    private static final Duration PRODUCTION_CHALLENGE = Duration.ofSeconds(1800);
    private static final Duration PRODUCTION_ESCALATE = Duration.ofSeconds(300);
    private static final Duration PRODUCTION_TECHNICAL_CHALLENGE = Duration.ofSeconds(60);
    private static final Duration CHALLENGE_SET = Duration.ofSeconds(40);
    private static final Duration ESCALATE_SET = Duration.ofSeconds(20);
    private static final Duration TECHNICAL_SET = Duration.ofSeconds(13);

    private static SecurityZeroTrustProperties settings() {
        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.setChallengeValidity(CHALLENGE_SET);
        properties.setEscalateValidity(ESCALATE_SET);
        properties.setTechnicalChallengeValidity(TECHNICAL_SET);
        return properties;
    }

    @Test
    @DisplayName("The three setting keys bind as durations and default to the current values (1800s, 300s, 60s)")
    void theSettingsBindByTheirNamesAndDefaultToTheProductionTimes() {
        SecurityZeroTrustProperties defaults = new SecurityZeroTrustProperties();
        assertThat(defaults.getChallengeValidity()).isEqualTo(PRODUCTION_CHALLENGE);
        assertThat(defaults.getEscalateValidity()).isEqualTo(PRODUCTION_ESCALATE);
        assertThat(defaults.getTechnicalChallengeValidity()).isEqualTo(PRODUCTION_TECHNICAL_CHALLENGE);

        Binder binder = new Binder(new MapConfigurationPropertySource(Map.of(
                "contexa.security.zerotrust.challenge-validity", "40s",
                "contexa.security.zerotrust.escalate-validity", "20s",
                "contexa.security.zerotrust.technical-challenge-validity", "13s")));
        SecurityZeroTrustProperties bound = binder.bind("contexa.security.zerotrust", SecurityZeroTrustProperties.class)
                .get();

        assertThat(bound.getChallengeValidity()).isEqualTo(CHALLENGE_SET);
        assertThat(bound.getEscalateValidity()).isEqualTo(ESCALATE_SET);
        assertThat(bound.getTechnicalChallengeValidity()).isEqualTo(TECHNICAL_SET);
        assertThat(bound.getAllowValidity()).isEqualTo(defaults.getAllowValidity());
    }

    @Test
    @DisplayName("Standalone mode: the in-memory decision and context stores take the configured times, and the current values without a setting or the properties")
    void theStandaloneStoresTakeTheTimesSet() {
        CoreAutonomousAutoConfiguration configuration = new CoreAutonomousAutoConfiguration();
        ObjectProvider<SecurityPlaneProperties> noPlaneProperties = absent(SecurityPlaneProperties.class);

        InMemoryZeroTrustActionRepository configured = configuration.inMemoryZeroTrustActionRepository(
                present(SecurityZeroTrustProperties.class, settings()));
        InMemoryZeroTrustActionRepository defaults = configuration.inMemoryZeroTrustActionRepository(
                present(SecurityZeroTrustProperties.class, new SecurityZeroTrustProperties()));
        InMemoryZeroTrustActionRepository withoutProperties = configuration.inMemoryZeroTrustActionRepository(
                absent(SecurityZeroTrustProperties.class));

        assertThat(configured.challengeValidity()).isEqualTo(CHALLENGE_SET);
        assertThat(configured.escalateValidity()).isEqualTo(ESCALATE_SET);
        assertThat(configured.technicalChallengeValidity()).isEqualTo(TECHNICAL_SET);
        for (InMemoryZeroTrustActionRepository repository : new InMemoryZeroTrustActionRepository[] {defaults,
                withoutProperties}) {
            assertThat(repository.challengeValidity()).isEqualTo(PRODUCTION_CHALLENGE);
            assertThat(repository.escalateValidity()).isEqualTo(PRODUCTION_ESCALATE);
            assertThat(repository.technicalChallengeValidity()).isEqualTo(PRODUCTION_TECHNICAL_CHALLENGE);
        }

        InMemorySecurityContextDataStore configuredStore = configuration.inMemorySecurityContextDataStore(
                noPlaneProperties, present(SecurityZeroTrustProperties.class, settings()));
        InMemorySecurityContextDataStore defaultStore = configuration.inMemorySecurityContextDataStore(
                noPlaneProperties, present(SecurityZeroTrustProperties.class, new SecurityZeroTrustProperties()));
        InMemorySecurityContextDataStore storeWithoutProperties = configuration.inMemorySecurityContextDataStore(
                noPlaneProperties, absent(SecurityZeroTrustProperties.class));

        assertThat(configuredStore.stoppedRequestTtl()).isEqualTo(CHALLENGE_SET);
        assertThat(defaultStore.stoppedRequestTtl()).isEqualTo(PRODUCTION_CHALLENGE);
        assertThat(storeWithoutProperties.stoppedRequestTtl()).isEqualTo(PRODUCTION_CHALLENGE);
    }

    @Test
    @DisplayName("Distributed mode: the Redis decision and context stores take the configured times, and the current values without a setting or the properties")
    @SuppressWarnings("unchecked")
    void theDistributedStoresTakeTheTimesSet() {
        CoreAutonomousAutoConfiguration.DistributedRepositoryConfiguration configuration =
                new CoreAutonomousAutoConfiguration.DistributedRepositoryConfiguration();
        RedisTemplate<String, Object> template = mock(RedisTemplate.class);
        StringRedisTemplate strings = mock(StringRedisTemplate.class);
        ObjectProvider<StringRedisTemplate> stringProvider = present(StringRedisTemplate.class, strings);
        ObjectProvider<IBlockedUserRecorder> noRecorder = absent(IBlockedUserRecorder.class);
        ObjectProvider<SecurityPlaneProperties> noPlaneProperties = absent(SecurityPlaneProperties.class);

        ZeroTrustActionRedisRepository configured = configuration.zeroTrustActionRedisRepository(template,
                stringProvider, present(SecurityZeroTrustProperties.class, settings()), stringProvider, noRecorder);
        ZeroTrustActionRedisRepository defaults = configuration.zeroTrustActionRedisRepository(template,
                stringProvider, present(SecurityZeroTrustProperties.class, new SecurityZeroTrustProperties()),
                stringProvider, noRecorder);
        ZeroTrustActionRedisRepository withoutProperties = configuration.zeroTrustActionRedisRepository(template,
                stringProvider, absent(SecurityZeroTrustProperties.class), stringProvider, noRecorder);

        assertThat(configured.challengeValidity()).isEqualTo(CHALLENGE_SET);
        assertThat(configured.escalateValidity()).isEqualTo(ESCALATE_SET);
        assertThat(configured.technicalChallengeValidity()).isEqualTo(TECHNICAL_SET);
        for (ZeroTrustActionRedisRepository repository : new ZeroTrustActionRedisRepository[] {defaults,
                withoutProperties}) {
            assertThat(repository.challengeValidity()).isEqualTo(PRODUCTION_CHALLENGE);
            assertThat(repository.escalateValidity()).isEqualTo(PRODUCTION_ESCALATE);
            assertThat(repository.technicalChallengeValidity()).isEqualTo(PRODUCTION_TECHNICAL_CHALLENGE);
        }

        RedisSecurityContextDataStore configuredStore = configuration.redisSecurityContextDataStore(template,
                noPlaneProperties, present(SecurityZeroTrustProperties.class, settings()));
        RedisSecurityContextDataStore defaultStore = configuration.redisSecurityContextDataStore(template,
                noPlaneProperties, present(SecurityZeroTrustProperties.class, new SecurityZeroTrustProperties()));
        RedisSecurityContextDataStore storeWithoutProperties = configuration.redisSecurityContextDataStore(template,
                noPlaneProperties, absent(SecurityZeroTrustProperties.class));

        assertThat(configuredStore.stoppedRequestTtl()).isEqualTo(CHALLENGE_SET);
        assertThat(defaultStore.stoppedRequestTtl()).isEqualTo(PRODUCTION_CHALLENGE);
        assertThat(storeWithoutProperties.stoppedRequestTtl()).isEqualTo(PRODUCTION_CHALLENGE);
    }

    private static <T> ObjectProvider<T> present(Class<T> type, T bean) {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("bean", bean);
        return beanFactory.getBeanProvider(type);
    }

    private static <T> ObjectProvider<T> absent(Class<T> type) {
        return new DefaultListableBeanFactory().getBeanProvider(type);
    }
}
