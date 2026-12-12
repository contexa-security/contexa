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
package io.contexa.autoconfigure.ai;

import hosttest.HostFieldRedisService;
import hosttest.HostKeyValueRedisService;
import hosttest.HostReactiveRedisService;
import hosttest.HostRedisConfigurations;
import hosttest.HostRedisService;
import hosttest.HostStringRedisService;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.DataRedisReactiveAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.DataRedisRepositoriesAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.health.DataRedisHealthContributorAutoConfiguration;
import org.springframework.boot.data.redis.autoconfigure.health.DataRedisReactiveHealthContributorAutoConfiguration;
import org.springframework.boot.data.redis.health.DataRedisHealthIndicator;
import org.springframework.boot.data.redis.health.DataRedisReactiveHealthIndicator;
import org.springframework.boot.health.actuate.endpoint.HealthEndpoint;
import org.springframework.boot.health.autoconfigure.actuate.endpoint.HealthEndpointAutoConfiguration;
import org.springframework.boot.health.autoconfigure.contributor.HealthContributorAutoConfiguration;
import org.springframework.boot.health.autoconfigure.registry.HealthContributorRegistryAutoConfiguration;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.health.registry.HealthContributorRegistry;
import org.springframework.boot.health.registry.ReactiveHealthContributorRegistry;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.data.redis.cache.RedisCacheManager;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.mock.env.MockEnvironment;
import reactor.core.publisher.Flux;

import java.lang.reflect.Proxy;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * The Redis server in these settings is a port nothing listens on: a {@code redis} health that stays registered answers DOWN
 * and fails {@code /actuator/health}.
 */
@ExtendWith(OutputCaptureExtension.class)
class HostHealthWithoutContexaRedisTest {

    private static final String TOLD = "'redis' health is left out";

    private final WebApplicationContextRunner reactiveHealth = new WebApplicationContextRunner()
            .withUserConfiguration(AutoConfigPackages.class)
            .withConfiguration(AutoConfigurations.of(
                    DataRedisAutoConfiguration.class,
                    DataRedisReactiveAutoConfiguration.class,
                    DataRedisRepositoriesAutoConfiguration.class,
                    DataRedisReactiveHealthContributorAutoConfiguration.class,
                    DataRedisHealthContributorAutoConfiguration.class,
                    HealthContributorAutoConfiguration.class,
                    HealthContributorRegistryAutoConfiguration.class,
                    HealthEndpointAutoConfiguration.class))
            .withPropertyValues(
                    "spring.data.redis.host=127.0.0.1",
                    "spring.data.redis.port=1",
                    "spring.data.redis.connect-timeout=200ms",
                    "spring.data.redis.timeout=200ms");

    private final WebApplicationContextRunner blockingHealth = new WebApplicationContextRunner()
            .withUserConfiguration(AutoConfigPackages.class)
            .withConfiguration(AutoConfigurations.of(
                    DataRedisAutoConfiguration.class,
                    DataRedisRepositoriesAutoConfiguration.class,
                    DataRedisHealthContributorAutoConfiguration.class,
                    HealthContributorAutoConfiguration.class,
                    HealthContributorRegistryAutoConfiguration.class,
                    HealthEndpointAutoConfiguration.class))
            .withPropertyValues(
                    "spring.data.redis.host=127.0.0.1",
                    "spring.data.redis.port=1",
                    "spring.data.redis.connect-timeout=200ms",
                    "spring.data.redis.timeout=200ms");

    private final WebApplicationContextRunner distributedReactive = reactiveHealth
            .withPropertyValues("contexa.infrastructure.mode=distributed")
            .withUserConfiguration(HostRedisHealthConfiguration.class);

    private final WebApplicationContextRunner distributedBlocking = blockingHealth
            .withPropertyValues("contexa.infrastructure.mode=distributed")
            .withUserConfiguration(HostRedisHealthConfiguration.class);

    /** Control: without Contexa's exclusion, Boot registers a reactive redis health indicator that fails /actuator/health. */
    @Test
    void aRedisServerInTheSettingsBecomesAReactiveHealthOfItsOwnInSpringBoot() {
        reactiveHealth.run(context -> {
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(context.getBean(HealthEndpoint.class).health().getStatus()).isEqualTo(Status.DOWN);
        });
    }

    /** Control: when only blocking Redis health auto-configuration is present, Boot registers a blocking indicator. */
    @Test
    void aRedisServerInTheSettingsBecomesABlockingHealthOfItsOwnWithoutReactiveAutoConfig() {
        blockingHealth.run(context -> {
            assertThat(blockingRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisHealthIndicator.class);
            assertThat(context.getBean(HealthEndpoint.class).health().getStatus()).isEqualTo(Status.DOWN);
        });
    }

    @Test
    void aRedisServerOnlyContexaUsesDoesNotFailHostHealthWhenReactiveIndicatorIsRegistered(CapturedOutput output) {
        distributedReactive.withUserConfiguration(ContexaRedisConsumers.class).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(reactiveRegistry(context).getContributor("redis")).isNull();
            assertThat(blockingRegistry(context).getContributor("redis")).isNull();
            assertThat(blockingRegistry(context).getContributor("ping")).isNotNull();
            assertThat(context.getBean(HealthEndpoint.class).health().getStatus()).isEqualTo(Status.UP);
            assertThat(context).hasSingleBean(RedisConnectionFactory.class);
            assertThat(output).containsOnlyOnce(TOLD).contains("management.health.redis.enabled=true");
        });
    }

    @Test
    void aRedisServerOnlyContexaUsesDoesNotFailHostHealthWhenBlockingIndicatorIsRegistered(CapturedOutput output) {
        distributedBlocking.withUserConfiguration(ContexaRedisConsumers.class).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(blockingRegistry(context).getContributor("redis")).isNull();
            assertThat(blockingRegistry(context).getContributor("ping")).isNotNull();
            assertThat(context.getBean(HealthEndpoint.class).health().getStatus()).isEqualTo(Status.UP);
            assertThat(output).containsOnlyOnce(TOLD).contains("management.health.redis.enabled=true");
        });
    }

    @Test
    void standaloneModeLeavesRedisHealthUntouched(CapturedOutput output) {
        reactiveHealth
                .withPropertyValues("contexa.infrastructure.mode=standalone")
                .withUserConfiguration(HostRedisHealthConfiguration.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean("contexaHostHealthWithoutContexaRedis");
                    assertThat(reactiveRegistry(context).getContributor("redis"))
                            .isInstanceOf(DataRedisReactiveHealthIndicator.class);
                    assertThat(output).doesNotContain(TOLD);
                });
    }

    @Test
    void anApplicationInjectingRedisConnectionFactoryKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withBean(HostRedisService.class).run(context -> {
            assertThat(context.getBean(HostRedisService.class).connectionFactory()).isNotNull();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationInjectingStringRedisTemplateViaFieldKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withBean(HostFieldRedisService.class).run(context -> {
            assertThat(context.getBean(HostFieldRedisService.class).template()).isNotNull();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationInjectingRedisTemplateKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withBean(HostStringRedisService.class).run(context -> {
            assertThat(context.getBean(HostStringRedisService.class).template()).isNotNull();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationInjectingReactiveStringRedisTemplateKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withBean(HostReactiveRedisService.class).run(context -> {
            assertThat(context.getBean(HostReactiveRedisService.class).template()).isNotNull();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationInjectingRedisKeyValueTemplateKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withBean(HostKeyValueRedisService.class).run(context -> {
            assertThat(context.getBean(HostKeyValueRedisService.class).template()).isNotNull();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationUsingRedisCacheManagerKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withUserConfiguration(HostRedisConfigurations.HostRedisCacheConfiguration.class).run(context -> {
            assertThat(context).hasSingleBean(RedisCacheManager.class);
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationDeclaringItsOwnCustomRedisTemplateKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withUserConfiguration(HostRedisConfigurations.HostCustomTemplateConfiguration.class).run(context -> {
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationExplicitlyEnablingRedisHealthKeepsIt(CapturedOutput output) {
        distributedReactive.withPropertyValues("management.health.redis.enabled=true").run(context -> {
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationExplicitlyDisablingRedisHealthIsNothingToDo(CapturedOutput output) {
        distributedReactive.withPropertyValues("management.health.redis.enabled=false").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(reactiveRegistry(context).getContributor("redis")).isNull();
            assertThat(blockingRegistry(context).getContributor("redis")).isNull();
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "management.endpoint.health.group.ready.include=ping,redis",
            "management.endpoint.health.group.ready.include[0]=redis",
            "management.endpoint.health.group.ready.exclude=redis",
            "management.endpoint.health.group.live.include=ping;management.endpoint.health.group.ready.include=redis"})
    void aHealthGroupThatNamesRedisKeepsItAndStarts(String settings) {
        distributedReactive.withPropertyValues(settings.split(";")).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
        });
    }

    @Test
    void aHealthGroupWithWildcardLosesContexaRedisHealthAndStillStarts() {
        distributedReactive.withPropertyValues("management.endpoint.health.group.ready.include=*").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(reactiveRegistry(context).getContributor("redis")).isNull();
        });
    }

    @Test
    void aConnectionFactoryTheApplicationDeclaresKeepsItsRedisHealth(CapturedOutput output) {
        distributedReactive.withUserConfiguration(HostRedisConfigurations.HostConnectionFactoryConfiguration.class).run(context -> {
            assertThat(context).hasSingleBean(RedisConnectionFactory.class);
            assertThat(reactiveRegistry(context).getContributor("redis"))
                    .isInstanceOf(DataRedisReactiveHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void aCustomRedisHealthIndicatorTheApplicationWroteIsUntouched(CapturedOutput output) {
        distributedReactive.withUserConfiguration(HostRedisConfigurations.HostCustomRedisHealthConfiguration.class).run(context -> {
            assertThat(blockingRegistry(context).getContributor("redis"))
                    .isNotNull()
                    .isNotInstanceOf(DataRedisHealthIndicator.class);
            assertThat(output).doesNotContain(TOLD);
        });
    }

    @Test
    void anApplicationWithoutReactorStillExcludesBlockingRedisHealthWithoutClassLoadingErrors(CapturedOutput output) {
        new WebApplicationContextRunner()
                .withClassLoader(new FilteredClassLoader(Flux.class))
                .withConfiguration(AutoConfigurations.of(
                        DataRedisAutoConfiguration.class,
                        DataRedisHealthContributorAutoConfiguration.class,
                        HealthContributorAutoConfiguration.class,
                        HealthContributorRegistryAutoConfiguration.class,
                        HealthEndpointAutoConfiguration.class))
                .withPropertyValues(
                        "contexa.infrastructure.mode=distributed",
                        "spring.data.redis.host=127.0.0.1",
                        "spring.data.redis.port=1",
                        "spring.data.redis.connect-timeout=200ms",
                        "spring.data.redis.timeout=200ms")
                .withUserConfiguration(HostRedisHealthConfiguration.class, ContexaRedisConsumers.class)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean("contexaReactiveRedisHealthSlot");
                    assertThat(blockingRegistry(context).getContributor("redis")).isNull();
                    assertThat(context.getBean(HealthEndpoint.class).health().getStatus()).isEqualTo(Status.UP);
                    assertThat(output).containsOnlyOnce(TOLD);
                });
    }

    @Test
    void anApplicationWithoutHealthOrRedisClassesStartsCleanly() {
        WebApplicationContextRunner bare = new WebApplicationContextRunner()
                .withPropertyValues("contexa.infrastructure.mode=distributed")
                .withUserConfiguration(HostRedisHealthConfiguration.class);
        bare.withClassLoader(new FilteredClassLoader(HealthContributorRegistry.class)).run(context ->
                assertThat(context).hasNotFailed().doesNotHaveBean("contexaHostHealthWithoutContexaRedis"));
        bare.withClassLoader(new FilteredClassLoader(RedisConnectionFactory.class)).run(context ->
                assertThat(context).hasNotFailed().doesNotHaveBean("contexaHostHealthWithoutContexaRedis"));
        assertThatCode(() -> new HostHealthWithoutContexaRedis(List.of(), new DefaultListableBeanFactory(), new MockEnvironment())
                .afterSingletonsInstantiated()).doesNotThrowAnyException();
    }

    @Test
    void onlyContexasAndSpringBootsOwnBeansAreNotTheApplication() {
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(DataRedisHealthIndicator.class)).isFalse();
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(ContexaTemplateConsumer.class)).isFalse();
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(HostRedisService.class)).isTrue();
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(RedisTemplate.class)).isTrue();
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(null)).isTrue();
        Object proxied = Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[] {Runnable.class}, (p, m, a) -> null);
        assertThat(HostHealthWithoutContexaRedis.ofTheApplication(proxied.getClass())).isTrue();
    }

    @Test
    void aiSecurityConfigurationImportsHostRedisHealthConfiguration() {
        assertThat(AiSecurityConfiguration.class.getAnnotation(Import.class).value())
                .contains(HostRedisHealthConfiguration.class);
    }

    private static HealthContributorRegistry blockingRegistry(ApplicationContext context) {
        return context.getBean(HealthContributorRegistry.class);
    }

    private static ReactiveHealthContributorRegistry reactiveRegistry(ApplicationContext context) {
        return context.getBean(ReactiveHealthContributorRegistry.class);
    }

    record ContexaTemplateConsumer(StringRedisTemplate strings, RedisConnectionFactory factory) {
    }

    @Configuration(proxyBeanMethods = false)
    @AutoConfigurationPackage(basePackageClasses = HostRedisService.class)
    static class AutoConfigPackages {
    }

    @Configuration(proxyBeanMethods = false)
    static class ContexaRedisConsumers {

        @Bean(name = "contexaTestStringRedisTemplate")
        StringRedisTemplate contexaStringRedisTemplate(RedisConnectionFactory factory) {
            return new StringRedisTemplate(factory);
        }

        @Bean
        ContexaTemplateConsumer contexaTemplateConsumer(StringRedisTemplate stringRedisTemplate, RedisConnectionFactory factory) {
            return new ContexaTemplateConsumer(stringRedisTemplate, factory);
        }
    }
}
