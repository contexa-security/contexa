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

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.AnnotatedBeanDefinition;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.boot.health.registry.HealthContributorRegistry;
import org.springframework.core.env.Environment;
import org.springframework.core.type.MethodMetadata;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisOperations;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;

import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

/**
 * In distributed mode Contexa requires Redis, and adding {@code spring-boot-starter-data-redis} makes Spring Boot register
 * a {@code redis} health indicator (reactive when Project Reactor is on the class path, blocking otherwise). In an application
 * that does not use Redis itself, an outage of Contexa's Redis would fail {@code /actuator/health} and cause platforms to
 * restart a working host application. That health indicator is left out again; where the application uses Redis itself
 * (connection factory, template, cache, session, or repository), names the health in its settings, or defines its own Redis
 * connection or health indicator, nothing is touched.
 */
@Slf4j
final class HostHealthWithoutContexaRedis implements SmartInitializingSingleton {

    static final String REDIS_HEALTH = "redis";

    private static final String REDIS_HEALTH_SETTING = "management.health.redis.enabled";
    private static final String HEALTH_GROUPS = "management.endpoint.health.group";
    private static final String REDIS_HEALTH_BEAN = "redisHealthContributor";
    private static final String REDIS_OF_SPRING_BOOT = "org.springframework.boot.data.redis.autoconfigure.";
    private static final String REDIS_HEALTH_OF_SPRING_BOOT =
            "org.springframework.boot.data.redis.autoconfigure.health.";
    private static final String CONTEXA = "io.contexa.";
    private static final String SPRING_BOOT = "org.springframework.boot.";

    private static final Set<String> SPRING_DATA_REDIS_AUTO_INFRA_BEAN_NAMES = Set.of(
            "redisKeyValueAdapter",
            "redisKeyValueTemplate",
            "redisReferenceResolver",
            "redisConverter",
            "redisMappingContext",
            "redisCustomConversions");

    private static final Set<String> SPRING_DATA_REDIS_AUTO_INFRA_TYPES = Set.of(
            "org.springframework.data.redis.core.RedisKeyValueAdapter",
            "org.springframework.data.redis.core.RedisKeyValueTemplate",
            "org.springframework.data.redis.core.convert.ReferenceResolverImpl",
            "org.springframework.data.redis.core.convert.MappingRedisConverter",
            "org.springframework.data.redis.core.mapping.RedisMappingContext",
            "org.springframework.data.redis.core.convert.RedisCustomConversions");

    private static final List<String> HOST_REDIS_FEATURE_TYPES = List.of(
            "org.springframework.data.redis.cache.RedisCacheManager",
            "org.springframework.session.data.redis.RedisSessionRepository",
            "org.springframework.session.data.redis.RedisIndexedSessionRepository",
            "org.springframework.session.data.redis.ReactiveRedisSessionRepository");

    private final List<HealthSlot> slots;
    private final ConfigurableListableBeanFactory beans;
    private final Environment environment;

    HostHealthWithoutContexaRedis(List<HealthSlot> slots, ConfigurableListableBeanFactory beans, Environment environment) {
        this.slots = slots == null ? List.of() : List.copyOf(slots);
        this.beans = beans;
        this.environment = environment;
    }

    @Override
    public void afterSingletonsInstantiated() {
        if (slots.isEmpty() || environment.containsProperty(REDIS_HEALTH_SETTING)) {
            return;
        }
        String factory = theOneFactorySpringBootOrContexaMade();
        if (factory == null) {
            return;
        }
        HealthSlot matchingSlot = springBootAddedTheRedisHealth();
        if (matchingSlot == null || theApplicationUsesRedis(factory) || aHealthGroupNamesRedis()) {
            return;
        }
        matchingSlot.unregister();
        log.info("[Contexa] The 'redis' health is left out of this application's health: only Contexa uses the Redis server "
                + "the settings name, so an outage of Contexa's Redis does not fail this application's health probe. Set "
                + "management.health.redis.enabled=true to keep it.");
    }

    @Nullable
    private String theOneFactorySpringBootOrContexaMade() {
        String[] factories = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(
                beans, RedisConnectionFactory.class, true, false);
        if (factories.length != 1) {
            return null;
        }
        String factory = factories[0];
        if (!declaredBy(factory, REDIS_OF_SPRING_BOOT) && !declaredBy(factory, CONTEXA)) {
            return null;
        }
        if (anotherReactiveFactoryExists(factory)) {
            return null;
        }
        return factory;
    }

    private boolean anotherReactiveFactoryExists(String primaryFactory) {
        ClassLoader classLoader = beans.getBeanClassLoader();
        if (!ClassUtils.isPresent("reactor.core.publisher.Flux", classLoader)
                || !ClassUtils.isPresent("org.springframework.data.redis.connection.ReactiveRedisConnectionFactory", classLoader)) {
            return false;
        }
        try {
            Class<?> reactiveType = ClassUtils.forName(
                    "org.springframework.data.redis.connection.ReactiveRedisConnectionFactory", classLoader);
            String[] reactiveFactories = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(
                    beans, reactiveType, true, false);
            return Arrays.stream(reactiveFactories).anyMatch(name -> !primaryFactory.equals(name));
        } catch (ClassNotFoundException | LinkageError ignored) {
            return false;
        }
    }

    /** One indicator Spring Boot made, and the very one registered under {@code redis}: never touch an application's own. */
    @Nullable
    private HealthSlot springBootAddedTheRedisHealth() {
        if (!declaredBy(REDIS_HEALTH_BEAN, REDIS_HEALTH_OF_SPRING_BOOT)) {
            return null;
        }
        Object made = beans.getSingleton(REDIS_HEALTH_BEAN);
        if (made == null) {
            return null;
        }
        for (HealthSlot slot : slots) {
            if (slot.matches(made)) {
                return slot;
            }
        }
        return null;
    }

    /**
     * Walks the dependency graph from the connection factory across Spring Boot's and Contexa's Redis templates/adapters.
     * Any bean of the application (or of an unknown type) that depends on them, or any Spring Cache / Spring Session Redis
     * bean, marks Redis as used by the host application.
     */
    private boolean theApplicationUsesRedis(String factory) {
        if (hasHostRedisFeatureBean()) {
            return true;
        }
        ArrayDeque<String> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();
        queue.add(factory);
        visited.add(factory);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            for (String dependent : beans.getDependentBeans(current)) {
                if (!visited.add(dependent)) {
                    continue;
                }
                if (isSpringBootRedisHealthBean(dependent)) {
                    continue;
                }
                Class<?> type = typeOf(dependent);
                if (isAutoRedisInfraToTraverse(dependent, type)) {
                    queue.add(dependent);
                } else if (isContexaOrSpringBootBean(dependent, type)) {
                    continue;
                } else {
                    return true;
                }
            }
        }
        return false;
    }

    private boolean hasHostRedisFeatureBean() {
        ClassLoader classLoader = beans.getBeanClassLoader();
        for (String featureTypeName : HOST_REDIS_FEATURE_TYPES) {
            if (!ClassUtils.isPresent(featureTypeName, classLoader)) {
                continue;
            }
            try {
                Class<?> featureType = ClassUtils.forName(featureTypeName, classLoader);
                String[] names = BeanFactoryUtils.beanNamesForTypeIncludingAncestors(beans, featureType, true, false);
                for (String name : names) {
                    if (!declaredBy(name, CONTEXA)) {
                        return true;
                    }
                }
            } catch (ClassNotFoundException | LinkageError ignored) {
                // Feature library not usable on this classpath.
            }
        }
        return false;
    }

    private boolean isSpringBootRedisHealthBean(String beanName) {
        return REDIS_HEALTH_BEAN.equals(beanName) && declaredBy(beanName, REDIS_HEALTH_OF_SPRING_BOOT);
    }

    private boolean isAutoRedisInfraToTraverse(String beanName, @Nullable Class<?> type) {
        if (declaredBy(beanName, REDIS_OF_SPRING_BOOT)) {
            return true;
        }
        if (declaredBy(beanName, CONTEXA) && isRedisTemplateOrFactoryType(type)) {
            return true;
        }
        return isSpringDataAutoRegisteredInfra(beanName, type);
    }

    private boolean isSpringDataAutoRegisteredInfra(String beanName, @Nullable Class<?> type) {
        if (type == null || !SPRING_DATA_REDIS_AUTO_INFRA_TYPES.contains(type.getName())) {
            return false;
        }
        if (!beans.containsBeanDefinition(beanName)) {
            return false;
        }
        BeanDefinition definition = beans.getBeanDefinition(beanName);
        if (definition instanceof AnnotatedBeanDefinition annotated && annotated.getFactoryMethodMetadata() != null) {
            String declaring = annotated.getFactoryMethodMetadata().getDeclaringClassName();
            return declaring.startsWith(SPRING_BOOT) || declaring.startsWith(CONTEXA);
        }
        // DataRedisRepositoriesRegistrar registers these infrastructure beans directly as programmatic definitions.
        return definition.getRole() == BeanDefinition.ROLE_INFRASTRUCTURE
                || SPRING_DATA_REDIS_AUTO_INFRA_BEAN_NAMES.contains(beanName);
    }

    private boolean isContexaOrSpringBootBean(String beanName, @Nullable Class<?> type) {
        if (declaredBy(beanName, CONTEXA)) {
            return true;
        }
        return !ofTheApplication(type);
    }

    private static boolean isRedisTemplateOrFactoryType(@Nullable Class<?> type) {
        if (type == null) {
            return false;
        }
        if (RedisConnectionFactory.class.isAssignableFrom(type) || RedisOperations.class.isAssignableFrom(type)) {
            return true;
        }
        String name = type.getName();
        return name.startsWith("org.springframework.data.redis.core.Reactive")
                || name.startsWith("org.springframework.data.redis.connection.Reactive");
    }

    @Nullable
    private Class<?> typeOf(String bean) {
        try {
            return beans.getType(bean);
        } catch (RuntimeException unknown) {
            return null;
        }
    }

    /** A group that names the health needs it there: Spring Boot refuses to start on a group member it cannot find. */
    private boolean aHealthGroupNamesRedis() {
        Map<String, GroupMembers> groups;
        try {
            groups = Binder.get(environment).bind(HEALTH_GROUPS, Bindable.mapOf(String.class, GroupMembers.class))
                    .orElse(Map.of());
        } catch (RuntimeException unreadable) {
            return true;
        }
        return groups.values().stream()
                .flatMap(group -> Stream.concat(group.getInclude().stream(), group.getExclude().stream()))
                .anyMatch(HostHealthWithoutContexaRedis::isTheRedisHealth);
    }

    private static boolean isTheRedisHealth(@Nullable String member) {
        if (member == null) {
            return false;
        }
        String name = member.trim().toLowerCase(Locale.ROOT);
        return name.equals(REDIS_HEALTH) || name.startsWith(REDIS_HEALTH + "/");
    }

    private boolean declaredBy(String bean, String source) {
        if (!beans.containsBeanDefinition(bean) || !(beans.getBeanDefinition(bean) instanceof AnnotatedBeanDefinition annotated)) {
            return false;
        }
        MethodMetadata factoryMethod = annotated.getFactoryMethodMetadata();
        return factoryMethod != null && factoryMethod.getDeclaringClassName().startsWith(source);
    }

    /** Whether a bean of this type is the application's: anything that is neither Contexa's nor Spring Boot's own. */
    static boolean ofTheApplication(@Nullable Class<?> type) {
        if (type == null) {
            return true;
        }
        String name = type.getName();
        return !name.startsWith(CONTEXA) && !name.startsWith(SPRING_BOOT);
    }

    /** Abstraction over blocking and reactive health contributor registries so Project Reactor stays strictly optional. */
    interface HealthSlot {

        boolean matches(Object contributorBean);

        void unregister();
    }

    static HealthSlot blockingSlot(@Nullable HealthContributorRegistry registry) {
        return new HealthSlot() {
            @Override
            public boolean matches(Object contributorBean) {
                return registry != null
                        && contributorBean instanceof HealthIndicator
                        && contributorBean == registry.getContributor(REDIS_HEALTH);
            }

            @Override
            public void unregister() {
                if (registry != null) {
                    registry.unregisterContributor(REDIS_HEALTH);
                }
            }
        };
    }

    /** The members a health group of the settings names. */
    static final class GroupMembers {

        private Set<String> include = new LinkedHashSet<>();
        private Set<String> exclude = new LinkedHashSet<>();

        public Set<String> getInclude() {
            return include;
        }

        public void setInclude(@Nullable Set<String> include) {
            this.include = include == null ? new LinkedHashSet<>() : include;
        }

        public Set<String> getExclude() {
            return exclude;
        }

        public void setExclude(@Nullable Set<String> exclude) {
            this.exclude = exclude == null ? new LinkedHashSet<>() : exclude;
        }
    }
}
