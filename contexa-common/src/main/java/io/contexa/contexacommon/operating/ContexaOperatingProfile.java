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
package io.contexa.contexacommon.operating;

import io.contexa.contexacommon.security.bridge.SecurityMode;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import org.springframework.core.env.Environment;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
/**
 * How an application runs Contexa, read once and in one place. Two settings make it, and every pair of them is a way of
 * running Contexa with all of its features.
 * <ul>
 *   <li>The mode says what Contexa's security configuration does to the application. SANDBOX keeps Contexa apart from an
 *   existing application: none of Contexa's settings (CSRF, CORS, headers, the decision for URLs no policy names) apply to
 *   the application's own requests; of Contexa's URL policies only the refusals of those an operator names for its paths
 *   reach them, behind the application's chain. FULL makes Contexa the application's main security configuration.</li>
 *   <li>The ownership says how Contexa settles with components the application brings itself, such as its own
 *   UserDetailsService or JwtDecoder. HOST_OWNED leaves every such component to the application and keeps Contexa's own
 *   for Contexa; CONTEXA_OWNED lets Contexa's serve the application too. It never turns a feature of Contexa off.</li>
 * </ul>
 * An application that sets no ownership gets the one that goes with its mode: HOST_OWNED with SANDBOX, CONTEXA_OWNED with FULL.
 *
 * @param mode                       the way of running Contexa
 * @param ownership                  how Contexa settles with the application's own components
 * @param contexaOwnsApplicationData whether Contexa's database is the application's database as well
 * @param declaredDatabaseUnused     whether the application names a database of its own and Contexa's serves instead
 */
public record ContexaOperatingProfile(SecurityMode mode, SecurityOwnershipMode ownership, boolean contexaOwnsApplicationData,
                                      boolean declaredDatabaseUnused) {

    public static final String PROP_MODE = "contexa.ai.security.mode";
    public static final String PROP_OWNERSHIP = "contexa.bridge.ownership";
    public static final String PROP_APPLICATION_DATA = "contexa.datasource.isolation.contexa-owned-application";
    private static final String PROP_WEB_APPLICATION_TYPE = "spring.main.web-application-type";
    private static final String PROP_INFRASTRUCTURE_MODE = "contexa.infrastructure.mode";
    /** The system property Spring sets for as long as it processes an application ahead of time. */
    private static final String AOT_PROCESSING = "spring.aot.processing";
    private static final String HTTP_SECURITY = "org.springframework.security.config.annotation.web.builders.HttpSecurity";
    private static final String SERVLET_FILTER = "jakarta.servlet.Filter";
    private static final int SUPPORTED_SPRING_BOOT_MAJOR = 4;
    private static final String SUPPORTED_SPRING_BOOT_LINE = SUPPORTED_SPRING_BOOT_MAJOR + ".x";
    private static final Pattern SPRING_BOOT_MAJOR = Pattern.compile("^(\\d+)\\.\\d+");
    private static final String REDISSON_LIBRARY = "org.redisson:redisson";
    /** The library brings a JCache provider, and Spring Boot gives it the cache of an application that goes through JCache. */
    private static final String REDISSON_JCACHE_NOTE = " " + REDISSON_LIBRARY + " brings a JCache provider: an application"
            + " whose cache goes through JCache then does not start, so it sets its cache, for example spring.cache.type=caffeine,"
            + " or names its own JCache provider with spring.cache.jcache.provider.";
    private static final Map<String, String> DISTRIBUTED_LIBRARIES = distributedLibraries();

    private static Map<String, String> distributedLibraries() {
        Map<String, String> libraries = new LinkedHashMap<>();
        libraries.put("org.springframework.data.redis.core.RedisTemplate", "spring-boot-starter-data-redis");
        libraries.put("org.redisson.api.RedissonClient", REDISSON_LIBRARY);
        libraries.put("org.springframework.statemachine.data.redis.RedisStateMachineRepository", "spring-statemachine-data-redis");
        return libraries;
    }

    /** The profile of a running application: the mode as the annotation published it. */
    public static ContexaOperatingProfile resolve(Environment environment) {
        return of(read(environment, PROP_MODE, SecurityMode.class), environment);
    }

    /**
     * The profile of an application that declares this mode. The mode and the ownership are separate settings: one that is
     * not set takes the default that goes with the other.
     */
    public static ContexaOperatingProfile of(@Nullable SecurityMode declaredMode, Environment environment) {
        SecurityOwnershipMode declaredOwnership = read(environment, PROP_OWNERSHIP, SecurityOwnershipMode.class);
        SecurityOwnershipMode ownership = declaredOwnership != null ? declaredOwnership : ownershipOf(declaredMode);
        SecurityMode mode = declaredMode != null ? declaredMode : modeOf(ownership);
        boolean applicationData = applicationData(mode, environment);
        return new ContexaOperatingProfile(mode, ownership, applicationData, applicationData && !sameDatabaseOrNone(environment));
    }

    /**
     * @EnableAISecurity is the application's decision to apply security, and Spring Security is what applies it. The starter
     * does not bring it, so that adding the dependency alone changes nothing in an application.
     */
    public static void refuseWithoutSpringSecurity(ClassLoader classLoader) {
        if (!ClassUtils.isPresent(HTTP_SECURITY, classLoader)) {
            throw new ContexaOperatingProfileException(
                    "@EnableAISecurity applies security through Spring Security, and it is not on the class path.",
                    "Add org.springframework.boot:spring-boot-starter-security to this application.");
        }
    }

    /**
     * Contexa runs on every Spring Boot 4 line: the application's Spring Boot dependency management decides the Spring
     * Framework, Spring Security and Spring Data versions, and Contexa uses only what every 4.x line has. Spring Boot 3 has
     * other Spring Framework and Spring Security generations, and Spring Boot 5 is a new generation Contexa has not been built
     * for; either is refused here, before anything of Contexa is configured, with the reason and what to do. The generation
     * is read from the first number of the version. A version that is not known, or whose first number cannot be read,
     * passes, so that packaging which hides the version does not stop the start.
     */
    public static void refuseUnsupportedSpringBoot(@Nullable String version) {
        if (version == null) {
            return;
        }
        Matcher generation = SPRING_BOOT_MAJOR.matcher(version.trim());
        if (!generation.find()) {
            return;
        }
        int major;
        try {
            major = Integer.parseInt(generation.group(1));
        } catch (NumberFormatException tooLarge) {
            return;
        }
        if (major == SUPPORTED_SPRING_BOOT_MAJOR) {
            return;
        }
        if (major < SUPPORTED_SPRING_BOOT_MAJOR) {
            throw new ContexaOperatingProfileException(
                    "Contexa runs on Spring Boot " + SUPPORTED_SPRING_BOOT_LINE + ", and this application runs on Spring Boot "
                            + version + ".",
                    "Upgrade this application to Spring Boot " + SUPPORTED_SPRING_BOOT_LINE + ", or remove @EnableAISecurity.");
        }
        throw new ContexaOperatingProfileException(
                "Contexa runs on Spring Boot " + SUPPORTED_SPRING_BOOT_LINE + "; Spring Boot " + version + " is not supported yet.",
                "Run this application on Spring Boot " + SUPPORTED_SPRING_BOOT_LINE + ", or remove @EnableAISecurity.");
    }

    /**
     * Contexa's enforcement is a chain of servlet filters. An application that leaves out spring-boot-starter-web has no
     * servlet API, and its start ended on a class that was not found, which names neither Contexa nor what to do.
     */
    public static void refuseWithoutServletApi(ClassLoader classLoader) {
        if (!ClassUtils.isPresent(SERVLET_FILTER, classLoader)) {
            throw new ContexaOperatingProfileException(
                    "Contexa runs on a servlet stack, and the servlet API (" + SERVLET_FILTER + ") is not on the class path.",
                    "Add org.springframework.boot:spring-boot-starter-web to this application, or remove @EnableAISecurity.");
        }
    }

    /**
     * Contexa's beans are not ones Spring can write as code, so a build that processes the application ahead of time ended
     * on one of them, which names neither Contexa nor what to do. Nothing analyses a failure there and only the reason is
     * shown, so it carries what to do as well.
     */
    public static void refuseAotProcessing() {
        if (Boolean.getBoolean(AOT_PROCESSING)) {
            throw new ContexaOperatingProfileException(
                    "Contexa does not support Spring AOT processing or native images, and this build runs AOT processing"
                            + " on an application with @EnableAISecurity: build it without AOT processing, or remove"
                            + " @EnableAISecurity.",
                    "Build this application without AOT processing and without a native image, or remove @EnableAISecurity.");
        }
    }

    /** Contexa's enforcement is a chain of servlet filters: on a reactive server nothing would be enforced, and nothing would say so. */
    public static void refuseReactive(Environment environment) {
        if ("reactive".equalsIgnoreCase(environment.getProperty(PROP_WEB_APPLICATION_TYPE))) {
            throw new ContexaOperatingProfileException(
                    "Contexa runs on a servlet stack, and spring.main.web-application-type is reactive.",
                    "Run this application on the servlet stack, or remove @EnableAISecurity.");
        }
    }

    /**
     * The distributed mode keeps its state in Redis, through libraries the application declares. Without one of them the
     * start ended on a missing bean of Contexa's, which says nothing about what to do.
     */
    public static void refuseDistributedWithoutRedis(Environment environment, ClassLoader classLoader) {
        if (!"distributed".equalsIgnoreCase(environment.getProperty(PROP_INFRASTRUCTURE_MODE))) {
            return;
        }
        List<String> missing = DISTRIBUTED_LIBRARIES.entrySet().stream()
                .filter(library -> !ClassUtils.isPresent(library.getKey(), classLoader))
                .map(Map.Entry::getValue)
                .toList();
        if (!missing.isEmpty()) {
            throw new ContexaOperatingProfileException(
                    PROP_INFRASTRUCTURE_MODE + " is distributed, and the Redis client is not on the class path: " + missing + ".",
                    "Add " + String.join(", ", missing) + " to this application, or set " + PROP_INFRASTRUCTURE_MODE + "=standalone."
                            + (missing.contains(REDISSON_LIBRARY) ? REDISSON_JCACHE_NOTE : ""));
        }
    }

    /** The mode an operator set, which outranks what the code declares, as with any Spring setting. */
    @Nullable
    public static SecurityMode modeSet(Environment environment, @Nullable SecurityMode declaredInCode) {
        SecurityMode set = read(environment, PROP_MODE, SecurityMode.class);
        return set != null ? set : declaredInCode;
    }

    /** Whether this application declares the ownership at all; an application with Contexa dormant does not. */
    public static boolean ownershipUndeclared(Environment environment) {
        return !StringUtils.hasText(environment.getProperty(PROP_OWNERSHIP));
    }

    private static SecurityOwnershipMode ownershipOf(@Nullable SecurityMode mode) {
        return mode == SecurityMode.FULL ? SecurityOwnershipMode.CONTEXA_OWNED : SecurityOwnershipMode.HOST_OWNED;
    }

    private static SecurityMode modeOf(SecurityOwnershipMode ownership) {
        return ownership == SecurityOwnershipMode.CONTEXA_OWNED ? SecurityMode.FULL : SecurityMode.SANDBOX;
    }

    /**
     * What the application declares always stands: an application without a database of its own may say so in any mode. Left
     * alone, an application that Contexa runs in FULL mode uses Contexa's database unless it has one of its own, which is
     * never replaced behind its back. An application kept apart in SANDBOX mode keeps its data to itself.
     */
    private static boolean applicationData(SecurityMode mode, Environment environment) {
        String declared = environment.getProperty(PROP_APPLICATION_DATA);
        if (StringUtils.hasText(declared)) {
            return Boolean.parseBoolean(declared.trim());
        }
        if (mode != SecurityMode.FULL) {
            return false;
        }
        return sameDatabaseOrNone(environment);
    }

    private static boolean sameDatabaseOrNone(Environment environment) {
        String application = environment.getProperty("spring.datasource.url");
        return !StringUtils.hasText(application) || application.trim().equals(trimmed(environment.getProperty("contexa.datasource.url")));
    }

    private static String trimmed(@Nullable String value) {
        return value == null ? "" : value.trim();
    }

    /** Read as Spring binds an enum, so no spelling that binds means something else here. */
    @Nullable
    private static <E extends Enum<E>> E read(Environment environment, String name, Class<E> type) {
        String value = environment.getProperty(name);
        if (!StringUtils.hasText(value)) {
            return null;
        }
        String wanted = lettersOf(value);
        for (E constant : type.getEnumConstants()) {
            if (lettersOf(constant.name()).equals(wanted)) {
                return constant;
            }
        }
        String choices = Arrays.stream(type.getEnumConstants()).map(Enum::name).collect(Collectors.joining(", "));
        throw new ContexaOperatingProfileException(name + "=" + value.trim() + " is none of " + choices + ".", "Use one of: " + choices + ".");
    }

    private static String lettersOf(String value) {
        return value.replaceAll("[^A-Za-z0-9]", "").toLowerCase(Locale.ROOT);
    }
}
