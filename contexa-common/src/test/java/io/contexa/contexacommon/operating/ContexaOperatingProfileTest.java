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
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.asm.ClassWriter;
import org.springframework.asm.Opcodes;
import org.springframework.context.aot.AbstractAotProcessor;
import org.springframework.mock.env.MockEnvironment;

import static io.contexa.contexacommon.operating.ContexaOperatingProfile.PROP_APPLICATION_DATA;
import static io.contexa.contexacommon.operating.ContexaOperatingProfile.PROP_MODE;
import static io.contexa.contexacommon.operating.ContexaOperatingProfile.PROP_OWNERSHIP;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ContexaOperatingProfileTest {

    private static MockEnvironment environment() {
        return new MockEnvironment();
    }

    @Test
    @DisplayName("SANDBOX means the application keeps the sign-in")
    void sandboxMeansTheApplicationKeepsTheSignIn() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment());

        assertThat(profile.mode()).isEqualTo(SecurityMode.SANDBOX);
        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.HOST_OWNED);
    }

    @Test
    @DisplayName("FULL means Contexa owns the sign-in")
    void fullMeansContexaOwnsTheSignIn() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.FULL, environment());

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
    }

    @ParameterizedTest
    @DisplayName("Every spelling Spring accepts means the same ownership")
    @ValueSource(strings = {"CONTEXA_OWNED", "contexa_owned", "contexa-owned", "contexaOwned", "Contexa-Owned", " CONTEXA_OWNED "})
    void everySpellingSpringAcceptsMeansTheSameOwnership(String spelling) {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.FULL, environment().withProperty(PROP_OWNERSHIP, spelling));

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
    }

    @Test
    @DisplayName("A value that is no ownership is refused and the answer names the choices")
    void aValueThatIsNoOwnershipIsRefusedAndTheAnswerNamesTheChoices() {
        assertThatThrownBy(() -> ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment().withProperty(PROP_OWNERSHIP, "NOBODY")))
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("contexa.bridge.ownership=NOBODY")
                .hasMessageContaining("HOST_OWNED")
                .hasMessageContaining("CONTEXA_OWNED");
    }

    /** Whether Contexa's database serves the application follows the mode, not the ownership. */
    @Test
    @DisplayName("A FULL application without a database of its own uses Contexa's database even with HOST_OWNED")
    void aFullApplicationThatKeepsItsComponentsStillUsesContexasDatabaseWithoutOneOfItsOwn() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.FULL, environment().withProperty(PROP_OWNERSHIP, "HOST_OWNED"));

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.HOST_OWNED);
        assertThat(profile.contexaOwnsApplicationData()).isTrue();
    }

    /** An application kept apart in SANDBOX mode keeps its data to itself, whatever the ownership. */
    @Test
    @DisplayName("A SANDBOX application does not hand its data to Contexa even with CONTEXA_OWNED")
    void aSandboxApplicationThatLetsContexasComponentsServeItKeepsItsData() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment().withProperty(PROP_OWNERSHIP, "contexa-owned"));

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
        assertThat(profile.contexaOwnsApplicationData()).isFalse();
    }

    @Test
    @DisplayName("An ownership that repeats the mode is fine")
    void anOwnershipThatRepeatsTheModeIsFine() {
        assertThat(ContexaOperatingProfile.of(SecurityMode.FULL, environment().withProperty(PROP_OWNERSHIP, "CONTEXA_OWNED")).ownership())
                .isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
        assertThat(ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment().withProperty(PROP_OWNERSHIP, "HOST_OWNED")).ownership())
                .isEqualTo(SecurityOwnershipMode.HOST_OWNED);
    }

    @Test
    @DisplayName("Without a declared mode, the ownership stands alone")
    void withoutADeclaredModeTheOwnershipStandsAlone() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.resolve(environment().withProperty(PROP_OWNERSHIP, "CONTEXA_OWNED"));

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
        assertThat(profile.mode()).isEqualTo(SecurityMode.FULL);
    }

    @Test
    @DisplayName("Resolve reads the mode the annotation published")
    void resolveReadsTheModeTheAnnotationPublished() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.resolve(environment().withProperty(PROP_MODE, "FULL"));

        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED);
    }

    @Test
    @DisplayName("Nothing declared is the default of an existing application")
    void nothingDeclaredIsTheDefaultOfAnExistingApplication() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.resolve(environment());

        assertThat(profile.mode()).isEqualTo(SecurityMode.SANDBOX);
        assertThat(profile.ownership()).isEqualTo(SecurityOwnershipMode.HOST_OWNED);
    }

    @Test
    @DisplayName("A mode that does not exist is refused")
    void aModeThatDoesNotExistIsRefused() {
        assertThatThrownBy(() -> ContexaOperatingProfile.resolve(environment().withProperty(PROP_MODE, "PARTIAL")))
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("contexa.ai.security.mode=PARTIAL");
    }

    @Test
    @DisplayName("An existing application does not hand its data to Contexa")
    void anExistingApplicationDoesNotHandItsDataToContexa() {
        assertThat(ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment()).contexaOwnsApplicationData()).isFalse();
    }

    @Test
    @DisplayName("A new application without a database of its own uses Contexa's")
    void aNewApplicationWithoutADatabaseOfItsOwnUsesContexas() {
        assertThat(ContexaOperatingProfile.of(SecurityMode.FULL, environment()).contexaOwnsApplicationData()).isTrue();
    }

    @Test
    @DisplayName("A FULL application with its own database keeps it")
    void aFullApplicationWithItsOwnDatabaseKeepsIt() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.FULL, environment()
                .withProperty("spring.datasource.url", "jdbc:postgresql://db/application")
                .withProperty("contexa.datasource.url", "jdbc:postgresql://db/contexa"));

        assertThat(profile.contexaOwnsApplicationData()).isFalse();
    }

    @Test
    @DisplayName("A FULL application pointed at Contexa's own database loses nothing")
    void aFullApplicationPointedAtContexasOwnDatabaseLosesNothing() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.FULL, environment()
                .withProperty("spring.datasource.url", " jdbc:postgresql://db/contexa ")
                .withProperty("contexa.datasource.url", "jdbc:postgresql://db/contexa"));

        assertThat(profile.contexaOwnsApplicationData()).isTrue();
    }

    @Test
    @DisplayName("A declared database that is not used is no secret")
    void aDeclaredDatabaseThatIsNotUsedIsNoSecret() {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment()
                .withProperty(PROP_APPLICATION_DATA, "true")
                .withProperty("spring.datasource.url", "jdbc:h2:mem:application")
                .withProperty("contexa.datasource.url", "jdbc:postgresql://db/contexa"));

        assertThat(profile.contexaOwnsApplicationData()).isTrue();
        assertThat(profile.declaredDatabaseUnused()).isTrue();
    }

    @Test
    @DisplayName("Without a database of its own, nothing goes unused")
    void withoutADatabaseOfItsOwnNothingGoesUnused() {
        assertThat(ContexaOperatingProfile.of(SecurityMode.FULL, environment()).declaredDatabaseUnused()).isFalse();
    }

    @Test
    @DisplayName("What the application declares about its data always stands")
    void whatTheApplicationDeclaresAboutItsDataAlwaysStands() {
        assertThat(ContexaOperatingProfile.of(SecurityMode.SANDBOX, environment().withProperty(PROP_APPLICATION_DATA, "true")).contexaOwnsApplicationData()).isTrue();
        assertThat(ContexaOperatingProfile.of(SecurityMode.FULL, environment().withProperty(PROP_APPLICATION_DATA, "false")).contexaOwnsApplicationData()).isFalse();
    }

    @Test
    @DisplayName("The distributed mode without the Redis client says what to do")
    void theDistributedModeWithoutTheRedisClientSaysWhatToDo() {
        MockEnvironment environment = new MockEnvironment().withProperty("contexa.infrastructure.mode", "distributed");
        ClassLoader withoutRedis = new ClassLoader(null) {
        };

        assertThatThrownBy(() -> ContexaOperatingProfile.refuseDistributedWithoutRedis(environment, withoutRedis))
                .isInstanceOfSatisfying(ContexaOperatingProfileException.class,
                        e -> assertThat(e.action()).contains("spring-boot-starter-data-redis"));
    }

    /** The library the message names brings a JCache provider, so the message says what an application with JCache sets. */
    @Test
    @DisplayName("The advice to add Redisson says what it does to an application's JCache")
    void theAdviceToAddRedissonSaysWhatItDoesToAnApplicationsJCache() {
        MockEnvironment environment = new MockEnvironment().withProperty("contexa.infrastructure.mode", "distributed");

        assertThatThrownBy(() -> ContexaOperatingProfile.refuseDistributedWithoutRedis(environment, new ClassLoader(null) {
        })).isInstanceOfSatisfying(ContexaOperatingProfileException.class,
                e -> assertThat(e.action()).contains("org.redisson:redisson").contains("JCache").contains("spring.cache.type=caffeine"));
    }

    /** A message that does not tell anyone to add Redisson has nothing to say about it. */
    @Test
    @DisplayName("An advice without Redisson does not mention the cache")
    void anAdviceWithoutRedissonDoesNotMentionTheCache() {
        MockEnvironment environment = new MockEnvironment().withProperty("contexa.infrastructure.mode", "distributed");
        ClassLoader withRedisson = new ClassLoader(null) {
            @Override
            protected Class<?> findClass(String name) throws ClassNotFoundException {
                if (!name.equals("org.redisson.api.RedissonClient")) {
                    throw new ClassNotFoundException(name);
                }
                ClassWriter writer = new ClassWriter(0);
                writer.visit(Opcodes.V17, Opcodes.ACC_PUBLIC | Opcodes.ACC_INTERFACE | Opcodes.ACC_ABSTRACT,
                        name.replace('.', '/'), null, "java/lang/Object", null);
                byte[] redissonClient = writer.toByteArray();
                return defineClass(name, redissonClient, 0, redissonClient.length);
            }
        };

        assertThatThrownBy(() -> ContexaOperatingProfile.refuseDistributedWithoutRedis(environment, withRedisson))
                .isInstanceOfSatisfying(ContexaOperatingProfileException.class,
                        e -> assertThat(e.action()).doesNotContain("spring.cache.type"));
    }

    @Test
    @DisplayName("The standalone mode needs no Redis client")
    void theStandaloneModeNeedsNoRedisClient() {
        ContexaOperatingProfile.refuseDistributedWithoutRedis(new MockEnvironment(), new ClassLoader(null) {
        });
    }

    /** The starter does not bring Spring Security, so that adding it alone changes nothing: the decision to apply security is the application's. */
    @Test
    @DisplayName("The annotation without Spring Security says what to add")
    void theAnnotationWithoutSpringSecuritySaysWhatToAdd() {
        assertThatThrownBy(() -> ContexaOperatingProfile.refuseWithoutSpringSecurity(new ClassLoader(null) {
        })).isInstanceOfSatisfying(ContexaOperatingProfileException.class,
                e -> assertThat(e.action()).contains("spring-boot-starter-security"));
    }

    /**
     * An application on a Spring Boot generation Contexa is not built for ended on a stack trace; it is told why and
     * what to do. Spring Boot 3 is told to upgrade to Spring Boot 4.
     */
    @Test
    @DisplayName("Spring Boot 3 is refused with the reason and the upgrade to make")
    void springBoot3IsRefusedWithWhatToDo() {
        assertThatThrownBy(() -> ContexaOperatingProfile.refuseUnsupportedSpringBoot("3.5.4"))
                .isInstanceOfSatisfying(ContexaOperatingProfileException.class, refused -> {
                    assertThat(refused.getMessage())
                            .isEqualTo("Contexa runs on Spring Boot 4.x, and this application runs on Spring Boot 3.5.4.");
                    assertThat(refused.action())
                            .isEqualTo("Upgrade this application to Spring Boot 4.x, or remove @EnableAISecurity.");
                });
    }

    /** Spring Boot 5 is a generation Contexa has not been built for: refused as not supported yet, with what to do. */
    @Test
    @DisplayName("Spring Boot 5 is refused as not supported yet, with what to do")
    void springBoot5IsRefusedAsNotSupportedYet() {
        assertThatThrownBy(() -> ContexaOperatingProfile.refuseUnsupportedSpringBoot("5.0.0"))
                .isInstanceOfSatisfying(ContexaOperatingProfileException.class, refused -> {
                    assertThat(refused.getMessage())
                            .isEqualTo("Contexa runs on Spring Boot 4.x; Spring Boot 5.0.0 is not supported yet.");
                    assertThat(refused.action())
                            .isEqualTo("Run this application on Spring Boot 4.x, or remove @EnableAISecurity.");
                });
    }

    /**
     * Every Spring Boot 4 line starts (every 4.x line, including the ones released after this Contexa version), and
     * so does an application whose version is not known, as it did before.
     */
    @ParameterizedTest
    @ValueSource(strings = {"4.0.0", "4.0.10", "4.1.3", "4.2.0", "4.3.0", "4.9.1", "4.10.0-SNAPSHOT"})
    @DisplayName("Every Spring Boot 4 line passes")
    void everySpringBoot4LinePasses(String version) {
        ContexaOperatingProfile.refuseUnsupportedSpringBoot(version);
    }

    @Test
    @DisplayName("An unknown Spring Boot version passes")
    void anUnknownSpringBootVersionPasses() {
        ContexaOperatingProfile.refuseUnsupportedSpringBoot(null);
    }

    /** An application that leaves out spring-boot-starter-web ended on NoClassDefFoundError: jakarta/servlet/Filter. */
    @Test
    @DisplayName("An application without the servlet API is told what to add")
    void anApplicationWithoutTheServletApiIsToldWhatToAdd() {
        assertThatThrownBy(() -> ContexaOperatingProfile.refuseWithoutServletApi(new ClassLoader(null) {
        })).isInstanceOfSatisfying(ContexaOperatingProfileException.class,
                e -> assertThat(e.action()).contains("spring-boot-starter-web"));
        ContexaOperatingProfile.refuseWithoutServletApi(getClass().getClassLoader());
    }

    /**
     * A build that runs Spring AOT processing ended on a bean of Contexa's that cannot be written as code, which
     * names neither Contexa nor what to do. Nothing analyses a failure there, so the reason carries what to do as well.
     */
    @Test
    @DisplayName("A build that runs AOT processing is told in one line what to do")
    void aBuildThatRunsAotProcessingIsToldInOneLineWhatToDo() {
        duringAotProcessing("true", () -> assertThatThrownBy(ContexaOperatingProfile::refuseAotProcessing)
                .isInstanceOfSatisfying(ContexaOperatingProfileException.class, refused -> {
                    assertThat(refused.getMessage()).isEqualTo("Contexa does not support Spring AOT processing or native"
                            + " images, and this build runs AOT processing on an application with @EnableAISecurity:"
                            + " build it without AOT processing, or remove @EnableAISecurity.");
                    assertThat(refused.getMessage()).doesNotContain("\n");
                    assertThat(refused.action()).isEqualTo("Build this application without AOT processing and without a"
                            + " native image, or remove @EnableAISecurity.");
                }));
    }

    @Test
    @DisplayName("An application that starts is not in AOT processing")
    void anApplicationThatStartsIsNotInAotProcessing() {
        duringAotProcessing(null, ContexaOperatingProfile::refuseAotProcessing);
        duringAotProcessing("false", ContexaOperatingProfile::refuseAotProcessing);
    }

    /** The property Spring sets for as long as it processes an application ahead of time, and clears after. */
    private static void duringAotProcessing(String value, Runnable build) {
        String before = System.getProperty(AbstractAotProcessor.AOT_PROCESSING);
        try {
            if (value != null) {
                System.setProperty(AbstractAotProcessor.AOT_PROCESSING, value);
            } else {
                System.clearProperty(AbstractAotProcessor.AOT_PROCESSING);
            }
            build.run();
        } finally {
            if (before != null) {
                System.setProperty(AbstractAotProcessor.AOT_PROCESSING, before);
            } else {
                System.clearProperty(AbstractAotProcessor.AOT_PROCESSING);
            }
        }
    }
}
