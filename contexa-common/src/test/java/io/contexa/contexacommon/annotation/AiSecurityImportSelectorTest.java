/* Copyright 2026 The Contexa Project */
package io.contexa.contexacommon.annotation;

import io.contexa.contexacommon.operating.ContexaOperatingProfileException;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.context.aot.AbstractAotProcessor;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.env.StandardEnvironment;

import java.util.Map;
import org.springframework.core.type.AnnotationMetadata;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AiSecurityImportSelectorTest {

    @Test
    @DisplayName("Should default to SANDBOX mode in context environment")
    void shouldDefaultToSandboxModeInContextEnvironment() {
        StandardEnvironment environment = select(DefaultSandboxApplication.class);
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE))
                .isEqualTo(SecurityMode.SANDBOX.name());
        assertThat(System.getProperty(AiSecurityImportSelector.PROP_MODE)).isNull();
    }

    /** The annotation names no object of the application any more, so nothing of one is published. */
    @Test
    @DisplayName("The annotation no longer puts the location, attributes or type hints of an application object in the Environment")
    void noHintOfAnApplicationObjectIsPublished() {
        StandardEnvironment environment = select(DefaultSandboxApplication.class);

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE))
                .as("the selector published its activation").isEqualTo(SecurityMode.SANDBOX.name());
        assertThat(environment.getProperty("contexa.ai.security.auth-object.location")).isNull();
        assertThat(environment.getProperty("contexa.ai.security.auth-object.attribute")).isNull();
        assertThat(environment.getProperty("contexa.ai.security.auth-object.type")).isNull();
    }

    /** Contexa's values were added first, so an operator's environment could not change what the code declared. */
    @Test
    @DisplayName("What an operator sets outranks what the code declares")
    void whatAnOperatorSetsOutranksWhatTheCodeDeclares() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("operator", Map.of(
                AiSecurityImportSelector.PROP_MODE, "full")));
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);

        selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class));

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP))
                .as("the ownership follows the mode the operator set").isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED.name());
    }

    /** Contexa's enforcement is servlet filters: on a reactive server nothing would be enforced and nothing would say so. */
    @Test
    @DisplayName("An application that chose the reactive stack is told instead of left unprotected")
    void anApplicationThatChoseTheReactiveStackIsToldInsteadOfLeftUnprotected() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("application",
                Map.of("spring.main.web-application-type", "reactive")));
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);

        assertThatThrownBy(() -> selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class)))
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("reactive");
    }

    /** A bean of the distributed mode subscribes to Redis at start, so that a Redis that was down stopped the application. */
    @Test
    @DisplayName("An application that keeps its sign-in starts with Contexa off when Redis is down")
    void anApplicationThatKeepsItsSignInStartsWithContexaOffWhenRedisIsDown() {
        AiSecurityImportSelector selector = new AiSecurityImportSelector(environment -> null, environment -> "127.0.0.1:1 refused");
        selector.setEnvironment(new StandardEnvironment());

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isEmpty();
    }

    /** Every part of Contexa reads the engine's decisions: without it the start ended on a bean nobody could explain. */
    @ParameterizedTest
    @DisplayName("An application that keeps its sign-in starts with Contexa off without the engine")
    @ValueSource(strings = {"false", "FALSE", "no", "off", "0", ""})
    void anApplicationThatKeepsItsSignInStartsWithContexaOffWithoutTheEngine(String value) {
        StandardEnvironment environment = withEngineSetting(value);
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unreachable -> null, unreachable -> null);
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isEmpty();
        assertThat(environment.getPropertySources().contains(AiSecurityImportSelector.ACTIVATION_SOURCE))
                .as("nothing of Contexa is active").isFalse();
    }

    @ParameterizedTest
    @DisplayName("An application whose sign-in Contexa owns is told why it does not start without the engine")
    @ValueSource(classes = {FullModeApplication.class, DefaultSandboxApplication.class})
    void anApplicationWhoseSignInContexaOwnsIsToldWhyItDoesNotStartWithoutTheEngine(Class<?> application) {
        StandardEnvironment environment = withEngineSetting("false");
        if (application == DefaultSandboxApplication.class) {
            environment.getPropertySources().addFirst(new MapPropertySource("operator",
                    Map.of(AiSecurityImportSelector.PROP_MODE, "FULL")));
        }
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unreachable -> null, unreachable -> null);
        selector.setEnvironment(environment);

        assertThatThrownBy(() -> selector.selectImports(AnnotationMetadata.introspect(application)))
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("contexa.autonomous.enabled=false")
                .hasMessageContaining("nobody could sign in")
                .satisfies(refusal -> assertThat(((ContexaOperatingProfileException) refusal).action())
                        .contains("contexa.security.zerotrust.mode=DISABLED"));
    }

    @ParameterizedTest
    @DisplayName("The engine switched on starts Contexa as before")
    @ValueSource(strings = {"true", "TRUE", "True"})
    void theEngineSwitchedOnStartsContexaAsBefore(String value) {
        StandardEnvironment environment = withEngineSetting(value);
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unreachable -> null, unreachable -> null);
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isNotEmpty();
    }

    private static StandardEnvironment withEngineSetting(String value) {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("application",
                Map.of("contexa.autonomous.enabled", value)));
        return environment;
    }

    @Test
    @DisplayName("An application whose sign-in Contexa owns does not ask Redis and fails as it always did")
    void anApplicationWhoseSignInContexaOwnsDoesNotAskRedisAndFailsAsItAlwaysDid() {
        AiSecurityImportSelector selector = new AiSecurityImportSelector(environment -> null, environment -> "127.0.0.1:1 refused");
        selector.setEnvironment(new StandardEnvironment());

        assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isNotEmpty();
    }

    @Test
    @DisplayName("Should propagate FULL mode when declared")
    void shouldPropagateFullModeWhenDeclared() {
        StandardEnvironment environment = select(FullModeApplication.class);
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE))
                .isEqualTo(SecurityMode.FULL.name());
    }

    @Test
    @DisplayName("Should default SANDBOX to HOST_OWNED")
    void shouldDefaultSandboxToHostOwned() {
        StandardEnvironment environment = select(DefaultSandboxApplication.class);
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP))
                .isEqualTo(SecurityOwnershipMode.HOST_OWNED.name());
        assertThat(environment.getProperty(
                AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class))
                .isFalse();
    }

    @Test
    @DisplayName("Should default FULL mode to CONTEXA_OWNED")
    void shouldDefaultFullModeToContexaOwned() {
        StandardEnvironment environment = select(FullModeApplication.class);
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP))
                .isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED.name());
        assertThat(environment.getProperty(
                AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class))
                .isTrue();
    }

    /** The mode and the ownership are two settings, and a FULL application may keep its own components. */
    @Test
    @DisplayName("A FULL + HOST_OWNED application starts and reports both values as they are")
    void aFullApplicationThatKeepsItsOwnComponentsStartsWithBothSettings() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, SecurityOwnershipMode.HOST_OWNED.name())));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> null, unused -> null);
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isNotEmpty();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE)).isEqualTo(SecurityMode.FULL.name());
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP)).isEqualTo(SecurityOwnershipMode.HOST_OWNED.name());
    }

    /** A SANDBOX application may let Contexa's components serve it, and stays apart from Contexa's settings. */
    @Test
    @DisplayName("A SANDBOX + CONTEXA_OWNED application starts and reports both values as they are")
    void aSandboxApplicationThatLetsContexasComponentsServeItStartsWithBothSettings() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, SecurityOwnershipMode.CONTEXA_OWNED.name())));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> null, unused -> null);
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isNotEmpty();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE)).isEqualTo(SecurityMode.SANDBOX.name());
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP)).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED.name());
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class)).isFalse();
    }

    /** Whether the application can run without Contexa follows the mode: a SANDBOX application still keeps its sign-in. */
    @Test
    @DisplayName("A SANDBOX + CONTEXA_OWNED application starts without Contexa when the Contexa database is down")
    void aSandboxApplicationThatLetsContexasComponentsServeItStartsWithContexaOffWhenTheDatabaseIsDown() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, SecurityOwnershipMode.CONTEXA_OWNED.name())));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> "connection refused");
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isEmpty();
    }

    /** Where Contexa is the main security configuration nobody could sign in without it, whatever the ownership. */
    @Test
    @DisplayName("A FULL + HOST_OWNED application does not ask the database and tries to start as FULL does")
    void aFullApplicationThatKeepsItsOwnComponentsDoesNotAskTheDatabase() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, SecurityOwnershipMode.HOST_OWNED.name())));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> {
            throw new AssertionError("the database must not be asked");
        }, unused -> {
            throw new AssertionError("Redis must not be asked");
        });
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isNotEmpty();
    }

    @Test
    @DisplayName("A SANDBOX application without a database of its own keeps saying so")
    void aSandboxApplicationWithoutADatabaseOfItsOwnKeepsSayingSo() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitData",
                Map.of(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, true)));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> null);
        selector.setEnvironment(environment);

        selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class));

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP)).isEqualTo(SecurityOwnershipMode.HOST_OWNED.name());
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class)).isTrue();
    }

    @Test
    @DisplayName("What is published is the one spelling whatever the application wrote")
    void whatIsPublishedIsTheOneSpellingWhateverTheApplicationWrote() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("relaxedOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, "contexa-owned")));
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);

        selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class));

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP)).isEqualTo(SecurityOwnershipMode.CONTEXA_OWNED.name());
    }

    @Test
    @DisplayName("Should not leak activation across contexts")
    void shouldNotLeakActivationAcrossContexts() {
        StandardEnvironment full = select(FullModeApplication.class);
        StandardEnvironment untouched = new StandardEnvironment();
        assertThat(full.getProperty(AiSecurityImportSelector.PROP_MODE)).isEqualTo("FULL");
        assertThat(untouched.getProperty(AiSecurityImportSelector.PROP_MODE)).isNull();
    }

    @Test
    @DisplayName("An application that keeps its sign-in starts with Contexa off when the database is down")
    void anApplicationThatKeepsItsSignInStartsWithContexaOffWhenTheDatabaseIsDown() {
        StandardEnvironment environment = new StandardEnvironment();
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> "connection refused");
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isEmpty();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE)).isNull();
    }

    /** Spring Boot's JPA would otherwise start on Contexa's database as the application's own, and it is down. */
    @Test
    @DisplayName("An application without a database of its own does not take the one that is down")
    void anApplicationWithoutADatabaseOfItsOwnDoesNotTakeTheOneThatIsDown() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitData",
                Map.of(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, true)));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> "connection refused");
        selector.setEnvironment(environment);

        selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class));

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class)).isFalse();
    }

    /** With Redis down the database answers: the application keeps the one it said it uses. */
    @Test
    @DisplayName("An application without a database of its own keeps the one that answers when Redis is down")
    void anApplicationWithoutADatabaseOfItsOwnKeepsTheOneThatAnswersWhenRedisIsDown() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitData",
                Map.of(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, true)));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> null, unused -> "127.0.0.1:1 refused");
        selector.setEnvironment(environment);

        selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class));

        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_CONTEXA_OWNED_APPLICATION, Boolean.class)).isTrue();
    }

    /** The application's own settings name the mode: nothing of it may read as Contexa being on. */
    @Test
    @DisplayName("A mode in the settings publishes nothing when the database is down")
    void aModeInTheSettingsPublishesNothingWhenTheDatabaseIsDown() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("operator",
                Map.of(AiSecurityImportSelector.PROP_MODE, SecurityMode.SANDBOX.name())));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> "connection refused");
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isEmpty();
        assertThat(environment.getPropertySources().contains("contexaAiSecurityAnnotation")).isFalse();
    }

    @Test
    @DisplayName("An application whose sign-in Contexa owns does not ask the database and fails as it always did")
    void anApplicationWhoseSignInContexaOwnsDoesNotAskTheDatabaseAndFailsAsItAlwaysDid() {
        StandardEnvironment environment = new StandardEnvironment();
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> {
            throw new AssertionError("the database must not be asked");
        });
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isNotEmpty();
    }

    @Test
    @DisplayName("The ownership is read as the bridge reads it however it is written")
    void theOwnershipIsReadAsTheBridgeReadsItHoweverItIsWritten() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("explicitOwnership",
                Map.of(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP, "contexa-owned")));
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> "connection refused");
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isNotEmpty();
    }

    @Test
    @DisplayName("A database that answers changes nothing")
    void aDatabaseThatAnswersChangesNothing() {
        StandardEnvironment environment = new StandardEnvironment();
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> null);
        selector.setEnvironment(environment);

        assertThat(selector.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class))).isNotEmpty();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE)).isEqualTo(SecurityMode.SANDBOX.name());
    }

    @Test
    @DisplayName("Should skip import when Contexa is explicitly disabled")
    void shouldSkipImportWhenContexaIsExplicitlyDisabled() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("contexaDisabled",
                Map.of(AiSecurityImportSelector.PROP_ENABLED, false)));
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);

        String[] imports = selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class));

        assertThat(imports).isEmpty();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_MODE)).isNull();
        assertThat(environment.getProperty(AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP)).isNull();
    }

    /**
     * Contexa's beans cannot be written as code, so a build that runs Spring AOT processing ended on one of them
     * without a word about Contexa. It is refused before anything of Contexa is brought or asked.
     */
    @ParameterizedTest
    @DisplayName("A build that runs AOT processing is told that Contexa does not support it")
    @ValueSource(classes = {DefaultSandboxApplication.class, FullModeApplication.class})
    void aBuildThatRunsAotProcessingIsToldThatContexaDoesNotSupportIt(Class<?> application) {
        StandardEnvironment environment = new StandardEnvironment();
        AiSecurityImportSelector selector = new AiSecurityImportSelector(unused -> {
            throw new AssertionError("the database must not be asked");
        }, unused -> {
            throw new AssertionError("Redis must not be asked");
        });
        selector.setEnvironment(environment);

        duringAotProcessing(() -> assertThatThrownBy(() -> selector.selectImports(AnnotationMetadata.introspect(application)))
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("Contexa does not support Spring AOT processing")
                .hasMessageContaining("remove @EnableAISecurity"));

        assertThat(environment.getPropertySources().contains(AiSecurityImportSelector.ACTIVATION_SOURCE))
                .as("nothing of Contexa is active").isFalse();
    }

    /** Contexa left out of the code a build generates stays out of the application for good, and nothing would say so. */
    @Test
    @DisplayName("A build that runs AOT processing is not left with Contexa off where a start would be")
    void aBuildThatRunsAotProcessingIsNotLeftWithContexaOffWhereAStartWouldBe() {
        AiSecurityImportSelector withoutTheEngine = new AiSecurityImportSelector(unreachable -> null, unreachable -> null);
        withoutTheEngine.setEnvironment(withEngineSetting("false"));
        AiSecurityImportSelector withoutTheDatabase = new AiSecurityImportSelector(unused -> "connection refused");
        withoutTheDatabase.setEnvironment(new StandardEnvironment());

        duringAotProcessing(() -> {
            assertThatThrownBy(() -> withoutTheEngine.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class)))
                    .isInstanceOf(ContexaOperatingProfileException.class)
                    .hasMessageContaining("Spring AOT processing");
            assertThatThrownBy(() -> withoutTheDatabase.selectImports(AnnotationMetadata.introspect(DefaultSandboxApplication.class)))
                    .isInstanceOf(ContexaOperatingProfileException.class)
                    .hasMessageContaining("Spring AOT processing");
        });
    }

    /** An application that switched Contexa off is built as any other. */
    @Test
    @DisplayName("A build with Contexa switched off runs AOT processing as any other")
    void aBuildWithContexaSwitchedOffRunsAotProcessingAsAnyOther() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().addFirst(new MapPropertySource("contexaDisabled",
                Map.of(AiSecurityImportSelector.PROP_ENABLED, false)));
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);

        duringAotProcessing(() ->
                assertThat(selector.selectImports(AnnotationMetadata.introspect(FullModeApplication.class))).isEmpty());
    }

    /** Spring sets the property for as long as it processes an application ahead of time, and clears it after. */
    private static void duringAotProcessing(Runnable build) {
        String before = System.getProperty(AbstractAotProcessor.AOT_PROCESSING);
        System.setProperty(AbstractAotProcessor.AOT_PROCESSING, "true");
        try {
            build.run();
        } finally {
            if (before != null) {
                System.setProperty(AbstractAotProcessor.AOT_PROCESSING, before);
            } else {
                System.clearProperty(AbstractAotProcessor.AOT_PROCESSING);
            }
        }
    }

    private StandardEnvironment select(Class<?> applicationClass) {
        StandardEnvironment environment = new StandardEnvironment();
        AiSecurityImportSelector selector = new AiSecurityImportSelector();
        selector.setEnvironment(environment);
        selector.selectImports(AnnotationMetadata.introspect(applicationClass));
        return environment;
    }

    @EnableAISecurity
    static class DefaultSandboxApplication {
    }

    @EnableAISecurity(mode = SecurityMode.FULL)
    static class FullModeApplication {
    }
}
