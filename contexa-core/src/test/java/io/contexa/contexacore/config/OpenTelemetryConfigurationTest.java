package io.contexa.contexacore.config;

import io.contexa.contexacore.properties.OpenTelemetryProperties;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * GlobalOpenTelemetry can be set once per JVM. A second application context in the same JVM (several test
 * configurations, a devtools restart) must still start with its own OpenTelemetry bean instead of failing,
 * and closing the application context closes the SDK Contexa built instead of accumulating JVM shutdown hooks.
 */
class OpenTelemetryConfigurationTest {

    @BeforeEach
    @AfterEach
    void resetGlobal() {
        GlobalOpenTelemetry.resetForTest();
    }

    @Test
    void registeringTheSecondApplicationContextsSdkDoesNotFail() {
        try (OpenTelemetrySdk first = OpenTelemetrySdk.builder().build();
             OpenTelemetrySdk second = OpenTelemetrySdk.builder().build()) {
            assertThatCode(() -> OpenTelemetryConfiguration.registerGlobal(first)).doesNotThrowAnyException();
            assertThatCode(() -> OpenTelemetryConfiguration.registerGlobal(second)).doesNotThrowAnyException();
        }
    }

    @Test
    void closingApplicationContextClosesCreatedSdk() {
        OpenTelemetryProperties properties = new OpenTelemetryProperties();
        properties.setEnabled(true);

        OpenTelemetryConfiguration configuration;
        OpenTelemetrySdk created;
        try (AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext()) {
            context.registerBean(OpenTelemetryProperties.class, () -> properties);
            context.register(OpenTelemetryConfiguration.class);
            context.refresh();

            configuration = context.getBean(OpenTelemetryConfiguration.class);
            OpenTelemetry bean = context.getBean("contexaOpenTelemetry", OpenTelemetry.class);
            assertThat(bean).isInstanceOf(OpenTelemetrySdk.class);
            assertThat(configuration.hasActiveSdk()).isTrue();
            created = (OpenTelemetrySdk) bean;

            Span beforeClose = created.getTracer("test").spanBuilder("before-close").startSpan();
            try {
                assertThat(beforeClose.isRecording()).isTrue();
            } finally {
                beforeClose.end();
            }
        }

        assertThat(configuration.hasActiveSdk()).isFalse();
        Span afterClose = created.getTracer("test").spanBuilder("after-close").startSpan();
        try {
            assertThat(afterClose.isRecording()).isFalse();
        } finally {
            afterClose.end();
        }
    }

    @Test
    void destroyIsIdempotentAndSafeWhenDisabled() {
        OpenTelemetryConfiguration configuration = new OpenTelemetryConfiguration(new OpenTelemetryProperties());
        assertThat(configuration.openTelemetry()).isSameAs(OpenTelemetry.noop());
        assertThat(configuration.hasActiveSdk()).isFalse();
        assertThatCode(configuration::destroy).doesNotThrowAnyException();
        assertThatCode(configuration::destroy).doesNotThrowAnyException();
    }
}
