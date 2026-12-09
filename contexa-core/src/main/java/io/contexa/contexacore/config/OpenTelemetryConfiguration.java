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
package io.contexa.contexacore.config;

import io.contexa.contexacore.properties.OpenTelemetryProperties;
import io.opentelemetry.api.GlobalOpenTelemetry;
import io.opentelemetry.api.OpenTelemetry;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Tracer;
import io.opentelemetry.api.trace.propagation.W3CTraceContextPropagator;
import io.opentelemetry.context.propagation.ContextPropagators;
import io.opentelemetry.exporter.otlp.trace.OtlpGrpcSpanExporter;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.resources.Resource;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.export.BatchSpanProcessor;
import io.opentelemetry.sdk.trace.samplers.Sampler;
import io.opentelemetry.semconv.ResourceAttributes;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.annotation.Qualifier;

@Slf4j
@Configuration
@ConditionalOnClass(name = {"io.opentelemetry.sdk.OpenTelemetrySdk", "io.opentelemetry.exporter.otlp.trace.OtlpGrpcSpanExporter"})
@RequiredArgsConstructor
public class OpenTelemetryConfiguration implements DisposableBean {

    private final OpenTelemetryProperties openTelemetryProperties;
    private final AtomicReference<OpenTelemetrySdk> createdSdk = new AtomicReference<>();

    @Bean(name = "contexaOpenTelemetry", defaultCandidate = false, destroyMethod = "")
    public OpenTelemetry openTelemetry() {
        if (!openTelemetryProperties.isEnabled()) {
            return OpenTelemetry.noop();
        }

        Resource resource = Resource.getDefault()
                .merge(Resource.create(Attributes.builder()
                        .put(ResourceAttributes.SERVICE_NAME, openTelemetryProperties.getServiceName())
                        .put(ResourceAttributes.SERVICE_VERSION, "1.0.0")
                        .put(ResourceAttributes.DEPLOYMENT_ENVIRONMENT, getEnvironment())
                        .build()));

        OtlpGrpcSpanExporter spanExporter = OtlpGrpcSpanExporter.builder()
                .setEndpoint(openTelemetryProperties.getExporterEndpoint())
                .setTimeout(10, TimeUnit.SECONDS)
                .build();

        BatchSpanProcessor batchSpanProcessor = BatchSpanProcessor.builder(spanExporter)
                .setMaxQueueSize(2048)
                .setMaxExportBatchSize(512)
                .setScheduleDelay(5, TimeUnit.SECONDS)
                .build();

        Sampler sampler = Sampler.traceIdRatioBased(openTelemetryProperties.getSamplingProbability());

        SdkTracerProvider tracerProvider = SdkTracerProvider.builder()
                .setResource(resource)
                .addSpanProcessor(batchSpanProcessor)
                .setSampler(sampler)
                .build();

        OpenTelemetrySdk openTelemetrySdk = OpenTelemetrySdk.builder()
                .setTracerProvider(tracerProvider)
                .setPropagators(ContextPropagators.create(W3CTraceContextPropagator.getInstance()))
                .build();
        registerGlobal(openTelemetrySdk);

        OpenTelemetrySdk previous = createdSdk.getAndSet(openTelemetrySdk);
        if (previous != null) {
            previous.close();
        }

        return openTelemetrySdk;
    }

    @Override
    public void destroy() {
        OpenTelemetrySdk sdk = createdSdk.getAndSet(null);
        if (sdk != null) {
            sdk.close();
        }
    }

    boolean hasActiveSdk() {
        return createdSdk.get() != null;
    }

    /**
     * The global instance can be set once per JVM. A second application context in the same JVM (a test suite with
     * several configurations, a devtools restart) keeps its SDK as a bean instead of failing to start.
     */
    static void registerGlobal(OpenTelemetrySdk openTelemetrySdk) {
        try {
            GlobalOpenTelemetry.set(openTelemetrySdk);
        } catch (IllegalStateException e) {
            log.error("[OpenTelemetry] GlobalOpenTelemetry is already set in this JVM; this application context "
                    + "uses its own OpenTelemetry bean without replacing the global instance");
        }
    }

    @Bean(name = "contexaTracer", defaultCandidate = false)
    public Tracer tracer(@Qualifier("contexaOpenTelemetry") OpenTelemetry contexaOpenTelemetry) {
        return contexaOpenTelemetry.getTracer("io.contexa.contexacore");
    }

    private String getEnvironment() {
        String env = System.getenv("SPRING_PROFILES_ACTIVE");
        if (env == null || env.isEmpty()) {
            env = System.getProperty("spring.profiles.active", "development");
        }
        return env;
    }
}
