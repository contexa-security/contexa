package io.contexa.autoconfigure.iam.admin;

import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacore.autonomous.handler.handler.SealedEvidenceCaptureHandler;
import io.contexa.contexacore.autonomous.processor.PromptShadowRunner;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.infra.ContexaVirtualThreads;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptorResolver;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelection;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelector;
import io.contexa.contexacore.verification.capture.SealedEvidenceLayer1CompletionAspect;
import io.contexa.contexacore.verification.capture.SealedEvidenceLayer2CompletionAspect;
import io.contexa.contexacore.verification.capture.SealedEvidencePromptCaptureAspect;
import io.contexa.contexacore.verification.capture.SealedEvidencePromptTraceStore;
import io.contexa.contexacore.verification.evidence.CanonicalSecurityContextSerializer;
import io.contexa.contexacore.verification.evidence.DecisionPriorityCaptureSampling;
import io.contexa.contexacore.verification.evidence.SealedEvidenceCaptureSampling;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageAssembler;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRepository;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRetentionScheduler;
import io.contexa.contexacore.verification.evidence.SealedEvidenceShadowSealer;
import io.contexa.contexacore.verification.evidence.VersionChangeCaptureSampling;
import io.contexa.contexaiam.admin.promptquality.governance.JdbcPromptGovernanceDescriptorResolver;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.time.Clock;
import java.util.concurrent.Executor;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadPoolExecutor;

/**
 * OSS sealed evidence lifecycle for the prompt quality console.
 *
 * Runtime capture is the OSS wiring of the real decision pipeline: the prompt capture aspects record
 * the final LLM prompt, and SealedEvidenceCaptureHandler seals it together with the enforced decision
 * on the capture executor, for the decisions the capture sample keeps (the window after a change, a
 * share of the requests, and within a daily limit the stopped and the risky allowed decisions). Retention cleanup
 * deletes packages whose expiresAt has passed.
 *
 * When Enterprise is enabled, Enterprise owns capture and retention (its schema keeps sealed packages
 * immutable), so none of these beans are created.
 */
@AutoConfiguration(after = SealedEvidenceStoreAutoConfiguration.class)
public class PqaSealedEvidenceAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "contexa.enterprise", name = "enabled", havingValue = "false", matchIfMissing = true)
    @ConditionalOnProperty(prefix = "contexa.pqa.oss.sealed-evidence.retention", name = "enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnBean(SealedEvidencePackageRepository.class)
    static class OssSealedEvidenceRetentionConfiguration {

        @Bean(name = "contexaPqaOssSealedEvidencePackageRetentionScheduler")
        @ConditionalOnMissingBean(SealedEvidencePackageRetentionScheduler.class)
        public SealedEvidencePackageRetentionScheduler pqaOssSealedEvidencePackageRetentionScheduler(
                SealedEvidencePackageRepository repository) {
            return new SealedEvidencePackageRetentionScheduler(repository);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "contexa.enterprise", name = "enabled", havingValue = "false", matchIfMissing = true)
    @ConditionalOnProperty(prefix = "contexa.pqa.oss.sealed-evidence", name = "capture-enabled", havingValue = "true", matchIfMissing = true)
    @ConditionalOnBean(SealedEvidencePackageRepository.class)
    @EnableConfigurationProperties(PqaOssSealedEvidenceCaptureProperties.class)
    static class OssSealedEvidenceCaptureConfiguration {

        static final String CAPTURE_EXECUTOR = "contexaPqaOssSealedEvidenceCaptureExecutor";

        @Bean(name = CAPTURE_EXECUTOR, defaultCandidate = false)
        @ConditionalOnMissingBean(name = CAPTURE_EXECUTOR)
        public Executor pqaOssSealedEvidenceCaptureExecutor(Environment environment) {
            ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
            executor.setCorePoolSize(2);
            executor.setMaxPoolSize(4);
            executor.setQueueCapacity(512);
            executor.setThreadNamePrefix("contexa-oss-sealed-evidence-capture-");
            ContexaVirtualThreads.apply(executor, environment, "contexa-oss-sealed-evidence-capture-");
            executor.setAllowCoreThreadTimeOut(true);
            // Rejected captures are dropped by the handler; they must never run on the decision thread.
            executor.setRejectedExecutionHandler(new ThreadPoolExecutor.AbortPolicy());
            executor.setWaitForTasksToCompleteOnShutdown(true);
            executor.setAwaitTerminationSeconds(10);
            executor.initialize();
            return executor;
        }

        @Bean(name = "contexaPqaOssSealedEvidencePromptTraceStore")
        @ConditionalOnMissingBean(SealedEvidencePromptTraceStore.class)
        public SealedEvidencePromptTraceStore pqaOssSealedEvidencePromptTraceStore(
                PqaOssSealedEvidenceCaptureProperties properties) {
            return new SealedEvidencePromptTraceStore(properties.storeOptions(), Clock.systemUTC());
        }

        @Bean(name = "contexaPqaOssSealedEvidencePromptCaptureAspect")
        @ConditionalOnMissingBean(SealedEvidencePromptCaptureAspect.class)
        public SealedEvidencePromptCaptureAspect pqaOssSealedEvidencePromptCaptureAspect(
                SealedEvidencePromptTraceStore contexaSealedEvidencePromptTraceStore) {
            return new SealedEvidencePromptCaptureAspect(contexaSealedEvidencePromptTraceStore);
        }

        @Bean(name = "contexaPqaOssSealedEvidenceLayer1CompletionAspect")
        @ConditionalOnMissingBean(SealedEvidenceLayer1CompletionAspect.class)
        public SealedEvidenceLayer1CompletionAspect pqaOssSealedEvidenceLayer1CompletionAspect(
                SealedEvidencePromptTraceStore contexaSealedEvidencePromptTraceStore) {
            return new SealedEvidenceLayer1CompletionAspect(contexaSealedEvidencePromptTraceStore);
        }

        @Bean(name = "contexaPqaOssSealedEvidenceLayer2CompletionAspect")
        @ConditionalOnMissingBean(SealedEvidenceLayer2CompletionAspect.class)
        public SealedEvidenceLayer2CompletionAspect pqaOssSealedEvidenceLayer2CompletionAspect(
                SealedEvidencePromptTraceStore contexaSealedEvidencePromptTraceStore) {
            return new SealedEvidenceLayer2CompletionAspect(contexaSealedEvidencePromptTraceStore);
        }

        @Bean(name = "contexaPqaOssSealedEvidencePackageAssembler")
        @ConditionalOnMissingBean(SealedEvidencePackageAssembler.class)
        public SealedEvidencePackageAssembler pqaOssSealedEvidencePackageAssembler(
                @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
                CanonicalSecurityContextSerializer canonicalSecurityContextSerializer,
                SealedEvidencePackageIntegrity sealedEvidencePackageIntegrity,
                SealedEvidencePromptTraceStore contexaSealedEvidencePromptTraceStore,
                PqaOssSealedEvidenceCaptureProperties properties) {
            return new SealedEvidencePackageAssembler(
                    objectMapper,
                    canonicalSecurityContextSerializer,
                    sealedEvidencePackageIntegrity,
                    contexaSealedEvidencePromptTraceStore,
                    properties.getRetention().getPeriod());
        }

        /**
         * The shadow run of the registry's shadow release. The shadow release is read from the
         * registry whichever selector chooses the decision's bundle, so a host that runs its configured bundle can try
         * a candidate in the shadow without handing the decision to the registry. The version a screen runs
         * alongside the decisions sets its sample share and daily limit on its registry row; a row that sets none runs
         * {@code contexa.security.tiered.prompt-bundle.shadow.sample-percent} (0 by default: no run) and
         * {@code .daily-call-cap}. So the runner is there whenever the sealed decisions are, and runs nothing until a
         * shadow release is started; without the decision's prompt template there is no request to read a release for.
         */
        @Bean(name = "contexaPqaOssPromptShadowRunner")
        @ConditionalOnMissingBean(PromptShadowRunner.class)
        public PromptShadowRunner pqaOssPromptShadowRunner(ObjectProvider<PromptBundleSelector> selector,
                                                           ObjectProvider<PromptGovernanceDescriptorResolver> resolver,
                                                           ObjectProvider<SecurityDecisionStandardPromptTemplate> templates,
                                                           SealedEvidencePackageAssembler assembler,
                                                           SealedEvidencePackageRepository repository,
                                                           ObjectProvider<TieredStrategyProperties> properties) {
            TieredStrategyProperties.PromptBundle.Shadow shadow = properties.getIfAvailable(TieredStrategyProperties::new)
                    .getPromptBundle().getShadow();
            PromptBundleSelector shadowSource = selector.getIfAvailable(() ->
                    resolver.getIfAvailable() instanceof JdbcPromptGovernanceDescriptorResolver registry
                            ? registry.registrySelector()
                            : (context, subject) -> PromptBundleSelection.none());
            return new PromptShadowRunner(shadowSource, event -> {
                SecurityDecisionStandardPromptTemplate template = templates.getIfAvailable();
                return template != null ? template.resolutionContextOf(event) : null;
            }, Executors.newSingleThreadExecutor(runnable -> {
                        Thread thread = new Thread(runnable, "contexa-prompt-shadow-run");
                        thread.setDaemon(true);
                        return thread;
                    }), new SealedEvidenceShadowSealer(assembler, repository), shadow.getSamplePercent(),
                    shadow.getDailyCallCap(), Clock.systemUTC());
        }

        /**
         * A stable share of the requests, and every decision of the window after a change.
         * Beside them, every decision that stopped the request and every allowed decision with a sign of risk,
         * up to the daily limit of sealed packages the store counts.
         */
        @Bean(name = "contexaPqaOssSealedEvidenceCaptureSampling")
        @ConditionalOnMissingBean(SealedEvidenceCaptureSampling.class)
        public SealedEvidenceCaptureSampling pqaOssSealedEvidenceCaptureSampling(
                @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
                PqaOssSealedEvidenceCaptureProperties properties,
                SealedEvidencePackageRepository sealedEvidencePackageRepository) {
            return new DecisionPriorityCaptureSampling(
                    new VersionChangeCaptureSampling(properties.getSamplePercent(),
                            properties.getFullCaptureAfterChange(), objectMapper),
                    properties.getDailyLimit(), properties.getUnknownFactThreshold(),
                    sealedEvidencePackageRepository::countCapturedSince, Clock.systemUTC());
        }

        @Bean(name = "contexaPqaOssSealedEvidenceCaptureHandler")
        @ConditionalOnMissingBean(SealedEvidenceCaptureHandler.class)
        public SealedEvidenceCaptureHandler pqaOssSealedEvidenceCaptureHandler(
                SealedEvidencePackageAssembler contexaSealedEvidencePackageAssembler,
                SealedEvidencePackageRepository sealedEvidencePackageRepository,
                @Qualifier(CAPTURE_EXECUTOR) Executor captureExecutor,
                ObjectProvider<SecurityContextDataStore> securityContextDataStoreProvider,
                SealedEvidenceCaptureSampling sealedEvidenceCaptureSampling) {
            return new SealedEvidenceCaptureHandler(
                    contexaSealedEvidencePackageAssembler,
                    sealedEvidencePackageRepository,
                    captureExecutor,
                    securityContextDataStoreProvider.getIfAvailable(),
                    sealedEvidenceCaptureSampling);
        }
    }
}
