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
package io.contexa.autoconfigure.iam.admin;

import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacore.autonomous.handler.handler.SealedEvidenceCaptureHandler;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.repository.prompt.PromptGovernanceEvaluationRecordRepository;
import io.contexa.contexacore.std.components.prompt.version.VersionedPrompts;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelector;
import io.contexa.contexacore.std.components.prompt.quality.QualityGateSource;
import io.contexa.contexacore.std.components.prompt.quality.QualityShippedMeasurements;
import io.contexa.contexacore.std.components.prompt.governance.PromptGovernanceReleaseGateService;
import io.contexa.contexacore.verification.evidence.DecisionPriorityCaptureSampling;
import io.contexa.contexacore.verification.evidence.SealedEvidenceCaptureSampling;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageRepository;
import io.contexa.contexaiam.admin.promptquality.cases.PromptQualityCases;
import io.contexa.contexaiam.admin.promptquality.causes.PromptQualityCauses;
import io.contexa.contexaiam.admin.promptquality.cases.QualityCaseDecisionController;
import io.contexa.contexaiam.admin.promptquality.cases.QualityCasePromotionController;
import io.contexa.contexaiam.admin.promptquality.cases.QualityCasePromotions;
import io.contexa.contexaiam.admin.promptquality.cases.QualityCaseUserDeletionListener;
import io.contexa.contexaiam.admin.promptquality.evidence.SealedEvidenceController;
import io.contexa.contexaiam.admin.promptquality.governance.JdbcPromptReleaseQueryService;
import io.contexa.contexaiam.admin.promptquality.governance.PromptBundleRollbackService;
import io.contexa.contexaiam.admin.promptquality.governance.PromptGovernanceRuntimeCacheInvalidationService;
import io.contexa.contexaiam.admin.promptquality.inspection.JdbcPromptInspectionQueries;
import io.contexa.contexaiam.admin.promptquality.inspection.SealedDecisionReplays;
import io.contexa.contexaiam.admin.promptquality.measure.PromptQualityMeasurements;
import io.contexa.contexaiam.admin.promptquality.measure.PromptQualityResourceClasses;
import io.contexa.contexaiam.admin.promptquality.measure.PromptQualityRunLine;
import io.contexa.contexaiam.admin.promptquality.measure.QualityMeasureLock;
import io.contexa.contexaiam.admin.promptquality.measure.MeasuredQualityGateSource;
import io.contexa.contexaiam.admin.promptquality.measure.QualityAutoMeasurement;
import io.contexa.contexaiam.admin.promptquality.measure.QualityEvaluationLedger;
import io.contexa.contexaiam.admin.promptquality.measure.QualityModelSetting;
import io.contexa.contexaiam.admin.promptquality.measure.QualityScheduledMeasurement;
import io.contexa.contexaiam.admin.promptquality.report.PromptQualityReportController;
import io.contexa.contexaiam.admin.promptquality.report.PromptQualityReports;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityCaseApiController;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityCaseScreen;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityCauseApiController;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityCauseScreen;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityMeasureApiController;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityMeasureScreen;
import io.contexa.contexaiam.admin.promptquality.status.PromptQualityStatus;
import io.contexa.contexaiam.admin.promptquality.status.PromptQualityStatusController;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityNavAdvice;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityNavCounts;
import io.contexa.contexaiam.admin.promptquality.screen.PromptQualityPageController;
import io.contexa.contexaiam.admin.promptquality.version.JdbcPromptVersionCatalog;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionAudit;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionConsole;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionConsoleController;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionFolderScanner;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionLengthLimits;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionService;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionTrials;
import io.contexa.autoconfigure.core.ContexaOwnBeans;
import io.contexa.autoconfigure.core.infra.CoreSchedulerLockAutoConfiguration;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleService;
import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustDecisionRecords;
import lombok.extern.slf4j.Slf4j;
import net.javacrumbs.shedlock.core.LockProvider;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnSingleCandidate;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.ApplicationListener;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.management.ManagementFactory;
import java.time.Clock;
import java.util.Optional;
import java.util.UUID;

/**
 * The prompt version screens: the console that composes what they show, the trials that decide
 * sealed decisions again with two versions, the length limit of the checks before saving, and the controller of the
 * screens and their API. They stand on the versions of the database: without the version service there are no screens.
 * The length limit of the checks is the version service's (PromptVersionAutoConfiguration). The trials stand on the
 * replay of sealed decisions (SealedDecisionReplayAutoConfiguration), which the prompt inspection's switch does not
 * turn off. The labelled cases of the prompt quality measurement and their published sets stand on the
 * same schema as the versions, and the measurements on the cases and the replay: they wait in the
 * line of the trials, and one server at a time runs them and the trials under the lock of the scheduled work of
 * Contexa. The menu bar of the screens of the prompt quality assurance group and its new screens
 * stand on the version service too.
 */
@Slf4j
@AutoConfiguration(after = {PromptVersionAutoConfiguration.class, PromptGovernanceAutoConfiguration.class,
        PromptInspectionAutoConfiguration.class, SealedDecisionReplayAutoConfiguration.class,
        IamAdminMonitoringAutoConfiguration.class, CoreSchedulerLockAutoConfiguration.class,
        SealedEvidenceStoreAutoConfiguration.class})
@ConditionalOnProperty(prefix = "contexa.prompt.governance", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(PqaOssQualityProperties.class)
public class PromptVersionConsoleAutoConfiguration {

    /** The name of this server in the heartbeat of a measurement or a trial it runs. */
    private final String serverId = ManagementFactory.getRuntimeMXBean().getName() + "#"
            + UUID.randomUUID().toString().substring(0, 8);

    /**
     * The line of this server the trials and the measurements wait in, one after the other on one
     * thread.
     */
    @Bean(name = "contexaPromptQualityRunLine", destroyMethod = "close")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionService.class)
    public PromptQualityRunLine promptQualityRunLine() {
        return new PromptQualityRunLine();
    }

    /**
     * The trials, one at a time in the line of the measurements and, among the servers of
     * one database, under the lock the measurements take, with the heartbeat of the measurements. A trial a server
     * left is resumed by the server that takes the lock next; one of a release before, which keeps no list of its
     * sealed decisions, is marked failed. The second pass is asked with the second layer's own
     * model after an ESCALATE, and the closing rules of the server's settings give the final action.
     */
    @Bean(name = "contexaPromptVersionTrials", destroyMethod = "close")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, SealedDecisionReplays.class, PromptQualityRunLine.class})
    public PromptVersionTrials promptVersionTrials(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                   PromptVersionService versions, SealedDecisionReplays replays,
                                                   PromptQualityRunLine contexaPromptQualityRunLine,
                                                   ObjectProvider<PromptVersionAudit> audit,
                                                   PqaOssQualityProperties properties, BeanFactory beanFactory,
                                                   ObjectProvider<TieredStrategyProperties> tiered) {
        PromptVersionTrials trials = new PromptVersionTrials(() -> jdbcTemplate, versions,
                (actor, packageId, version) -> replays.replayPackage(actor, packageId,
                        new SealedDecisionReplays.ReplayRequest(version, null, null, null, true))
                        .map(replayed -> PromptVersionTrials.replayed(replayed.result(),
                                QualityModelSetting.closingRules(tiered.getIfAvailable()))),
                contexaPromptQualityRunLine.executor(), audit.getIfAvailable(PromptVersionAudit::none),
                Clock.systemUTC(), contexaLock(beanFactory, PromptQualityMeasurements.LOCK_NAME),
                properties.getMeasurement().toSettings().heartbeat(),
                serverId);
        trials.closeInterrupted();
        trials.startLookingForWork();
        return trials;
    }

    /**
     * The labelled cases and their published sets, by the scope of the versions; the default set is
     * read from the product when first needed. A change of several rows runs in one transaction of Contexa's own.
     */
    @Bean(name = "contexaPromptQualityCases")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionService.class)
    public PromptQualityCases promptQualityCases(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                 @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
                                                 PqaOssQualityProperties properties,
                                                 ObjectProvider<PromptVersionAudit> audit,
                                                 @Qualifier("contexaTransactionManager")
                                                 ObjectProvider<PlatformTransactionManager> transactionManager) {
        PlatformTransactionManager manager = transactionManager.getIfAvailable();
        return new PromptQualityCases(() -> jdbcTemplate, objectMapper, properties.isTwoPersonConfirmation(),
                audit.getIfAvailable(PromptVersionAudit::none), Clock.systemUTC(),
                manager != null ? new TransactionTemplate(manager) : null, null);
    }

    /**
     * The measurements of a version on a published case set. Each case is replayed from its input
     * built in memory, with its baselines and context format, and the second pass is asked with the second layer's
     * own model after an ESCALATE. The servers of one database share the lock store of the scheduled work of Contexa
     * (ShedLock), so one of them runs measurements at a time; without it this server runs them alone.
     */
    @Bean(name = "contexaPromptQualityMeasurements", destroyMethod = "close")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, SealedDecisionReplays.class, PromptQualityCases.class,
            PromptQualityRunLine.class})
    public PromptQualityMeasurements promptQualityMeasurements(
            @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate, PromptVersionService versions,
            PromptQualityCases contexaPromptQualityCases, SealedDecisionReplays replays,
            PromptQualityRunLine contexaPromptQualityRunLine, PqaOssQualityProperties properties,
            BeanFactory beanFactory, ObjectProvider<TieredStrategyProperties> tiered,
            ObjectProvider<TieredLLMProperties> models, ObjectProvider<SecurityZeroTrustProperties> zeroTrust,
            @Qualifier("contexaPrimaryChatModel") ObjectProvider<ChatModel> primaryChatModel,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper, Environment environment) {
        QualityMeasureLock lock = contexaLock(beanFactory, PromptQualityMeasurements.LOCK_NAME);
        PromptQualityMeasurements measurements = new PromptQualityMeasurements(() -> jdbcTemplate, versions,
                contexaPromptQualityCases,
                (actor, given, contextFormat, version, userBaseline, organizationBaseline, scope, timeZone) ->
                        replays.replayGiven(actor, given, contextFormat, timeZone,
                                new SealedDecisionReplays.ReplayRequest(version, null, userBaseline,
                                        organizationBaseline, true, scope)).result(),
                contexaPromptQualityRunLine, lock,
                () -> QualityModelSetting.settings(tiered.getIfAvailable(), models.getIfAvailable(),
                        zeroTrust.getIfAvailable(), defaultModel(primaryChatModel)),
                () -> QualityModelSetting.closingRules(tiered.getIfAvailable()),
                properties.getMeasurement().toSettings(), objectMapper, Clock.systemUTC(), serverId, environment);
        measurements.startLookingForWork();
        return measurements;
    }

    /**
     * A lock of that name in the lock store of the scheduled work of Contexa (ShedLock), which
     * the servers of one database share, taken by the name of Contexa's lock provider and never the application's;
     * without Contexa's provider the lock of this server alone.
     */
    private static QualityMeasureLock contexaLock(BeanFactory beanFactory, String name) {
        LockProvider lockProvider = ContexaOwnBeans.ownIfPresent(beanFactory, CoreSchedulerLockAutoConfiguration.LOCK_PROVIDER,
                LockProvider.class);
        return lockProvider != null
                ? QualityMeasureLock.shedLock(lockProvider, name, Clock.systemUTC())
                : QualityMeasureLock.local();
    }

    /**
     * The evaluation ledger of the prompt governance points at the measurement of a version once
     * it is done, on the server that ran it, beside the classification of its causes.
     */
    @Bean(name = "contexaQualityEvaluationLedger")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, PromptGovernanceEvaluationRecordRepository.class})
    public QualityEvaluationLedger qualityEvaluationLedger(
            @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
            PromptGovernanceEvaluationRecordRepository evaluationRepository,
            ObjectProvider<PromptQualityMeasurements> measurements) {
        QualityEvaluationLedger ledger = new QualityEvaluationLedger(() -> jdbcTemplate, evaluationRepository,
                Clock.systemUTC());
        measurements.ifAvailable(found -> found.whenDone(ledger::record));
        return ledger;
    }

    /**
     * The causes of the wrong answers of the measurements and of the decisions an administrator rated
     * inadequate, by deterministic rules; a measurement is classified once it is done. A model call over the first
     * layer's model call limit of the decisions counts as over the time limit.
     */
    @Bean(name = "contexaPromptQualityCauses")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, PromptQualityCases.class})
    public PromptQualityCauses promptQualityCauses(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                   PromptQualityCases contexaPromptQualityCases,
                                                   @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
                                                   ObjectProvider<TieredStrategyProperties> tiered,
                                                   ObjectProvider<PromptQualityMeasurements> measurements) {
        PromptQualityCauses causes = new PromptQualityCauses(() -> jdbcTemplate, contexaPromptQualityCases,
                objectMapper, () -> PromptQualityCauses.decisionCallLimitMillis(tiered.getIfAvailable()),
                Clock.systemUTC());
        measurements.ifAvailable(found -> found.whenDone(causes::classifyMeasurement));
        return causes;
    }

    /**
     * The model of the primary chat model, which a layer with no model of its own asks, as its default options
     * name it; null when there is no primary chat model or it names none.
     */
    private static String defaultModel(ObjectProvider<ChatModel> primaryChatModel) {
        ChatModel model = primaryChatModel.getIfAvailable();
        ChatOptions options = model != null ? model.getOptions() : null;
        String name = options != null ? options.getModel() : null;
        return name != null && !name.isBlank() ? name.trim() : null;
    }

    /**
     * The measurements Contexa shipped of its own versions on the default case set; none when the
     * product ships none.
     */
    @Bean(name = "contexaQualityShippedMeasurements")
    @ConditionalOnMissingBean
    public QualityShippedMeasurements qualityShippedMeasurements() {
        return QualityShippedMeasurements.contexa();
    }

    /**
     * What the quality gate of the release gate reads, from the store of the measurements. Without the
     * measurement runner (no replay of decisions in this application) every version cannot be measured.
     */
    @Bean(name = "contexaQualityGateSource")
    @ConditionalOnMissingBean(QualityGateSource.class)
    @ConditionalOnBean({PromptVersionService.class, PromptQualityCases.class})
    public MeasuredQualityGateSource qualityGateSource(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                       PromptVersionService versions,
                                                       PromptQualityCases contexaPromptQualityCases,
                                                       ObjectProvider<PromptQualityMeasurements> measurements,
                                                       QualityShippedMeasurements contexaQualityShippedMeasurements) {
        return new MeasuredQualityGateSource(() -> jdbcTemplate, versions, contexaPromptQualityCases,
                measurements::getIfAvailable, contexaQualityShippedMeasurements);
    }

    /**
     * The cases and the metrics by resource class, beside the decisions of the operation of each class;
     * the comparison of two versions class by class reads the measurements the quality gate reads.
     */
    @Bean(name = "contexaPromptQualityResourceClasses")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public PromptQualityResourceClasses promptQualityResourceClasses(
            @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate, PromptQualityCases contexaPromptQualityCases,
            ObjectProvider<PromptQualityMeasurements> measurements, ObjectProvider<QualityGateSource> gateSources) {
        return new PromptQualityResourceClasses(() -> jdbcTemplate, contexaPromptQualityCases,
                measurements::getIfAvailable, gateSources::getIfUnique, Clock.systemUTC());
    }

    /**
     * The measurements Contexa starts by itself, of the version that decides outside the release gate
     * and of the version in use with no measurement; the servers of one database decide them under the lock store of
     * the scheduled work of Contexa, so one of them starts each.
     */
    @Bean(name = "contexaQualityAutoMeasurement", destroyMethod = "close")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, PromptQualityCases.class})
    public QualityAutoMeasurement qualityAutoMeasurement(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                         PromptVersionService versions,
                                                         PromptQualityCases contexaPromptQualityCases,
                                                         ObjectProvider<PromptQualityMeasurements> measurements,
                                                         ObjectProvider<PromptBundleSelector> selector,
                                                         QualityShippedMeasurements contexaQualityShippedMeasurements,
                                                         PqaOssQualityProperties properties,
                                                         BeanFactory beanFactory) {
        QualityAutoMeasurement auto = new QualityAutoMeasurement(() -> jdbcTemplate, versions, contexaPromptQualityCases,
                measurements::getIfAvailable, new JdbcPromptVersionCatalog(versions, () -> jdbcTemplate,
                selector::getIfUnique), contexaQualityShippedMeasurements,
                contexaLock(beanFactory, QualityAutoMeasurement.LOCK_NAME));
        auto.setAutoMeasureEnabled(properties.getAutoMeasure().isEnabled());
        return auto;
    }

    /**
     * The version in use measured again on schedule and when the model setting changed, compared
     * with its measurement before once done; one server runs each under the lock store of the scheduled work.
     */
    @Bean(name = "contexaQualityScheduledMeasurement")
    @ConditionalOnMissingBean
    @ConditionalOnBean(QualityAutoMeasurement.class)
    public QualityScheduledMeasurement qualityScheduledMeasurement(
            @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
            QualityAutoMeasurement contexaQualityAutoMeasurement, ObjectProvider<PromptQualityMeasurements> measurements,
            PromptQualityCases contexaPromptQualityCases, PqaOssQualityProperties properties,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        QualityScheduledMeasurement scheduled = new QualityScheduledMeasurement(() -> jdbcTemplate,
                contexaQualityAutoMeasurement, measurements::getIfAvailable, contexaPromptQualityCases,
                properties.getRemeasure().getCron(), properties.getGate().getSignificance(), objectMapper,
                Clock.systemUTC());
        scheduled.setAutoRemeasureEnabled(properties.getRemeasure().isEnabled());
        return scheduled;
    }

    /**
     * The data of the state of quality: the latest measurement of the version in use, its operation
     * metrics beside those of the version it replaced, and what there is to check, among it the decisions this server
     * did not seal since it started (the capture's full queue and the sampling's daily limit).
     */
    @Bean(name = "contexaPromptQualityStatus")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, PromptQualityCases.class})
    public PromptQualityStatus promptQualityStatus(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                   PromptVersionService versions,
                                                   PromptQualityCases contexaPromptQualityCases,
                                                   ObjectProvider<PromptQualityMeasurements> measurements,
                                                   ObjectProvider<QualityScheduledMeasurement> scheduled,
                                                   ObjectProvider<PromptBundleSelector> selector,
                                                   ObjectProvider<ZeroTrustConsoleService> console,
                                                   ObjectProvider<ZeroTrustDecisionRecords> decisions,
                                                   ObjectProvider<SealedEvidenceCaptureHandler> captureHandler,
                                                   ObjectProvider<SealedEvidenceCaptureSampling> captureSampling) {
        return new PromptQualityStatus(versions, new JdbcPromptVersionCatalog(versions, () -> jdbcTemplate,
                selector::getIfUnique), contexaPromptQualityCases, measurements::getIfAvailable,
                scheduled::getIfAvailable, console::getIfAvailable, decisions::getIfAvailable,
                () -> sealMisses(captureHandler.getIfUnique(), captureSampling.getIfUnique()));
    }

    /**
     * The decisions this server did not seal since it started, as the capture and its sampling count
     * them in memory; null where nothing here seals decisions.
     */
    private static PromptQualityStatus.SealMisses sealMisses(SealedEvidenceCaptureHandler handler,
                                                             SealedEvidenceCaptureSampling sampling) {
        DecisionPriorityCaptureSampling priority = sampling instanceof DecisionPriorityCaptureSampling found
                ? found : null;
        if (handler == null && priority == null) {
            return null;
        }
        return new PromptQualityStatus.SealMisses(handler != null ? handler.rejectedCaptures() : 0L,
                priority != null ? priority.notSealedOverLimit() : 0L);
    }

    /**
     * The quality report of a scope over a period, in one bundle: the measurements, the case set
     * versions, the operation metrics, the overturned decisions and the changes and approvals, masked as it is read.
     * The comparisons with the versions before the version in use are those of the quality gate, with its thresholds.
     */
    @Bean(name = "contexaPromptQualityReports")
    @ConditionalOnMissingBean
    @ConditionalOnBean({PromptVersionService.class, PromptQualityCases.class, PromptQualityStatus.class,
            QualityGateSource.class})
    public PromptQualityReports promptQualityReports(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                     PromptVersionService versions,
                                                     PromptQualityCases contexaPromptQualityCases,
                                                     PromptQualityStatus contexaPromptQualityStatus,
                                                     ObjectProvider<PromptQualityMeasurements> measurements,
                                                     ObjectProvider<PromptQualityCauses> causes,
                                                     ObjectProvider<ZeroTrustConsoleService> console,
                                                     QualityGateSource qualityGateSource,
                                                     PqaOssQualityProperties properties, MessageSource messageSource,
                                                     @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new PromptQualityReports(() -> jdbcTemplate, versions, contexaPromptQualityCases,
                contexaPromptQualityStatus, measurements::getIfAvailable, causes::getIfAvailable,
                console::getIfAvailable, properties.getGate().policy(qualityGateSource), messageSource, objectMapper,
                Clock.systemUTC());
    }

    /**
     * Once the application is ready, the versions that decide outside the gate and the versions in
     * use with no measurement are measured, on the measurer's own thread.
     */
    @Bean(name = "contexaQualityAutoMeasurementStart")
    @ConditionalOnBean(QualityAutoMeasurement.class)
    public ApplicationListener<ApplicationReadyEvent> qualityAutoMeasurementStart(
            QualityAutoMeasurement contexaQualityAutoMeasurement,
            PqaOssQualityProperties properties) {
        return ready -> {
            if (!properties.getAutoMeasure().isEnabled()) {
                log.info("[PromptQualityAutoMeasure] Startup automatic prompt-quality measurement is disabled "
                        + "(contexa.pqa.oss.quality.auto-measure.enabled=false) to prevent unannounced ~210+ LLM calls. "
                        + "Run measurements manually from the admin console or set auto-measure.enabled=true to opt in.");
                return;
            }
            contexaQualityAutoMeasurement.measureDecidingVersionsLater();
        };
    }

    /** The deletion of a person reaches the labelled cases whose decision is the person's. */
    @Bean(name = "contexaQualityCaseUserDeletionListener")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public QualityCaseUserDeletionListener qualityCaseUserDeletionListener(PromptQualityCases contexaPromptQualityCases) {
        return new QualityCaseUserDeletionListener(contexaPromptQualityCases);
    }

    /**
     * The decisions of the operation made cases, from the decision detail with their evaluation and
     * from a trial whose two versions decided them differently, always from their seal; the evaluation and the case
     * are kept in one transaction of Contexa's own.
     */
    @Bean(name = "contexaQualityCasePromotions")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    @ConditionalOnSingleCandidate(SealedEvidencePackageRepository.class)
    public QualityCasePromotions qualityCasePromotions(@Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                       PromptQualityCases contexaPromptQualityCases,
                                                       SealedEvidencePackageRepository sealedEvidencePackageRepository,
                                                       ObjectProvider<ZeroTrustDecisionRecords> decisions,
                                                       ObjectProvider<PromptVersionTrials> trials,
                                                       @Qualifier("contexaTransactionManager")
                                                       ObjectProvider<PlatformTransactionManager> transactionManager) {
        PlatformTransactionManager manager = transactionManager.getIfAvailable();
        return new QualityCasePromotions(() -> jdbcTemplate, contexaPromptQualityCases,
                sealedEvidencePackageRepository, decisions.getIfAvailable(), trials::getIfAvailable,
                manager != null ? new TransactionTemplate(manager) : null);
    }

    @Bean(name = "contexaPromptVersionConsole")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionService.class)
    public PromptVersionConsole promptVersionConsole(PromptVersionService versions,
                                                     ObjectProvider<PromptVersionTrials> trials,
                                                     ObjectProvider<PromptBundleSelector> selector,
                                                     @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                     ObjectProvider<JdbcPromptReleaseQueryService> releases,
                                                     ObjectProvider<PromptGovernanceReleaseGateService> gate,
                                                     ObjectProvider<PromptGovernanceRuntimeCacheInvalidationService> invalidation,
                                                     ObjectProvider<PromptBundleRollbackService> rollbacks,
                                                     ObjectProvider<JdbcPromptInspectionQueries> sealed,
                                                     ObjectProvider<ZeroTrustConsoleService> decisions,
                                                     ObjectProvider<PromptVersionFolderScanner> folder,
                                                     ObjectProvider<PromptVersionLengthLimits> limits,
                                                     ObjectProvider<PromptVersionAudit> audit, Environment environment,
                                                     ObjectProvider<VersionedPrompts> versionedPrompts,
                                                     ObjectProvider<SealedDecisionReplays> replays,
                                                     ObjectProvider<PromptQualityMeasurements> measurements,
                                                     ObjectProvider<QualityAutoMeasurement> autoMeasurement,
                                                     ObjectProvider<QualityGateSource> gateSources) {
        PromptVersionConsole console = new PromptVersionConsole(versions, trials::getIfAvailable, selector::getIfUnique, () -> jdbcTemplate,
                releases::getIfAvailable, gate::getIfAvailable, invalidation::getIfAvailable, rollbacks::getIfAvailable,
                sealed::getIfAvailable, decisions::getIfAvailable, folder::getIfAvailable,
                environment.getProperty("contexa.prompt.versions.directory"),
                () -> {
                    PromptVersionLengthLimits limit = limits.getIfAvailable();
                    return limit != null ? limit.get() : null;
                },
                audit.getIfAvailable(PromptVersionAudit::none), Clock.systemUTC());
        // The prompts other than the security decision show their finished prompt with an example input.
        console.setVersionedPrompts(versionedPrompts.getIfAvailable());
        // "Save and measure" measures on the case set the measurements of the scope run on.
        console.setMeasureStarter(() -> {
            PromptQualityMeasurements runner = measurements.getIfAvailable();
            QualityAutoMeasurement sets = autoMeasurement.getIfAvailable();
            return runner == null || sets == null ? null : (scope, prompt, number, actor) -> {
                try {
                    return runner.start(scope, prompt, number, sets.caseSet(scope, prompt).id(), null, actor);
                }
                catch (PromptQualityMeasurements.RefusedException refused) {
                    throw new PromptVersionConsole.RefusedException("MEASURE_" + refused.refusal().name());
                }
            };
        });
        // The confirmation names the case set, the models and a measurement that runs beside the
        // verdict of the quality gate, as the store of measurements the gate reads has them.
        console.setQualityDetails(() -> gateSources.getIfUnique() instanceof MeasuredQualityGateSource source
                ? source::details : null);
        // The finished prompt draws the latest sealed decision again with the version, as a replay does.
        // Beside it, the state of the sealed package, as a replay tells it.
        console.setSealedDrawing(() -> {
            SealedDecisionReplays drawing = replays.getIfAvailable();
            return drawing == null ? null : new PromptVersionConsole.SealedDrawing() {
                @Override
                public Optional<String> userPrompt(String packageId, String version) {
                    return drawing.drawPackage(packageId, version).map(drawn -> drawn.drawing().userPrompt());
                }

                @Override
                public Optional<String> integrity(String packageId) {
                    return drawing.integrity(packageId).map(Enum::name);
                }
            };
        });
        return console;
    }

    @Bean(name = "contexaPromptVersionConsoleController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionConsole.class)
    public PromptVersionConsoleController promptVersionConsoleController(PromptVersionConsole console,
                                                                         MessageSource messageSource,
                                                                         @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new PromptVersionConsoleController(console, messageSource, objectMapper);
    }

    /**
     * The counts beside the menus of the bar on top of the screens of the prompt quality assurance
     * group, read from the services of the screens when a page draws the bar; each service may be absent.
     */
    @Bean(name = "contexaPromptQualityNavCounts")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionService.class)
    public PromptQualityNavCounts promptQualityNavCounts(ObjectProvider<PromptQualityCases> cases,
                                                         ObjectProvider<PromptQualityMeasurements> measurements,
                                                         ObjectProvider<PromptVersionTrials> trials,
                                                         ObjectProvider<PromptVersionService> versions,
                                                         ObjectProvider<SealedEvidencePackageRepository> sealed) {
        return new PromptQualityNavCounts(cases::getIfAvailable, measurements::getIfAvailable, trials::getIfAvailable,
                versions::getIfAvailable, sealed::getIfUnique, Clock.systemUTC());
    }

    /** The menu bar for every page of the group, so a screen only calls the bar fragment. */
    @Bean(name = "contexaPromptQualityNavAdvice")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityNavCounts.class)
    public PromptQualityNavAdvice promptQualityNavAdvice(PromptQualityNavCounts contexaPromptQualityNavCounts,
                                                         ObjectProvider<SealedEvidenceController> sealedEvidence) {
        return new PromptQualityNavAdvice(contexaPromptQualityNavCounts,
                () -> sealedEvidence.stream().findAny().isPresent());
    }

    /** The screens of the labelled cases and of measure and compare. */
    @Bean(name = "contexaPromptQualityPageController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptVersionService.class)
    public PromptQualityPageController promptQualityPageController(MessageSource messageSource,
                                                                   @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
                                                                   ObjectProvider<PromptQualityCauseScreen> causes) {
        // The tab of the causes counts the wrong answers of the measurement of the page.
        return new PromptQualityPageController(messageSource, objectMapper, (view, scope, measureId) -> {
            PromptQualityCauseScreen screen = "causes".equals(view) ? causes.getIfAvailable() : null;
            return screen != null ? screen.count(scope, measureId) : null;
        });
    }

    /**
     * What the screen of the labelled cases shows, from the cases, the measurements, the resource
     * classes and the version in use; the targets of roots and the level of the comparisons are the gate's settings.
     */
    @Bean(name = "contexaPromptQualityCaseScreen")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public PromptQualityCaseScreen promptQualityCaseScreen(PromptQualityCases contexaPromptQualityCases,
                                                           ObjectProvider<PromptQualityMeasurements> measurements,
                                                           ObjectProvider<PromptQualityResourceClasses> classes,
                                                           ObjectProvider<PromptVersionConsole> console,
                                                           ObjectProvider<QualityCasePromotions> promotions,
                                                           PqaOssQualityProperties properties) {
        return new PromptQualityCaseScreen(contexaPromptQualityCases, measurements::getIfAvailable,
                classes::getIfAvailable, console::getIfAvailable, promotions::getIfAvailable,
                properties.getGate().settings(), Clock.systemUTC());
    }

    /** The JSON of the screen of the labelled cases. */
    @Bean(name = "contexaPromptQualityCaseApiController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCaseScreen.class)
    public PromptQualityCaseApiController promptQualityCaseApiController(
            PromptQualityCaseScreen contexaPromptQualityCaseScreen) {
        return new PromptQualityCaseApiController(contexaPromptQualityCaseScreen);
    }

    /**
     * What the screen of measure and compare shows, from the measurements, the cases, the
     * resource classes, what the quality gate reads, the versions and the trials on the latest sealed decisions.
     */
    @Bean(name = "contexaPromptQualityMeasureScreen")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public PromptQualityMeasureScreen promptQualityMeasureScreen(PromptQualityCases contexaPromptQualityCases,
                                                                 ObjectProvider<PromptQualityMeasurements> measurements,
                                                                 ObjectProvider<PromptQualityResourceClasses> classes,
                                                                 ObjectProvider<QualityGateSource> gateSources,
                                                                 ObjectProvider<PromptVersionConsole> console,
                                                                 ObjectProvider<PromptVersionService> versions,
                                                                 ObjectProvider<PromptVersionTrials> trials,
                                                                 @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new PromptQualityMeasureScreen(measurements::getIfAvailable, contexaPromptQualityCases,
                classes::getIfAvailable, gateSources::getIfUnique, console::getIfAvailable, versions::getIfAvailable,
                trials::getIfAvailable, objectMapper, Clock.systemUTC());
    }

    /** The JSON of the screen of measure and compare. */
    @Bean(name = "contexaPromptQualityMeasureApiController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityMeasureScreen.class)
    public PromptQualityMeasureApiController promptQualityMeasureApiController(
            PromptQualityMeasureScreen contexaPromptQualityMeasureScreen) {
        return new PromptQualityMeasureApiController(contexaPromptQualityMeasureScreen);
    }

    /**
     * The view of the wrong cases and their causes under measure and compare, from the measurements,
     * the causes of the wrong answers and the cases they ran on.
     */
    @Bean(name = "contexaPromptQualityCauseScreen")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public PromptQualityCauseScreen promptQualityCauseScreen(PromptQualityCases contexaPromptQualityCases,
                                                             ObjectProvider<PromptQualityMeasurements> measurements,
                                                             ObjectProvider<PromptQualityCauses> causes,
                                                             @Qualifier("contexaJdbcTemplate") JdbcTemplate jdbcTemplate,
                                                             @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new PromptQualityCauseScreen(measurements::getIfAvailable, causes::getIfAvailable,
                contexaPromptQualityCases, () -> jdbcTemplate, objectMapper, Clock.systemUTC());
    }

    /** The JSON of the view of the causes and the change of a cause. */
    @Bean(name = "contexaPromptQualityCauseApiController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCauseScreen.class)
    public PromptQualityCauseApiController promptQualityCauseApiController(
            PromptQualityCauseScreen contexaPromptQualityCauseScreen) {
        return new PromptQualityCauseApiController(contexaPromptQualityCauseScreen);
    }

    /**
     * A sealed decision the two versions of a trial decided differently made a case in the result of
     * the trial; refused as unavailable when the cases are not here.
     */
    @Bean(name = "contexaQualityCasePromotionController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public QualityCasePromotionController qualityCasePromotionController(
            ObjectProvider<QualityCasePromotions> promotions) {
        return new QualityCasePromotionController(promotions::getIfAvailable);
    }

    /**
     * A decision evaluated and made a case in one step in the decision detail of the Zero Trust
     * console; refused as unavailable when the cases are not here.
     */
    @Bean(name = "contexaQualityCaseDecisionController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityCases.class)
    public QualityCaseDecisionController qualityCaseDecisionController(
            ObjectProvider<QualityCasePromotions> promotions) {
        return new QualityCaseDecisionController(promotions::getIfAvailable);
    }

    /** The screen of the state of quality and the data it draws. */
    @Bean(name = "contexaPromptQualityStatusController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityStatus.class)
    public PromptQualityStatusController promptQualityStatusController(
            PromptQualityStatus contexaPromptQualityStatus, MessageSource messageSource,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
            ObjectProvider<SealedEvidenceController> sealedEvidence) {
        return new PromptQualityStatusController(contexaPromptQualityStatus, messageSource, objectMapper,
                () -> sealedEvidence.stream().findAny().isPresent());
    }

    /** The quality report downloaded from the head of the state of quality. */
    @Bean(name = "contexaPromptQualityReportController")
    @ConditionalOnMissingBean
    @ConditionalOnBean(PromptQualityReports.class)
    public PromptQualityReportController promptQualityReportController(
            PromptQualityReports contexaPromptQualityReports) {
        return new PromptQualityReportController(contexaPromptQualityReports);
    }
}
