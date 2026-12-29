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

import io.contexa.contexacore.autonomous.agent.AgentLearningControl;
import io.contexa.contexacore.autonomous.agent.DelegationPurgeContributor;
import io.contexa.contexacore.autonomous.agent.DelegationRegistry;
import io.contexa.contexacore.autonomous.agent.InMemoryDelegationRegistry;
import io.contexa.contexacore.autonomous.agent.RegistryDelegationRecordLookup;
import io.contexa.contexacore.autonomous.company.CompanyRecordStore;
import io.contexa.contexacore.autonomous.company.CompanyRecordsContextProvider;
import io.contexa.contexacore.autonomous.company.CompanyRecordsPurgeContributor;
import io.contexa.contexacore.autonomous.company.InMemoryCompanyRecordStore;
import io.contexa.contexacore.std.llm.gate.ModelServerGates;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.store.SessionRecordsIdChangeListener;
import io.contexa.contexacore.autonomous.event.support.EventTimeZoneRegistrar;
import io.contexa.contexacore.autonomous.service.AuthorizationDenialRecorder;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.autonomous.service.LearningPromotionService;
import io.contexa.contexacore.autonomous.service.RecordedDecisionLearning;
import io.contexa.contexacore.autonomous.service.LearningStoreRejectionPolicy;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.autoconfigure.core.infra.StandaloneEnforcementStateWarning;
import io.contexa.autoconfigure.core.infra.StandaloneLearningStateWarning;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.autonomous.SecurityEventProcessor;
import io.contexa.contexacore.autonomous.SecurityPlaneAgent;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.security.subject.AgentClientDirectory;
import io.contexa.contexacommon.security.bridge.runtime.RequestPathDatabaseGuard;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.audit.AuditPersistenceListener;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.audit.UndecidedCallsAudit;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.AgentRegistry;
import io.contexa.contexacore.autonomous.baseline.LearningSubject;
import io.contexa.contexacore.autonomous.service.ChangedContextCoordinationStore;
import io.contexa.contexacore.autonomous.service.RedisChangedContextCoordinationStore;
import io.contexa.contexacore.autonomous.service.RestrictionRestorer;
import org.springframework.jdbc.core.JdbcOperations;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Locale;
import java.util.Map;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.context.*;
import io.contexa.contexacore.autonomous.event.SecurityEventCollector;
import io.contexa.contexacore.autonomous.event.listener.ZeroTrustEventListener;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.execution.DelegatedExecutionFingerprintService;
import io.contexa.contexacore.autonomous.execution.ZeroTrustChallengeFlowStarter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import io.contexa.contexacore.autonomous.execution.ZeroTrustEnforcementExceptionResolver;
import io.contexa.contexacore.autonomous.execution.ZeroTrustExceptionHandler;
import io.contexa.contexacore.autonomous.handler.handler.AuditingHandler;
import io.contexa.contexacore.autonomous.handler.handler.SecurityDecisionEnforcementHandler;
import io.contexa.contexacore.autonomous.repository.*;
import io.contexa.contexacore.autonomous.saas.*;
import io.contexa.contexacore.autonomous.processor.ColdPathEventProcessor;
import io.contexa.contexacore.autonomous.service.AdminOverrideService;
import io.contexa.contexacore.autonomous.service.IForceLogoutService;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptorResolver;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelector;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionStore;
import io.contexa.contexacore.std.pipeline.PipelineOrchestrator;
import io.contexa.contexacore.std.llm.client.StructuredOutputCapabilityRegistry;
import org.springframework.lang.Nullable;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.service.NewContextDecisionLimit;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.autonomous.service.DeletedAccountWriteFence;
import io.contexa.contexacore.autonomous.service.UserAccountChangeListener;
import io.contexa.contexacore.autonomous.service.UserAccountDeletionListener;
import io.contexa.contexacore.autonomous.service.UserEngineStatePurger;
import io.contexa.contexacommon.repository.BridgeUserProfileRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.repository.UserRolePermissionRepository;
import io.contexa.contexacore.autonomous.service.BridgeMirrorUserStatePurgeContributor;
import org.springframework.transaction.PlatformTransactionManager;
import io.contexa.contexacore.autonomous.service.UserStatePurgeContributor;
import io.contexa.contexacore.autonomous.service.impl.SecurityMonitoringService;
import io.contexa.contexacore.autonomous.service.impl.SoarContextProviderImpl;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.autonomous.store.ExpiringStateStore;
import io.contexa.contexacore.autonomous.store.InMemoryStateSweeper;
import io.contexa.contexacore.autonomous.store.InMemorySecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.RedisSecurityContextDataStore;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.cache.VectorStoreCacheLayer;
import io.contexa.contexacore.autonomous.tiered.service.SecurityDecisionPostProcessor;
import io.contexa.contexacore.autonomous.tiered.strategy.AbstractTieredStrategy;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer1ContextualStrategy;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer2ExpertStrategy;
import io.contexa.contexacore.autonomous.tiered.util.SecurityEventEnricher;
import io.contexa.contexacore.autonomous.utils.InMemoryThreatScoreUtil;
import io.contexa.contexacore.autonomous.utils.RedisQueryReferenceKeySynchronizer;
import io.contexa.contexacore.autonomous.utils.RedisThreatScoreUtil;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ThreatScoreUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.autonomous.baseline.BaselineLearningService;
import io.contexa.contexacore.autonomous.baseline.store.BaselineDataStore;
import io.contexa.contexacore.autonomous.baseline.store.InMemoryBaselineDataStore;
import io.contexa.contexacore.autonomous.baseline.store.RedisBaselineDataStore;
import io.contexa.contexacore.infra.ContexaVirtualThreads;
import io.contexa.contexacore.infra.lock.DistributedLockService;
import io.contexa.contexacore.infra.lock.InMemoryDistributedLockService;
import io.contexa.contexacore.infra.redis.RedisDistributedLockService;
import io.contexa.contexacore.monitoring.ai.AiSecurityDecisionObservationWriter;
import io.contexa.contexacore.properties.*;
import io.contexa.contexacore.soar.approval.ApprovalService;
import io.contexa.contexacore.std.labs.behavior.BehaviorVectorService;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import io.contexa.contexacore.std.rag.properties.PgVectorStoreProperties;
import io.contexa.contexacore.std.rag.service.PgVectorSearchSettings;
import io.contexa.contexacore.std.rag.service.UnifiedVectorService;
import io.contexa.contexacore.std.security.PromptContextAuthorizationService;
import io.contexa.contexacore.std.security.PromptSafetyGuardService;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import io.contexa.contexacore.autonomous.context.inference.ObjectiveDriftEvaluator;
import io.contexa.contexacore.autonomous.execution.ObjectiveContractSource;
import io.contexa.contexacore.autonomous.execution.ObjectiveResourceCompatibilityCatalog;
import java.util.ArrayList;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Lazy;
import org.springframework.core.env.Environment;
import org.springframework.data.redis.core.RedisTemplate;
import io.contexa.contexacore.autonomous.agent.EnumerationDetector;
import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import io.contexa.contexacore.autonomous.agent.LlmBudgetGuard;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.web.servlet.HandlerExceptionResolver;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import io.contexa.contexacore.autonomous.context.collector.DefaultProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.DefaultRoleScopeCollector;
import io.contexa.contexacore.autonomous.context.collector.DefaultSessionNarrativeCollector;
import io.contexa.contexacore.autonomous.context.collector.ProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.RoleScopeCollector;
import io.contexa.contexacore.autonomous.context.collector.SessionNarrativeCollector;
import io.contexa.contexacore.autonomous.agent.ActiveAgentList;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.AgentRegistry;
import io.contexa.contexacore.autonomous.agent.RegistryAgentClientDirectory;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentRegistryRecorder;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.context.enricher.AuthenticationContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.AuthorizationSnapshotProvider;
import io.contexa.contexacore.autonomous.context.enricher.DelegationContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.DelegationRecordLookup;
import io.contexa.contexacore.autonomous.context.enricher.FrictionContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.OrganizationContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.PeerCohortContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.ReasoningMemoryContextProvider;
import io.contexa.contexacore.autonomous.context.enricher.RecordedDelegationContextProvider;
import io.contexa.contexacore.autonomous.context.inference.ContextCoverageEvaluator;
import io.contexa.contexacore.autonomous.context.inference.MetadataObservedScopeInferenceService;
import io.contexa.contexacore.autonomous.context.inference.ObservedScopeInferenceService;
import io.contexa.contexacore.autonomous.context.prompt.PromptContextComposer;
import io.contexa.contexacore.autonomous.context.prompt.PromptRuntimeGovernanceRuleProvider;
import io.contexa.contexacore.autonomous.context.prompt.PromptSlotPlanProvider;
import io.contexa.contexacore.autonomous.context.prompt.PromptSlotRenderer;
import io.contexa.contexacore.autonomous.context.registry.InMemoryResourceContextRegistry;
import io.contexa.contexacore.autonomous.context.registry.ProtectableResourceContextScanner;
import io.contexa.contexacore.autonomous.context.registry.ResourceContextRegistry;
import io.contexa.contexacore.properties.EvidenceSigningProperties;
import io.contexa.contexacore.verification.evidence.EvidenceSigner;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacore.autonomous.agent.AgentAllowReuse;
import io.contexa.contexacore.autonomous.agent.AgentAllowReuseStore;
import io.contexa.contexacore.autonomous.agent.AgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlights;
import io.contexa.contexacore.autonomous.agent.AgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentAllowReuseStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentCallGuardStore;
import io.contexa.contexacore.autonomous.agent.RedisAgentDecisionFlightsStore;
import io.contexa.contexacore.autonomous.service.NewContextDecisionLimitStore;
import io.contexa.contexacore.autonomous.service.RedisNewContextDecisionLimitStore;
import io.contexa.contexacore.autonomous.service.QueuedAgentEventRecheck;
import io.contexa.contexacore.autonomous.service.SessionRecordingLine;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;

@AutoConfiguration
@AutoConfigureAfter(name = {
        "io.contexa.autoconfigure.core.llm.CoreLLMTieredAutoConfiguration",
        "io.contexa.autoconfigure.core.rag.CoreRAGAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration",
        "io.contexa.contexacommon.config.redis.CommonRedisAutoConfiguration"
})
@ConditionalOnProperty(prefix = "contexa.autonomous", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties({
        ContexaProperties.class,
        SecurityPlaneProperties.class,
        SecurityEventProperties.class,
        SecurityZeroTrustProperties.class,
        SecuritySessionProperties.class,
        SecurityColdPathProperties.class,
        SecurityKafkaProperties.class,
        SecurityRedisProperties.class,
        SecurityRouterProperties.class,
        SecurityPipelineProperties.class,
        TieredStrategyProperties.class,
        ContexaRagProperties.class,
        EvidenceSigningProperties.class
})
public class CoreAutonomousAutoConfiguration {

    public CoreAutonomousAutoConfiguration() {
    }

    /**
     * Binds the trusted proxy settings to the context binding hash so that filters, handlers and
     * repositories resolve the client IP exactly as the security event publisher does. The binding
     * is created eagerly because no other bean depends on it.
     */
    @Bean("contexaClientIpResolutionBinding")
    @Lazy(false)
    @ConditionalOnMissingBean(name = "contexaClientIpResolutionBinding")
    public DisposableBean contexaClientIpResolutionBinding(TieredStrategyProperties tieredStrategyProperties) {
        SessionFingerprintUtil.bindClientIpResolution(tieredStrategyProperties);
        return () -> SessionFingerprintUtil.unbindClientIpResolution(tieredStrategyProperties);
    }

    /**
     * Binds whether every spelling of a name reads one decision, for the stores and the signals that key by user.
     * The binding is created eagerly because no other bean depends on it.
     */
    @Bean("contexaUserKeyBinding")
    @Lazy(false)
    @ConditionalOnMissingBean(name = "contexaUserKeyBinding")
    public DisposableBean contexaUserKeyBinding(SecurityZeroTrustProperties securityZeroTrustProperties) {
        ZeroTrustUserKey.bind(securityZeroTrustProperties);
        return () -> ZeroTrustUserKey.unbind(securityZeroTrustProperties);
    }

    /**
     * Tells the decision store what a stored ESCALATE ends as, whichever store the application runs on: one it declares
     * itself as well as the built-in ones. The binding is created eagerly because no other bean depends on it.
     */
    @Bean("contexaEscalateTerminalActionBinding")
    @Lazy(false)
    @ConditionalOnMissingBean(name = "contexaEscalateTerminalActionBinding")
    public SmartInitializingSingleton contexaEscalateTerminalActionBinding(
            ObjectProvider<ZeroTrustActionRepository> actionRepository,
            TieredStrategyProperties tieredStrategyProperties) {
        return () -> actionRepository.ifAvailable(repository -> repository.setEscalateTerminalAction(
                tieredStrategyProperties.getLayer2().escalateTerminalAction()));
    }

    @Bean(name = "contexaBaselineLearningService")
    @ConditionalOnMissingBean
    public BaselineLearningService baselineLearningService(
            BaselineDataStore contexaBaselineDataStore,
            SecurityZeroTrustProperties zeroTrustProperties,
            ObjectProvider<DistributedLockService> lockServiceProvider,
            ObjectProvider<SecurityContextDataStore> contextDataStoreProvider) {
        BaselineLearningService service = new BaselineLearningService(contexaBaselineDataStore, zeroTrustProperties);
        // The personal and organization baseline updates run under the configured lock service.
        service.setLockService(lockServiceProvider.getIfAvailable());
        // A quarantined agent's baseline is neither learned nor read.
        SecurityContextDataStore contextDataStore = contextDataStoreProvider.getIfAvailable();
        if (contextDataStore != null) {
            service.setLearningQuarantine(subject -> AgentLearningControl.learningQuarantined(contextDataStore,
                    subject));
        }
        return service;
    }

    @Bean(name = "contexaSecurityEventEnricher")
    @ConditionalOnMissingBean
    public SecurityEventEnricher securityEventEnricher() {
        return new SecurityEventEnricher();
    }

    @Bean(name = "contexaDelegatedExecutionFingerprintService")
    @ConditionalOnMissingBean
    public DelegatedExecutionFingerprintService delegatedExecutionFingerprintService() {
        return new DelegatedExecutionFingerprintService();
    }

    @Bean(name = "contexaResourceContextRegistry")
    @ConditionalOnMissingBean
    public ResourceContextRegistry resourceContextRegistry() {
        return new InMemoryResourceContextRegistry();
    }

    @Bean(name = "contexaProtectableResourceContextScanner")
    @ConditionalOnMissingBean
    public ProtectableResourceContextScanner protectableResourceContextScanner(
            ListableBeanFactory beanFactory, ResourceContextRegistry contexaResourceContextRegistry) {
        return new ProtectableResourceContextScanner(beanFactory, contexaResourceContextRegistry);
    }

    @Bean(name = "contexaContextCoverageEvaluator")
    @ConditionalOnMissingBean
    public ContextCoverageEvaluator contextCoverageEvaluator() {
        return new ContextCoverageEvaluator();
    }

    /**
     * An operator's quarantine, release and removal of what an agent, or a delegation, learned. The
     * decision records are reached through the past record lookup of the vector store when there is one.
     */
    @Bean(name = "contexaAgentLearningControl")
    @ConditionalOnMissingBean
    public AgentLearningControl agentLearningControl(ObjectProvider<SecurityContextDataStore> securityContextDataStore,
                                                     ObjectProvider<BaselineDataStore> baselineDataStoreProvider,
                                                     ObjectProvider<UnifiedVectorService> unifiedVectorServiceProvider) {
        return new AgentLearningControl(securityContextDataStore.getIfAvailable(), baselineDataStoreProvider.getIfAvailable(),
                () -> {
                    UnifiedVectorService vectors = unifiedVectorServiceProvider.getIfAvailable();
                    return vectors != null ? vectors.pastRecordQuery() : null;
                });
    }

    /** The agents Contexa knows; the database registry of the IAM module replaces this one when present. */
    @Bean(name = "contexaDefaultAgentRegistry")
    @ConditionalOnMissingBean(AgentRegistry.class)
    public AgentRegistry defaultAgentRegistry() {
        return new InMemoryAgentRegistry();
    }

    /**
     * The approved agents in service, in memory, so that reading a request does not wait for the agent registry. It is
     * read before the web server takes a request, and again every few seconds for what another server changed. It is
     * declared before the directory it serves: an application that declares a directory of its own gets no list.
     */
    @Bean(name = "contexaActiveAgentList")
    @ConditionalOnMissingBean(AgentClientDirectory.class)
    public ActiveAgentList activeAgentList(AgentRegistry contexaAgentRegistry) {
        return new ActiveAgentList(contexaAgentRegistry);
    }

    /**
     * The approved agents, by the client their tokens are issued to. The resource server admits a client's own
     * token without a user account only for these, and the delegation stamp reads such a token as the agent's.
     */
    @Bean(name = "contexaAgentClientDirectory")
    @ConditionalOnMissingBean(AgentClientDirectory.class)
    public AgentClientDirectory agentClientDirectory(AgentRegistry contexaAgentRegistry,
                                                     ObjectProvider<RequestPathDatabaseGuard> contexaRequestPathDatabaseGuard,
                                                     ObjectProvider<ActiveAgentList> contexaActiveAgentList) {
        return new RegistryAgentClientDirectory(contexaAgentRegistry,
                contexaRequestPathDatabaseGuard.getIfAvailable(RequestPathDatabaseGuard::new),
                contexaActiveAgentList.getIfAvailable());
    }

    /** Every agent request reaches the registry. */
    @Bean(name = "contexaAgentRegistryRecorder")
    @ConditionalOnMissingBean
    public AgentRegistryRecorder agentRegistryRecorder(AgentRegistry contexaAgentRegistry,
                                                       SecurityZeroTrustProperties securityZeroTrustProperties) {
        return new AgentRegistryRecorder(contexaAgentRegistry,
                securityZeroTrustProperties.getAgent().getRegistryWriteInterval());
    }

    /**
     * The delegations Contexa keeps; the database registry of the IAM module replaces this one when
     * present.
     */
    @Bean(name = "contexaDefaultDelegationRegistry")
    @ConditionalOnMissingBean(DelegationRegistry.class)
    public DelegationRegistry defaultDelegationRegistry(SecurityZeroTrustProperties securityZeroTrustProperties) {
        return new InMemoryDelegationRegistry(securityZeroTrustProperties.getAgent().getDelegationMaxValidity(), null);
    }

    /**
     * Agent requests are decided with the delegations Contexa keeps; an application that keeps them in
     * its own system declares its own lookup instead.
     */
    @Bean(name = "contexaDelegationRecordLookup")
    @ConditionalOnMissingBean(DelegationRecordLookup.class)
    public DelegationRecordLookup delegationRecordLookup(DelegationRegistry contexaDelegationRegistry) {
        return new RegistryDelegationRecordLookup(contexaDelegationRegistry);
    }

    /** A deleted account's delegations go with it. */
    @Bean(name = "contexaDelegationPurgeContributor")
    @ConditionalOnMissingBean(DelegationPurgeContributor.class)
    public DelegationPurgeContributor delegationPurgeContributor(DelegationRegistry contexaDelegationRegistry) {
        return new DelegationPurgeContributor(contexaDelegationRegistry);
    }

    /**
     * The company records Contexa keeps; the database store of the IAM module replaces this one when
     * present, and an application whose records live elsewhere declares its own.
     */
    @Bean(name = "contexaDefaultCompanyRecordStore")
    @ConditionalOnMissingBean(CompanyRecordStore.class)
    public CompanyRecordStore defaultCompanyRecordStore() {
        return new InMemoryCompanyRecordStore();
    }

    /**
     * Every request a company rule covers is judged with the company records of the person who answers
     * for it; an application's own friction providers run beside it.
     */
    @Bean(name = "contexaCompanyRecordsContextProvider")
    @ConditionalOnMissingBean(CompanyRecordsContextProvider.class)
    public CompanyRecordsContextProvider companyRecordsContextProvider(CompanyRecordStore contexaCompanyRecordStore) {
        return new CompanyRecordsContextProvider(contexaCompanyRecordStore);
    }

    /** A deleted account's company records go with it. */
    @Bean(name = "contexaCompanyRecordsPurgeContributor")
    @ConditionalOnMissingBean(CompanyRecordsPurgeContributor.class)
    public CompanyRecordsPurgeContributor companyRecordsPurgeContributor(CompanyRecordStore contexaCompanyRecordStore) {
        return new CompanyRecordsPurgeContributor(contexaCompanyRecordStore);
    }

    /** The delegation record reaches every agent request. */
    @Bean(name = "contexaRecordedDelegationContextProvider")
    @ConditionalOnMissingBean(RecordedDelegationContextProvider.class)
    public RecordedDelegationContextProvider recordedDelegationContextProvider(DelegationRecordLookup contexaDelegationRecordLookup) {
        return new RecordedDelegationContextProvider(contexaDelegationRecordLookup);
    }

    @Bean(name = "contexaCanonicalSecurityContextProvider")
    @ConditionalOnMissingBean
    public CanonicalSecurityContextProvider canonicalSecurityContextProvider(
            ResourceContextRegistry contexaResourceContextRegistry,
            ContextCoverageEvaluator contexaContextCoverageEvaluator,
            ObjectProvider<AuthenticationContextProvider> authenticationContextProviders,
            ObjectProvider<AuthorizationSnapshotProvider> authorizationSnapshotProviders,
            ObjectProvider<OrganizationContextProvider> organizationContextProviders,
            ObjectProvider<DelegationContextProvider> delegationContextProviders,
            ObjectProvider<PeerCohortContextProvider> peerCohortContextProviders,
            ObjectProvider<FrictionContextProvider> frictionContextProviders,
            ObjectProvider<ReasoningMemoryContextProvider> reasoningMemoryContextProviders,
            ObjectProvider<SessionNarrativeCollector> sessionNarrativeCollector,
            ObjectProvider<ProtectableWorkProfileCollector> protectableWorkProfileCollector,
            ObjectProvider<RoleScopeCollector> roleScopeCollector,
            ObjectProvider<ObservedScopeInferenceService> observedScopeInferenceService,
            ObjectProvider<ObjectiveResourceCompatibilityCatalog> objectiveCatalog) {
        DefaultCanonicalSecurityContextProvider provider = new DefaultCanonicalSecurityContextProvider(
                contexaResourceContextRegistry,
                contexaContextCoverageEvaluator,
                authenticationContextProviders.orderedStream().toList(),
                authorizationSnapshotProviders.orderedStream().toList(),
                organizationContextProviders.orderedStream().toList(),
                delegationContextProviders.orderedStream().toList(),
                peerCohortContextProviders.orderedStream().toList(),
                frictionContextProviders.orderedStream().toList(),
                reasoningMemoryContextProviders.orderedStream().toList(),
                observedScopeInferenceService.getIfAvailable(),
                sessionNarrativeCollector.getIfAvailable(),
                protectableWorkProfileCollector.getIfAvailable(),
                roleScopeCollector.getIfAvailable());
        objectiveCatalog.ifAvailable(catalog -> provider.setObjectiveDriftEvaluator(new ObjectiveDriftEvaluator(catalog)));
        return provider;
    }

    /**
     * The objective contracts delegations are compared with: Contexa's own, the ones the application writes in
     * {@code contexa.security.zerotrust.agent.objective-contracts} and the ones its {@link ObjectiveContractSource} beans
     * declare (in that order, a later contract of the same family taking the earlier one's place).
     */
    @Bean(name = "contexaObjectiveResourceCompatibilityCatalog")
    @ConditionalOnMissingBean
    public ObjectiveResourceCompatibilityCatalog objectiveResourceCompatibilityCatalog(
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<ObjectiveContractSource> objectiveContractSources) {
        List<ObjectiveResourceCompatibilityCatalog.ObjectiveContractDefinition> contracts =
                new ArrayList<>(securityZeroTrustProperties.getAgent().objectiveContractDefinitions());
        objectiveContractSources.orderedStream().forEach(source -> {
            if (source.objectiveContracts() != null) {
                contracts.addAll(source.objectiveContracts());
            }
        });
        return new ObjectiveResourceCompatibilityCatalog(contracts);
    }

    @Bean(name = "contexaObjectiveDriftEvaluator")
    @ConditionalOnMissingBean
    public ObjectiveDriftEvaluator objectiveDriftEvaluator(
            ObjectProvider<ObjectiveResourceCompatibilityCatalog> objectiveCatalog) {
        ObjectiveResourceCompatibilityCatalog catalog = objectiveCatalog.getIfAvailable();
        return catalog != null ? new ObjectiveDriftEvaluator(catalog) : new ObjectiveDriftEvaluator();
    }

    @Bean(name = "contexaPromptSafetyGuardService")
    @ConditionalOnMissingBean
    public PromptSafetyGuardService promptSafetyGuardService() {
        return new PromptSafetyGuardService();
    }

    @Bean(name = "contexaPromptContextComposer")
    @ConditionalOnMissingBean
    public PromptContextComposer promptContextComposer(ObjectProvider<PromptSlotPlanProvider> slotPlanProvider) {
        return new PromptContextComposer(
                new PromptSlotRenderer(),
                // The slot plans of the one dictionary the prompts are drawn with, unless the host gives its own.
                slotPlanProvider.getIfAvailable(SecurityDecisionPromptDictionary::v1SlotPlanProvider));
    }

    /** Where the context collectors stage a request's observations until its final decision commits them. */
    @Bean(name = "contexaContextObservationRecorder")
    @ConditionalOnMissingBean
    public ContextObservationRecorder contextObservationRecorder(SecurityContextDataStore dataStore) {
        return new ContextObservationRecorder(dataStore);
    }

    @Bean(name = "contexaSessionNarrativeCollector")
    @ConditionalOnMissingBean
    public SessionNarrativeCollector sessionNarrativeCollector(SecurityContextDataStore dataStore,
                                                               ContextObservationRecorder contexaContextObservationRecorder) {
        return new DefaultSessionNarrativeCollector(dataStore, contexaContextObservationRecorder);
    }

    @Bean(name = "contexaProtectableWorkProfileCollector")
    @ConditionalOnMissingBean
    public ProtectableWorkProfileCollector protectableWorkProfileCollector(
            SecurityContextDataStore dataStore, ContextObservationRecorder contexaContextObservationRecorder) {
        return new DefaultProtectableWorkProfileCollector(dataStore, contexaContextObservationRecorder);
    }

    @Bean(name = "contexaRoleScopeCollector")
    @ConditionalOnMissingBean
    public RoleScopeCollector roleScopeCollector(SecurityContextDataStore dataStore,
                                                 ContextObservationRecorder contexaContextObservationRecorder) {
        return new DefaultRoleScopeCollector(dataStore, contexaContextObservationRecorder);
    }

    @Bean(name = "contexaObservedScopeInferenceService")
    @ConditionalOnMissingBean
    public ObservedScopeInferenceService observedScopeInferenceService() {
        return new MetadataObservedScopeInferenceService();
    }


    @Bean(name = "contexaPromptContextAuthorizationService")
    @ConditionalOnMissingBean
    public PromptContextAuthorizationService promptContextAuthorizationService() {
        return new PromptContextAuthorizationService();
    }

    @Bean(name = "contexaSecurityDecisionStandardPromptTemplate")
    @ConditionalOnMissingBean
    public SecurityDecisionStandardPromptTemplate securityDecisionStandardPromptTemplate(
            SecurityEventEnricher contexaSecurityEventEnricher,
            TieredStrategyProperties tieredStrategyProperties,
            CanonicalSecurityContextProvider contexaCanonicalSecurityContextProvider,
            PromptContextComposer contexaPromptContextComposer,
            ObjectProvider<PromptGovernanceDescriptorResolver> promptGovernanceDescriptorResolver,
            ObjectProvider<PromptRuntimeGovernanceRuleProvider> promptRuntimeGovernanceRuleProvider,
            ObjectProvider<PromptBundleSelector> promptBundleSelector,
            ObjectProvider<PromptVersionStore> promptVersionStore,
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        // The version resolver of the console chooses the version of each decision; without a selector bean
        // the configured name runs (contexa.security.tiered.prompt-bundle.active).
        SecurityDecisionStandardPromptTemplate template = new SecurityDecisionStandardPromptTemplate(
                contexaSecurityEventEnricher,
                tieredStrategyProperties,
                contexaCanonicalSecurityContextProvider,
                contexaPromptContextComposer,
                promptGovernanceDescriptorResolver.getIfAvailable(PromptGovernanceDescriptorResolver::identity),
                promptRuntimeGovernanceRuleProvider.getIfAvailable(PromptRuntimeGovernanceRuleProvider::none),
                promptBundleSelector.getIfAvailable());
        // The versions are read from the database store, the product documents behind it; without
        // the store only the product documents are.
        template.setPromptVersionStore(promptVersionStore.getIfAvailable());
        // The system text states the minimum action rules the strategies check, with the host's settings;
        // the v1.0 text states them when the host enforces them, as the response check then holds an answer to them.
        template.setMinimumActionSettings(securityZeroTrustProperties.getMinimumAction().toRules(),
                securityZeroTrustProperties.getMinimumAction().getMode().name());
        return template;
    }

    /**
     * The executor of the learning writes. With no room, a decision document store the enforcement hands over under the
     * request's lock is left to the vector store retry; every other task runs on the caller as before.
     */
    @Bean(name = "contexaSecurityLearningPostProcessExecutor", destroyMethod = "shutdown", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaSecurityLearningPostProcessExecutor")
    public ExecutorService securityLearningPostProcessExecutor(Environment environment) {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                2,
                4,
                60L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(1000),
                ContexaVirtualThreads.factory(environment, "contexa-security-learning-",
                        namedThreadFactory("contexa-security-learning-")),
                new LearningStoreRejectionPolicy());
        // threads that have nothing to do are given back: the pool grows with the work and shrinks without it
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    @Bean(name = "contexaSecurityLearningService")
    @ConditionalOnMissingBean
    public SecurityLearningService securityLearningService(
            ObjectProvider<BaselineLearningService> baselineLearningServiceProvider,
            ObjectProvider<SecurityDecisionPostProcessor> postProcessorProvider,
            @Qualifier("contexaSecurityLearningPostProcessExecutor") ExecutorService contexaSecurityLearningPostProcessExecutor,
            ObjectProvider<ContextObservationRecorder> contextObservationRecorderProvider,
            ObjectProvider<DeletedAccountWriteFence> deletedAccountWriteFence) {
        SecurityLearningService service = new SecurityLearningService(
                baselineLearningServiceProvider.getIfAvailable(),
                postProcessorProvider.getIfAvailable(),
                contexaSecurityLearningPostProcessExecutor);
        // The analysis layers' decision documents are stored once the decision is enforced.
        service.setContextObservationRecorder(contextObservationRecorderProvider.getIfAvailable());
        // The late writes of a request whose account was deleted after it was taken in are discarded.
        service.setDeletedAccountWriteFence(deletedAccountWriteFence.getIfAvailable());
        return service;
    }
@Bean(name = "contexaAdminOverrideService")
    @ConditionalOnMissingBean
    public AdminOverrideService adminOverrideService(
            SecurityLearningService contexaSecurityLearningService,
            ZeroTrustActionRepository actionRedisRepository,
            DistributedLockService lockService,
            CentralAuditFacade contexaCentralAuditFacade,
            @Nullable DecisionFeedbackForwardingService decisionFeedbackForwardingService,
            @Nullable ThreatOutcomeForwardingService threatOutcomeForwardingService,
            BlockingSignalBroadcaster blockingSignalBroadcaster,
            ObjectProvider<ZeroTrustDecisionOutcomes> decisionOutcomes) {
        AdminOverrideService service = new AdminOverrideService(
                contexaSecurityLearningService,
                actionRedisRepository,
                lockService,
                contexaCentralAuditFacade,
                decisionFeedbackForwardingService,
                threatOutcomeForwardingService,
                blockingSignalBroadcaster
                );
        // A release or a kept block is recorded as the block decision's outcome.
        service.setDecisionOutcomes(decisionOutcomes.getIfAvailable());
        return service;
    }

    @Bean(name = "contexaCentralAuditFacade")
    @ConditionalOnMissingBean
    public CentralAuditFacade centralAuditFacade(
            AuditLogRepository auditLogRepository,
            ApplicationEventPublisher eventPublisher,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
            ObjectProvider<EvidenceSigner> evidenceSigner,
            @Qualifier("contexaTransactionManager") ObjectProvider<PlatformTransactionManager> contexaTransactionManager,
            @Qualifier("contexaJdbcTemplate") ObjectProvider<JdbcOperations> contexaJdbcTemplate) {
        CentralAuditFacade facade = new CentralAuditFacade(auditLogRepository, eventPublisher, objectMapper);
        // Decision records are signed and linked.
        evidenceSigner.ifAvailable(facade::setEvidenceSigner);
        PlatformTransactionManager txManager = contexaTransactionManager.getIfAvailable();
        JdbcOperations jdbc = contexaJdbcTemplate.getIfAvailable();
        if (txManager != null && jdbc != null) {
            facade.setDistributedSealSupport(txManager, jdbc);
        }
        return facade;
    }

    /**
     * The signer of decision records and sealed evidence, HMAC-SHA256 over the configured keys
     * ({@code contexa.security.evidence.signing}); an ephemeral key, reported, without one.
     */
    @Bean(name = "contexaEvidenceSigner")
    @ConditionalOnMissingBean
    public EvidenceSigner evidenceSigner(EvidenceSigningProperties properties) {
        return HmacEvidenceSigner.of(properties.getKeys(), properties.getActiveKeyId());
    }

    @Bean(name = "contexaAuditPersistenceListener")
    @ConditionalOnMissingBean
    public AuditPersistenceListener auditPersistenceListener(CentralAuditFacade contexaCentralAuditFacade,
                                                             ObjectProvider<ContexaStores> contexaStores,
                                                             Environment environment) {
        ContexaStores stores = contexaStores.getIfAvailable();
        return new AuditPersistenceListener(contexaCentralAuditFacade, stores != null ? stores.database() : null, null,
                environment);
    }

    @Bean(name = "contexaAuditingHandler")
    @ConditionalOnMissingBean
    public AuditingHandler auditingHandler(CentralAuditFacade contexaCentralAuditFacade) {
        return new AuditingHandler(contexaCentralAuditFacade);
    }

    @Bean(name = "contexaSoarContextProviderImpl")
    @ConditionalOnMissingBean
    public SoarContextProviderImpl soarContextProviderImpl(SecurityPlaneProperties securityPlaneProperties) {
        return new SoarContextProviderImpl(securityPlaneProperties);
    }

    @Bean(name = "contexaSecurityMonitoringService")
    @ConditionalOnMissingBean
    public SecurityMonitoringService securityMonitoringService(
            SecurityEventCollector eventCollector,
            SecurityPlaneProperties securityPlaneProperties,
            ObjectProvider<ZeroTrustCoverageCounter> coverageCounter) {
        SecurityMonitoringService service = new SecurityMonitoringService(eventCollector, securityPlaneProperties);
        service.setCoverageCounter(coverageCounter.getIfAvailable());
        return service;
    }

    @Bean(name = "contexaVectorStoreCacheLayer")
    @ConditionalOnMissingBean
    @ConditionalOnBean(name = "contexaVectorStore")
    public VectorStoreCacheLayer vectorStoreCacheLayer(
            @Qualifier("contexaVectorStore") VectorStore vectorStore,
            TieredStrategyProperties tieredStrategyProperties,
            ObjectProvider<PgVectorStoreProperties> pgVectorStoreProperties,
            @Qualifier("contexaPrimaryEmbeddingModel") ObjectProvider<EmbeddingModel> embeddingModelProvider) {
        return new VectorStoreCacheLayer(vectorStore, tieredStrategyProperties,
                new PgVectorSearchSettings(pgVectorStoreProperties.getIfAvailable(),
                        embeddingModelProvider.getIfAvailable()));
    }

    @Bean(name = "contexaLayer1RagRetrievalExecutor", destroyMethod = "shutdown", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaLayer1RagRetrievalExecutor")
    public ExecutorService layer1RagRetrievalExecutor(Environment environment) {
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                8,
                16,
                60L,
                TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(500),
                ContexaVirtualThreads.factory(environment, "contexa-layer1-rag-",
                        namedThreadFactory("contexa-layer1-rag-")),
                new ThreadPoolExecutor.AbortPolicy());
        // threads that have nothing to do are given back: the pool grows with the work and shrinks without it
        pool.allowCoreThreadTimeOut(true);
        return pool;
    }

    @Bean(name = "contexaContextualStrategy")
    @ConditionalOnMissingBean
    @ConditionalOnBean({UnifiedLLMOrchestrator.class, UnifiedVectorService.class, BehaviorVectorService.class, BaselineLearningService.class})
    public Layer1ContextualStrategy contextualStrategy(
            UnifiedVectorService contexaUnifiedVectorService,
            SecurityContextDataStore dataStore,
            SecurityEventEnricher contexaSecurityEventEnricher,
            SecurityDecisionStandardPromptTemplate contexaSecurityDecisionStandardPromptTemplate,
            BehaviorVectorService contexaBehaviorVectorService,
            BaselineLearningService contexaBaselineLearningService,
            SecurityLearningService contexaSecurityLearningService,
            ObjectProvider<SaasBaselineSeedService> baselineSeedService,
            ObjectProvider<SaasThreatIntelligenceService> threatIntelligenceService,
            ObjectProvider<SaasThreatKnowledgePackService> threatKnowledgePackService,
            ObjectProvider<SaasDetectionStrategyPackService> detectionStrategyPackService,
            ObjectProvider<PromptContextAuditRecorder> promptContextAuditRecorder,
            PromptContextAuthorizationService contexaPromptContextAuthorizationService,
            ObjectProvider<PipelineOrchestrator> pipelineOrchestrator,
            StructuredOutputCapabilityRegistry contexaStructuredOutputCapabilityRegistry,
            @Qualifier("contexaLayer1RagRetrievalExecutor") ExecutorService contexaLayer1RagRetrievalExecutor,
            TieredStrategyProperties tieredStrategyProperties,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<ModelSelectionStrategy> modelSelectionStrategy) {
        Layer1ContextualStrategy strategy = new Layer1ContextualStrategy(
                contexaUnifiedVectorService,
                dataStore,
                contexaSecurityEventEnricher,
                contexaSecurityDecisionStandardPromptTemplate,
                contexaBehaviorVectorService,
                contexaBaselineLearningService,
                contexaSecurityLearningService,
                baselineSeedService.getIfAvailable(),
                threatIntelligenceService.getIfAvailable(),
                threatKnowledgePackService.getIfAvailable(),
                detectionStrategyPackService.getIfAvailable(),
                contexaPromptContextAuthorizationService,
                promptContextAuditRecorder.getIfAvailable(),
                pipelineOrchestrator.getIfAvailable(),
                tieredStrategyProperties,
                contexaStructuredOutputCapabilityRegistry,
                contexaLayer1RagRetrievalExecutor);
        applyMinimumActionSettings(strategy, securityZeroTrustProperties);
        strategy.setModelSelectionStrategy(modelSelectionStrategy::getIfAvailable);
        return strategy;
    }

    /** The host's minimum-action rule settings for a security decision strategy. */
    private static void applyMinimumActionSettings(AbstractTieredStrategy strategy, SecurityZeroTrustProperties properties) {
        strategy.setMinimumActionSettings(properties.getMinimumAction().toRules(),
                properties.getMinimumAction().getMode().name());
    }

    private ThreadFactory namedThreadFactory(String prefix) {
        AtomicInteger threadNumber = new AtomicInteger(1);
        return runnable -> {
            Thread thread = new Thread(runnable);
            thread.setName(prefix + threadNumber.getAndIncrement());
            return thread;
        };
    }

    @Bean(name = "contexaExpertStrategy")
    @ConditionalOnMissingBean
    @ConditionalOnBean({UnifiedLLMOrchestrator.class, UnifiedVectorService.class, BehaviorVectorService.class, BaselineLearningService.class})
    public Layer2ExpertStrategy expertStrategy(
            @Autowired(required = false) ApprovalService approvalService,
            SecurityContextDataStore dataStore,
            SecurityEventEnricher contexaSecurityEventEnricher,
            SecurityDecisionStandardPromptTemplate contexaSecurityDecisionStandardPromptTemplate,
            UnifiedVectorService contexaUnifiedVectorService,
            BehaviorVectorService contexaBehaviorVectorService,
            BaselineLearningService contexaBaselineLearningService,
            TieredStrategyProperties tieredStrategyProperties,
            SecurityLearningService contexaSecurityLearningService,
            ObjectProvider<SaasBaselineSeedService> baselineSeedService,
            ObjectProvider<SaasThreatIntelligenceService> threatIntelligenceService,
            ObjectProvider<SaasThreatKnowledgePackService> threatKnowledgePackService,
            ObjectProvider<SaasDetectionStrategyPackService> detectionStrategyPackService,
            ObjectProvider<PromptContextAuditRecorder> promptContextAuditRecorder,
            PromptContextAuthorizationService contexaPromptContextAuthorizationService,
            ObjectProvider<PipelineOrchestrator> pipelineOrchestrator,
            StructuredOutputCapabilityRegistry contexaStructuredOutputCapabilityRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<ModelSelectionStrategy> modelSelectionStrategy) {
        Layer2ExpertStrategy strategy = new Layer2ExpertStrategy(
                approvalService,
                dataStore,
                contexaSecurityEventEnricher,
                contexaSecurityDecisionStandardPromptTemplate,
                contexaUnifiedVectorService,
                contexaBehaviorVectorService,
                contexaBaselineLearningService,
                tieredStrategyProperties,
                contexaSecurityLearningService,
                baselineSeedService.getIfAvailable(),
                threatIntelligenceService.getIfAvailable(),
                threatKnowledgePackService.getIfAvailable(),
                detectionStrategyPackService.getIfAvailable(),
                contexaPromptContextAuthorizationService,
                promptContextAuditRecorder.getIfAvailable(),
                pipelineOrchestrator.getIfAvailable(),
                contexaStructuredOutputCapabilityRegistry);
        applyMinimumActionSettings(strategy, securityZeroTrustProperties);
        strategy.setModelSelectionStrategy(modelSelectionStrategy::getIfAvailable);
        return strategy;
    }

    @Bean(name = "contexaSecurityDecisionPostProcessor")
    @ConditionalOnBean(UnifiedVectorService.class)
    @ConditionalOnMissingBean
    public SecurityDecisionPostProcessor securityDecisionPostProcessor(
            SecurityContextDataStore dataStore,
            UnifiedVectorService contexaUnifiedVectorService,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
        SecurityDecisionPostProcessor postProcessor = new SecurityDecisionPostProcessor(dataStore, contexaUnifiedVectorService);
        SecurityZeroTrustProperties properties = securityZeroTrustProperties.getIfAvailable();
        if (properties != null && properties.getBaseline() != null && properties.getBaseline().getPromotion() != null) {
            // The past record of an allowed request the learning promotion holds is stored held.
            postProcessor.setLearningPromotionSettings(properties.getBaseline().getPromotion().toPolicy());
        }
        return postProcessor;
    }

    @Bean(name = "contexaSecurityPlaneAgent")
    @ConditionalOnMissingBean
    public SecurityPlaneAgent securityPlaneAgent(
            SecurityMonitoringService securityMonitor,
            SecurityContextDataStore dataStore,
            CentralAuditFacade contexaCentralAuditFacade,
            SecurityEventProcessor processingOrchestrator,
            SecurityPlaneProperties securityPlaneProperties,
            @Qualifier("contexaLlmAnalysisExecutor") Executor llmAnalysisExecutor,
            ObjectProvider<AiSecurityDecisionObservationWriter> aiSecurityDecisionObservationWriterProvider,
            ZeroTrustActionRepository zeroTrustActionRepository,
            ObjectProvider<SecurityDecisionEnforcementHandler> decisionEnforcementHandlerProvider,
            ObjectProvider<QueuedAgentEventRecheck> queuedAgentEventRecheckProvider,
            ObjectProvider<ModelServerGates> modelServerGatesProvider,
            ObjectProvider<ShadowDecisionMemory> shadowMemory,
            ObjectProvider<ZeroTrustCoverageCounter> coverageCounter,
            Environment environment
    ) {
        SecurityPlaneAgent agent = new SecurityPlaneAgent(
                securityMonitor, dataStore, contexaCentralAuditFacade,
                processingOrchestrator, securityPlaneProperties, llmAnalysisExecutor);
        agent.setEnvironment(environment);
        agent.setCoverageCounter(coverageCounter.getIfAvailable());
        // A queued event is read against the stored decisions again at its turn.
        agent.setQueuedEventRecheck(new SecurityPlaneAgent.QueuedEventRecheck() {
            @Override
            public boolean answeredWithoutAnalysis(SecurityEvent event) {
                QueuedAgentEventRecheck recheck = queuedAgentEventRecheckProvider.getIfAvailable();
                return recheck != null && recheck.answeredWithoutAnalysis(event);
            }

            @Override
            public void leftOut(SecurityEvent event) {
                queuedAgentEventRecheckProvider.ifAvailable(recheck -> recheck.leftOut(event));
            }

            @Override
            public boolean analysedOnItsOwn(SecurityEvent event) {
                QueuedAgentEventRecheck recheck = queuedAgentEventRecheckProvider.getIfAvailable();
                return recheck != null && recheck.analysedOnItsOwn(event);
            }
        });
        agent.setAiSecurityDecisionObservationWriterSupplier(aiSecurityDecisionObservationWriterProvider::getIfAvailable);
        agent.setZeroTrustActionRepository(ShadowDecisionMemory.answersOf(shadowMemory.getIfAvailable(), zeroTrustActionRepository));
        agent.setDecisionEnforcementHandlerSupplier(decisionEnforcementHandlerProvider::getIfAvailable);
        // The analyses run at once follow the model servers' gates: a call waits at a gate at most until the event's budget.
        AtomicReference<ModelServerGates> modelServerGates = new AtomicReference<>();
        agent.setAnalysisCapacity(() -> {
            ModelServerGates gates = modelServerGates.get();
            if (gates == null) {
                gates = modelServerGatesProvider.getIfAvailable();
                modelServerGates.set(gates);
            }
            return gates != null ? gates.analysisConcurrency(SecurityPlaneAgent.CHAT_CALLS_PER_ANALYSIS,
                    SecurityPlaneAgent.BUDGET_SAFETY) : Integer.MAX_VALUE;
        });
        return agent;
    }

    /**
     * What SHADOW remembers of its decisions, so that a trial in SHADOW asks the model as many questions as ENFORCE does.
     * Nothing that enforces a decision reads it.
     */
    @Bean(name = "contexaShadowDecisionMemory")
    @ConditionalOnMissingBean
    public ShadowDecisionMemory shadowDecisionMemory(ZeroTrustActionRepository actionRepository,
                                                     SecurityZeroTrustProperties securityZeroTrustProperties) {
        return new ShadowDecisionMemory(actionRepository, securityZeroTrustProperties::isEnforcementEnabled);
    }

    /** What answers a queued agent event without a new analysis when its turn comes. */
    @Bean(name = "contexaQueuedAgentEventRecheck")
    @ConditionalOnMissingBean
    public QueuedAgentEventRecheck queuedAgentEventRecheck(
            ZeroTrustActionRepository zeroTrustActionRepository,
            ObjectProvider<AgentAllowReuse> agentAllowReuse,
            ObjectProvider<UnanalysedRequestRecorder> unanalysedRequestRecorder,
            ObjectProvider<ShadowDecisionMemory> shadowMemory,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
        return new QueuedAgentEventRecheck(ShadowDecisionMemory.answersOf(shadowMemory.getIfAvailable(), zeroTrustActionRepository),
                agentAllowReuse.getIfAvailable(),
                unanalysedRequestRecorder.getIfAvailable(),
                securityZeroTrustProperties.getIfAvailable());
    }

    @Bean(name = "contexaEventTimeZoneRegistrar")
    @ConditionalOnMissingBean
    public EventTimeZoneRegistrar eventTimeZoneRegistrar(SecurityPlaneProperties securityPlaneProperties) {
        return new EventTimeZoneRegistrar(securityPlaneProperties);
    }

    @Bean(name = "contexaAuthorizationDenialRecorder")
    @ConditionalOnMissingBean
    public AuthorizationDenialRecorder authorizationDenialRecorder(
            ZeroTrustEventPublisher contexaZeroTrustEventPublisher,
            SecurityContextDataStore securityContextDataStore,
            ObjectProvider<RoleScopeCollector> roleScopeCollectorProvider,
            ContextObservationRecorder contexaContextObservationRecorder) {
        return new AuthorizationDenialRecorder(
                contexaZeroTrustEventPublisher, securityContextDataStore, roleScopeCollectorProvider.getIfAvailable(),
                contexaContextObservationRecorder);
    }

    /** Learns, once the user is verified, the request a restriction stopped, at a reduced weight. */
    @Bean(name = "contexaVerificationLearningService")
    @ConditionalOnMissingBean
    public VerificationLearningService verificationLearningService(
            SecurityContextDataStore securityContextDataStore,
            ObjectProvider<SecurityLearningService> securityLearningService,
            ObjectProvider<ProtectableWorkProfileCollector> protectableWorkProfileCollector,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<LearningPromotionService> learningPromotionService,
            ObjectProvider<UnifiedVectorService> unifiedVectorService) {
        VerificationLearningService service = new VerificationLearningService(securityContextDataStore,
                securityLearningService.getIfAvailable(), protectableWorkProfileCollector.getIfAvailable(),
                securityZeroTrustProperties);
        service.setLearningPromotionService(learningPromotionService.getIfAvailable());
        // A verification or a release writes how the decision ended on the decision's record.
        UnifiedVectorService vectors = unifiedVectorService.getIfAvailable();
        service.setPastRecordQuery(vectors != null ? vectors.pastRecordQuery() : null);
        return service;
    }

    /** Changes what a recorded decision taught once an administrator finds it wrong. */
    @Bean(name = "contexaRecordedDecisionLearning")
    @ConditionalOnMissingBean
    public RecordedDecisionLearning recordedDecisionLearning(
            SecurityContextDataStore securityContextDataStore,
            ObjectProvider<BaselineLearningService> baselineLearningService,
            ObjectProvider<SecurityDecisionPostProcessor> postProcessor,
            ObjectProvider<ProtectableWorkProfileCollector> protectableWorkProfileCollector,
            ObjectProvider<RoleScopeCollector> roleScopeCollector,
            ObjectProvider<SecurityLearningService> securityLearningService,
            ObjectProvider<VerificationLearningService> verificationLearningService) {
        return new RecordedDecisionLearning(securityContextDataStore, baselineLearningService.getIfAvailable(),
                postProcessor.getIfAvailable(), protectableWorkProfileCollector.getIfAvailable(),
                roleScopeCollector.getIfAvailable(), securityLearningService.getIfAvailable(),
                verificationLearningService.getIfAvailable());
    }

    /**
     * Holds back an allowed request whose first-seen values on a sensitive resource no record explains, and learns it
     * once they are seen on other days or verified.
     */
    @Bean(name = "contexaLearningPromotionService")
    @ConditionalOnMissingBean
    public LearningPromotionService learningPromotionService(
            SecurityContextDataStore securityContextDataStore,
            ObjectProvider<SecurityLearningService> securityLearningService,
            ObjectProvider<ProtectableWorkProfileCollector> protectableWorkProfileCollector,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<DistributedLockService> lockServiceProvider) {
        LearningPromotionService service = new LearningPromotionService(securityContextDataStore,
                securityLearningService.getIfAvailable(), protectableWorkProfileCollector.getIfAvailable(),
                securityZeroTrustProperties);
        // A user's held requests are promoted under the configured lock service, one promotion at a time.
        service.setLockService(lockServiceProvider.getIfAvailable());
        return service;
    }

    /**
     * Keeps a request answered by the decision in force, which reaches no analysis, in its session, and
     * learns the first one sent again after a passed step-up of those a web filter stopped.
     */
    @Bean(name = "contexaUnanalysedRequestRecorder")
    @ConditionalOnMissingBean
    public UnanalysedRequestRecorder unanalysedRequestRecorder(
            SessionNarrativeCollector contexaSessionNarrativeCollector,
            ContextObservationRecorder contexaContextObservationRecorder,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ZeroTrustEventPublisher contexaZeroTrustEventPublisher,
            ObjectProvider<VerificationLearningService> verificationLearningService,
            ObjectProvider<ZeroTrustActionRepository> actionRepository,
            SessionRecordingLine contexaSessionRecordingLine,
            ObjectProvider<ZeroTrustCoverageCounter> coverageCounter) {
        UnanalysedRequestRecorder recorder = new UnanalysedRequestRecorder(contexaSessionNarrativeCollector,
                contexaContextObservationRecorder, securityZeroTrustProperties, contexaZeroTrustEventPublisher,
                contexaSessionRecordingLine);
        recorder.setVerificationLearningService(verificationLearningService.getIfAvailable());
        recorder.setActionRepository(actionRepository.getIfAvailable());
        recorder.setCoverageCounter(coverageCounter.getIfAvailable());
        return recorder;
    }

    /**
     * Where the session records of the requests answered by the decision in force are made, off the thread of the
     * request: a request has been answered, and the record only feeds the decisions that come later. Eight threads, one
     * session always on the same one, given back after a minute without a record; a line that is full is no lost record,
     * the thread that asks makes it.
     */
    @Bean(name = "contexaSessionRecordingLine")
    @ConditionalOnMissingBean
    public SessionRecordingLine sessionRecordingLine(Environment environment) {
        return new SessionRecordingLine(8, 2_000, environment);
    }

    @Bean(name = "contexaSessionRecordsIdChangeListener")
    @ConditionalOnMissingBean
    public SessionRecordsIdChangeListener sessionRecordsIdChangeListener(
            SecurityContextDataStore securityContextDataStore) {
        return new SessionRecordsIdChangeListener(securityContextDataStore);
    }

    @Bean(name = "contexaSynchronousProtectableDecisionService")
    @ConditionalOnMissingBean
    public SynchronousProtectableDecisionService synchronousProtectableDecisionService(
            ZeroTrustEventPublisher contexaZeroTrustEventPublisher,
            ZeroTrustEventListener contexaZeroTrustEventListener,
            SecurityPlaneAgent contexaSecurityPlaneAgent,
            ZeroTrustActionRepository actionRepository,
            ObjectProvider<UnanalysedRequestRecorder> unanalysedRequestRecorder,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<AgentAllowReuse> agentAllowReuse,
            ObjectProvider<AgentDecisionFlights> agentDecisionFlights,
            ObjectProvider<NewContextDecisionLimit> newContextDecisionLimit,
            ObjectProvider<ShadowDecisionMemory> shadowMemory,
            ObjectProvider<ZeroTrustCoverageCounter> coverageCounter) {
        SynchronousProtectableDecisionService service = new SynchronousProtectableDecisionService(
                contexaZeroTrustEventPublisher,
                contexaZeroTrustEventListener,
                contexaSecurityPlaneAgent,
                ShadowDecisionMemory.answersOf(shadowMemory.getIfAvailable(), actionRepository));
        service.setUnanalysedRequestRecorder(unanalysedRequestRecorder.getIfAvailable());
        // contexa.security.zerotrust.protectable.unrecorded-agent-request
        service.setUnrecordedAgentRequest(securityZeroTrustProperties.getProtectable().getUnrecordedAgentRequest());
        // contexa.security.zerotrust.protectable.changed-context-sensitive
        service.setChangedContextSensitive(securityZeroTrustProperties.getProtectable().getChangedContextSensitive());
        // Past what an ALLOW answers, an agent's request is decided in place.
        service.setAgentAllowReuse(agentAllowReuse.getIfAvailable());
        // One agent's requests that come in numbers are analysed once per question.
        service.setAgentDecisionFlights(agentDecisionFlights.getIfAvailable());
        // A synchronous request waits for its verdict as long as a request of the flights does.
        service.setDecisionWait(securityZeroTrustProperties.getAgent().getFlight().getWait());
        // Where decisions are not enforced no sensitive request is held for one.
        service.setEnforcing(securityZeroTrustProperties::isEnforcementEnabled);
        // A call from a changed context past the person's decisions of a new context is refused for itself alone; the
        // limit is the one the sign-ins take from.
        service.setNewContextDecisionLimit(newContextDecisionLimit.getIfAvailable());
        service.setCoverageCounter(coverageCounter.getIfAvailable());
        return service;
    }
    /**
     * The step-up flow of a CHALLENGE decided in the request starts through the identity module's starter (its
     * challenge filter), looked up when the answer is written so the bean order does not matter.
     */
    @Bean(name = "contexaZeroTrustExceptionHandler")
    @ConditionalOnMissingBean
    public ZeroTrustExceptionHandler zeroTrustExceptionHandler(
            ObjectProvider<ZeroTrustChallengeFlowStarter> challengeFlowStarters) {
        return new ZeroTrustExceptionHandler(new LookedUpChallengeFlowStarter(challengeFlowStarters));
    }

    /**
     * The identity module's starter, looked up when an answer is written so the bean order does not matter. Both of its
     * answers go to it: the step-up flow of a person, and the confirmation an agent's accountable person is asked for
     * (a starter that only started the flow would leave every agent with the plain CHALLENGE answer of a person).
     */
    static final class LookedUpChallengeFlowStarter implements ZeroTrustChallengeFlowStarter {

        private final ObjectProvider<ZeroTrustChallengeFlowStarter> starters;

        LookedUpChallengeFlowStarter(ObjectProvider<ZeroTrustChallengeFlowStarter> starters) {
            this.starters = starters;
        }

        @Override
        public Optional<String> start(HttpServletRequest request, HttpServletResponse response) {
            ZeroTrustChallengeFlowStarter starter = starters.getIfUnique();
            return starter == null ? Optional.empty() : starter.start(request, response);
        }

        @Override
        public boolean answerAgentChallenge(HttpServletRequest request, HttpServletResponse response) {
            ZeroTrustChallengeFlowStarter starter = starters.getIfUnique();
            return starter != null && starter.answerAgentChallenge(request, response);
        }
    }

    /**
     * The decisions of a protected method are answered ahead of the application's exception handlers. Its own class
     * so that an application without Spring MVC, where nothing answers through a resolver, does not load the type. An
     * application that looks for a resolver by type does not meet this one; the DispatcherServlet finds it all the same.
     */
    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HandlerExceptionResolver.class)
    static class EnforcementAnswerConfiguration {

        @Bean(name = "contexaZeroTrustEnforcementExceptionResolver", defaultCandidate = false)
        @ConditionalOnMissingBean
        ZeroTrustEnforcementExceptionResolver zeroTrustEnforcementExceptionResolver(ZeroTrustExceptionHandler answers) {
            return new ZeroTrustEnforcementExceptionResolver(answers);
        }
    }


    @Configuration
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    @ConditionalOnBean(RedisTemplate.class)
    static class DistributedRepositoryConfiguration {

        /** Each baseline is kept for the configured retention after its last learning. */
        @Bean(name = "contexaBaselineDataStore")
        @ConditionalOnMissingBean(BaselineDataStore.class)
        public RedisBaselineDataStore baselineDataStore(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate,
                SecurityZeroTrustProperties securityZeroTrustProperties) {
            return new RedisBaselineDataStore(redisTemplate, securityZeroTrustProperties.getBaseline().getRetention());
        }

        @Bean(name = "contexaZeroTrustActionRedisRepository")
        @ConditionalOnMissingBean(ZeroTrustActionRepository.class)
        public ZeroTrustActionRedisRepository zeroTrustActionRedisRepository(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate,
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings,
                ObjectProvider<IBlockedUserRecorder> blockedUserRecorder) {
            // the application's template only when Contexa's own is missing (a lazy host's template is not made for nothing)
            ZeroTrustActionRedisRepository repository = new ZeroTrustActionRedisRepository(redisTemplate,
                    contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
            securityZeroTrustProperties.ifAvailable(properties -> {
                repository.setAllowValidity(properties.getAllowValidity());
                repository.setChallengeValidity(properties.getChallengeValidity());
                repository.setEscalateValidity(properties.getEscalateValidity());
                repository.setTechnicalChallengeValidity(properties.getTechnicalChallengeValidity());
            });
            // Resolved at the read: the recorder needs this repository.
            repository.setBlockRecord(userId -> {
                IBlockedUserRecorder recorder = blockedUserRecorder.getIfUnique();
                return recorder != null && recorder.isBlockInForce(userId);
            });
            return repository;
        }

        @Bean(name = "contexaRedisProtectableRapidReentryRepository")
        @ConditionalOnMissingBean(ProtectableRapidReentryRepository.class)
        public RedisProtectableRapidReentryRepository redisProtectableRapidReentryRepository(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            return new RedisProtectableRapidReentryRepository(contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
        }

        @Bean(name = "contexaRedisThreatScoreUtil")
        @ConditionalOnMissingBean(ThreatScoreUtil.class)
        public RedisThreatScoreUtil redisThreatScoreUtil(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate,
                SecurityZeroTrustProperties securityZeroTrustProperties) {
            return new RedisThreatScoreUtil(redisTemplate, securityZeroTrustProperties);
        }

        @Bean(name = "contexaRedisSecurityContextDataStore")
        @ConditionalOnMissingBean(SecurityContextDataStore.class)
        public RedisSecurityContextDataStore redisSecurityContextDataStore(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate,
                ObjectProvider<SecurityPlaneProperties> securityPlaneProperties,
                ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
            RedisSecurityContextDataStore store = new RedisSecurityContextDataStore(redisTemplate);
            securityZeroTrustProperties.ifAvailable(zeroTrust -> {
                store.setAllowValidity(zeroTrust.getAllowValidity());
                store.setChallengeValidity(zeroTrust.getChallengeValidity());
            });
            SecurityPlaneProperties properties = securityPlaneProperties.getIfAvailable();
            if (properties != null) {
                store.setLoginFailureRetention(Duration.ofMinutes(
                        Math.max(1, properties.getContext().getLoginFailureWindowMinutes())));
                // How many observations each work profile and role scope keeps.
                store.setObservationCapacity(properties.getContext().getObservationCapacity());
            }
            return store;
        }

        @Bean(name = "contexaRedisDistributedLockService")
        @ConditionalOnMissingBean(DistributedLockService.class)
        public RedisDistributedLockService redisDistributedLockService(
                @Qualifier("contexaGeneralRedisTemplate") RedisTemplate<String, Object> redisTemplate) {
            return new RedisDistributedLockService(redisTemplate);
        }

        @Bean(name = "contexaRedisNewContextDecisionLimitStore")
        @ConditionalOnMissingBean(NewContextDecisionLimitStore.class)
        public RedisNewContextDecisionLimitStore redisNewContextDecisionLimitStore(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            return new RedisNewContextDecisionLimitStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
        }

        @Bean(name = "contexaRedisAgentCallGuardStore")
        @ConditionalOnMissingBean(AgentCallGuardStore.class)
        public RedisAgentCallGuardStore redisAgentCallGuardStore(
                ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties,
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
            return new RedisAgentCallGuardStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject),
                    props.getAgent().getCallLimit().getEstimatedClusterNodes());
        }

        @Bean(name = "contexaRedisAgentAllowReuseStore")
        @ConditionalOnMissingBean(AgentAllowReuseStore.class)
        public RedisAgentAllowReuseStore redisAgentAllowReuseStore(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            return new RedisAgentAllowReuseStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
        }

        @Bean(name = "contexaRedisAgentDecisionFlightsStore")
        @ConditionalOnMissingBean(AgentDecisionFlightsStore.class)
        public RedisAgentDecisionFlightsStore redisAgentDecisionFlightsStore(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            return new RedisAgentDecisionFlightsStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
        }

        @Bean(name = "contexaRedisChangedContextCoordinationStore")
        @ConditionalOnMissingBean(ChangedContextCoordinationStore.class)
        public RedisChangedContextCoordinationStore redisChangedContextCoordinationStore(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            return new RedisChangedContextCoordinationStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
        }

        @Bean(name = "contexaRedisQueryReferenceKeySynchronizer")
        @ConditionalOnMissingBean(RedisQueryReferenceKeySynchronizer.class)
        public RedisQueryReferenceKeySynchronizer redisQueryReferenceKeySynchronizer(
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            RedisQueryReferenceKeySynchronizer synchronizer = new RedisQueryReferenceKeySynchronizer(
                    contexaStrings.getIfAvailable(stringRedisTemplate::getObject));
            synchronizer.synchronize();
            return synchronizer;
        }

        @Bean(name = "contexaRedisIngressRateLimitService")
        @ConditionalOnMissingBean(IngressRateLimitService.class)
        public IngressRateLimitService redisIngressRateLimitService(
                ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties,
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
            return new IngressRateLimitService(props.getAgent().getIngressRateLimit().toSettings(),
                    contexaStrings.getIfAvailable(stringRedisTemplate::getIfAvailable), null);
        }

        @Bean(name = "contexaRedisEnumerationDetector")
        @ConditionalOnMissingBean(EnumerationDetector.class)
        public EnumerationDetector redisEnumerationDetector(
                ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties,
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
            return new EnumerationDetector(props.getAgent().getEnumeration().toSettings(),
                    contexaStrings.getIfAvailable(stringRedisTemplate::getIfAvailable), null);
        }

        @Bean(name = "contexaRedisLlmBudgetGuard")
        @ConditionalOnMissingBean(LlmBudgetGuard.class)
        public LlmBudgetGuard redisLlmBudgetGuard(
                ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties,
                ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings) {
            SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
            return new LlmBudgetGuard(props.getAgent().getLlmBudget().toSettings(),
                    contexaStrings.getIfAvailable(stringRedisTemplate::getIfAvailable), null);
        }
    }

    @Bean(name = "contexaIngressRateLimitService")
    @ConditionalOnMissingBean(IngressRateLimitService.class)
    public IngressRateLimitService ingressRateLimitService(
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties) {
        SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
        return new IngressRateLimitService(props.getAgent().getIngressRateLimit().toSettings());
    }

    @Bean(name = "contexaEnumerationDetector")
    @ConditionalOnMissingBean(EnumerationDetector.class)
    public EnumerationDetector enumerationDetector(
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties) {
        SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
        return new EnumerationDetector(props.getAgent().getEnumeration().toSettings());
    }

    @Bean(name = "contexaLlmBudgetGuard")
    @ConditionalOnMissingBean(LlmBudgetGuard.class)
    public LlmBudgetGuard llmBudgetGuard(
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties) {
        SecurityZeroTrustProperties props = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
        return new LlmBudgetGuard(props.getAgent().getLlmBudget().toSettings());
    }

    @Bean(name = "contexaInMemoryZeroTrustActionRepository")
    @ConditionalOnMissingBean(ZeroTrustActionRepository.class)
      @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
      public InMemoryZeroTrustActionRepository inMemoryZeroTrustActionRepository(
              ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
          // The bound on users the store keeps; without a setting the one derived from the maximum heap.
          SecurityZeroTrustProperties properties = securityZeroTrustProperties.getIfAvailable();
          InMemoryZeroTrustActionRepository repository = new InMemoryZeroTrustActionRepository(
                  properties != null && properties.getStandalone() != null
                          ? properties.getStandalone().getMaxDecisionUsers() : 0);
          if (properties != null) {
              repository.setAllowValidity(properties.getAllowValidity());
              repository.setChallengeValidity(properties.getChallengeValidity());
              repository.setEscalateValidity(properties.getEscalateValidity());
              repository.setTechnicalChallengeValidity(properties.getTechnicalChallengeValidity());
          }
          return repository;
      }

      /** The in-memory store keeps each baseline for the same configured retention. */
      @Bean(name = "contexaBaselineDataStore")
      @ConditionalOnMissingBean(BaselineDataStore.class)
      @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
      public InMemoryBaselineDataStore baselineDataStore(SecurityZeroTrustProperties securityZeroTrustProperties) {
          Duration retention = securityZeroTrustProperties.getBaseline().getRetention();
          return new InMemoryBaselineDataStore(retention != null && !retention.isNegative() && !retention.isZero()
                  ? retention : RedisBaselineDataStore.DEFAULT_BASELINE_TTL);
      }

    @Bean(name = "contexaInMemoryProtectableRapidReentryRepository", destroyMethod = "close")
    @ConditionalOnMissingBean(ProtectableRapidReentryRepository.class)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public InMemoryProtectableRapidReentryRepository inMemoryProtectableRapidReentryRepository() {
        return new InMemoryProtectableRapidReentryRepository();
    }

    @Bean(name = "contexaInMemoryDistributedLockService")
    @ConditionalOnMissingBean(DistributedLockService.class)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public InMemoryDistributedLockService inMemoryDistributedLockService() {
        return new InMemoryDistributedLockService();
    }

    @Bean(name = "contexaInMemoryThreatScoreUtil")
    @ConditionalOnMissingBean(ThreatScoreUtil.class)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public InMemoryThreatScoreUtil inMemoryThreatScoreUtil(
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        return new InMemoryThreatScoreUtil(securityZeroTrustProperties);
    }

    @Bean(name = "contexaInMemorySecurityContextDataStore")
    @ConditionalOnMissingBean(SecurityContextDataStore.class)
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public InMemorySecurityContextDataStore inMemorySecurityContextDataStore(
            ObjectProvider<SecurityPlaneProperties> securityPlaneProperties,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
        InMemorySecurityContextDataStore store = new InMemorySecurityContextDataStore();
        SecurityPlaneProperties properties = securityPlaneProperties.getIfAvailable();
        if (properties != null) {
            store.setLoginFailureRetention(Duration.ofMinutes(
                    Math.max(1, properties.getContext().getLoginFailureWindowMinutes())));
            // How many observations each work profile and role scope keeps.
            store.setObservationCapacity(properties.getContext().getObservationCapacity());
        }
        // The byte budget of the held learning records; without a setting the one derived from the maximum heap.
        SecurityZeroTrustProperties zeroTrustProperties = securityZeroTrustProperties.getIfAvailable();
        if (zeroTrustProperties != null) {
            store.setAllowValidity(zeroTrustProperties.getAllowValidity());
            store.setChallengeValidity(zeroTrustProperties.getChallengeValidity());
        }
        if (zeroTrustProperties != null && zeroTrustProperties.getStandalone() != null) {
            store.setHeldLearningBudgetBytes(zeroTrustProperties.getStandalone().getMaxHeldLearningBytes());
        }
        return store;
    }

    /**
     * The default infrastructure mode keeps what is learned in memory; one warning at startup says so when the
     * in-memory baseline, observation and hold stores are the ones in use.
     */
    @Bean(name = "contexaStandaloneLearningStateWarning")
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public StandaloneLearningStateWarning standaloneLearningStateWarning(
            ObjectProvider<BaselineDataStore> baselineDataStore,
            ObjectProvider<SecurityContextDataStore> securityContextDataStore,
            ObjectProvider<SecurityZeroTrustProperties> zeroTrust) {
        // OBSERVE and DISABLED learn nothing, so nothing is lost on restart and the start has nothing to say
        return new StandaloneLearningStateWarning(() -> analyses(zeroTrust) ? baselineDataStore.getIfAvailable() : null,
                () -> analyses(zeroTrust) ? securityContextDataStore.getIfAvailable() : null);
    }

    /** Whether Contexa analyses requests (SHADOW, ENFORCE): only then is anything learned or any decision in force. */
    private static boolean analyses(ObjectProvider<SecurityZeroTrustProperties> zeroTrust) {
        SecurityZeroTrustProperties properties = zeroTrust.getIfAvailable();
        return properties == null || properties.allowsLlmAnalysis();
    }

    /**
     * What the outage of a store means for the decisions. The decision service tells an outage from a decision, and
     * the calls that went on without one are written to the audit log.
     */
    @Bean(name = "contexaDecisionStores")
    public SmartInitializingSingleton decisionStores(ObjectProvider<ContexaStores> contexaStores,
            ObjectProvider<SynchronousProtectableDecisionService> decisions, ObjectProvider<CentralAuditFacade> audit) {
        return () -> contexaStores.ifAvailable(stores -> {
            decisions.ifAvailable(service -> service.setContexaStores(stores));
            audit.ifAvailable(facade -> stores.setRecorder(new UndecidedCallsAudit(facade)));
        });
    }

    /** One warning at startup says that a restart ends the decisions in force when they are kept in memory. */
    @Bean(name = "contexaStandaloneEnforcementStateWarning")
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "standalone", matchIfMissing = true)
    public StandaloneEnforcementStateWarning standaloneEnforcementStateWarning(
            ObjectProvider<ZeroTrustActionRepository> actionRepository,
            ObjectProvider<SecurityZeroTrustProperties> zeroTrust) {
        // OBSERVE and DISABLED hold no decision, so a restart ends none and the start has nothing to say
        return new StandaloneEnforcementStateWarning(() -> analyses(zeroTrust) ? actionRepository.getIfAvailable() : null);
    }

    /**
     * A BLOCK and a learning quarantine have no expiry, and a restart can take them from the decision store: the memory of
     * a standalone server ends with it, a Redis can be emptied or replaced, and the keys an application had before it was
     * given a name are no longer read. In every infrastructure mode the blocks the database holds in force are written
     * again where the store has none, and the quarantine of an application with a name is carried over from its earlier
     * key, before the web server takes a request. Where the store is not the memory of the server (a Redis can be emptied
     * while the application runs) the blocks are looked at again while it runs, when decisions are enforced.
     */
    @Bean(name = "contexaRestrictionRestorer")
    public RestrictionRestorer restrictionRestorer(
            ObjectProvider<ZeroTrustActionRepository> actionRepository,
            ObjectProvider<IBlockedUserRecorder> blockedUserRecorder,
            ObjectProvider<SecurityContextDataStore> securityContextDataStore,
            ObjectProvider<ContexaStores> contexaStores,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties) {
        RestrictionRestorer restorer = new RestrictionRestorer(actionRepository::getIfAvailable,
                blockedUserRecorder::getIfUnique, securityContextDataStore::getIfAvailable);
        contexaStores.ifAvailable(restorer::setContexaStores);
        securityZeroTrustProperties.ifAvailable(properties -> restorer.setEnforcing(properties::isEnforcementEnabled));
        return restorer;
    }

    /**
     * Connects distributed resilience collaborators once singletons are ready without changing existing factory
     * signatures: changed-context coordination store, database active-restriction fallback during Redis outages,
     * Redis recovery hooks for query-reference key resynchronization, and suspended-agent restoration.
     */
    @Bean(name = "contexaAutonomousDistributedWiring")
    public SmartInitializingSingleton contexaAutonomousDistributedWiring(
            ObjectProvider<SynchronousProtectableDecisionService> synchronousDecisions,
            ObjectProvider<ChangedContextCoordinationStore> changedContextCoordinationStore,
            ObjectProvider<ZeroTrustActionRedisRepository> actionRedisRepository,
            @Qualifier("contexaJdbcTemplate") ObjectProvider<JdbcOperations> contexaJdbcTemplate,
            ObjectProvider<RedisQueryReferenceKeySynchronizer> queryReferenceKeySynchronizer,
            ObjectProvider<ContexaStores> contexaStores,
            ObjectProvider<RestrictionRestorer> restrictionRestorer,
            ObjectProvider<AgentRegistry> agentRegistry) {
        return () -> {
            changedContextCoordinationStore.ifAvailable(store ->
                    synchronousDecisions.ifAvailable(service -> service.setChangedContextCoordinationStore(store)));
            actionRedisRepository.ifAvailable(repo -> repo.setActiveRestrictionRecord(userId ->
                    lookupActiveRestrictionInDatabase(contexaJdbcTemplate.getIfAvailable(), userId,
                            repo.challengeValidity(), repo.escalateValidity())));
            queryReferenceKeySynchronizer.ifAvailable(sync -> contexaStores.ifAvailable(sync::setContexaStores));
            restrictionRestorer.ifAvailable(restorer -> restorer.setAgentRegistry(agentRegistry::getIfAvailable));
        };
    }

    public static ZeroTrustAction lookupActiveRestrictionInDatabase(
            JdbcOperations jdbc, String userId, Duration challengeValidity, Duration escalateValidity) {
        if (jdbc == null || userId == null || userId.isBlank()) {
            return null;
        }
        String rawKey = userId.trim();
        String normalizedKey = ZeroTrustUserKey.of(rawKey);
        String upperKey = rawKey.toUpperCase(Locale.ROOT);
        Instant now = Instant.now();
        if (normalizedKey.contains(LearningSubject.AGENT_KEY)) {
            int sep = normalizedKey.indexOf(LearningSubject.AGENT_KEY);
            String delegatorKey = sep > 0 ? normalizedKey.substring(0, sep) : "";
            String agentId = normalizedKey.substring(sep + LearningSubject.AGENT_KEY.length());
            String rawDelegator = rawKey.contains(LearningSubject.AGENT_KEY)
                    ? rawKey.substring(0, rawKey.indexOf(LearningSubject.AGENT_KEY)) : delegatorKey;
            String rawAgentId = rawKey.contains(LearningSubject.AGENT_KEY)
                    ? rawKey.substring(rawKey.indexOf(LearningSubject.AGENT_KEY) + LearningSubject.AGENT_KEY.length()) : agentId;
            String upperDelegator = rawDelegator.toUpperCase(Locale.ROOT);
            String upperAgentId = rawAgentId.toUpperCase(Locale.ROOT);
            if (!agentId.isBlank()) {
                try {
                    Integer suspended = jdbc.queryForObject(
                            "SELECT COUNT(*) FROM ctxa_agent_registration "
                                    + "WHERE agent_id IN (?, ?, ?) AND status = 'SUSPENDED'",
                            Integer.class, rawAgentId, agentId, upperAgentId);
                    if (suspended != null && suspended > 0) {
                        return ZeroTrustAction.BLOCK;
                    }
                } catch (Exception ignored) {
                    // Older schemas without ctxa_agent_registration fall through to confirmations/observations.
                }
            }
            Integer pendingConfirmations = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM ctxa_agent_confirmation "
                            + "WHERE subject_key IN (?, ?, ?) AND status = 'PENDING' AND expires_at > CURRENT_TIMESTAMP",
                    Integer.class, rawKey, normalizedKey, upperKey);
            if (pendingConfirmations != null && pendingConfirmations > 0) {
                return ZeroTrustAction.CHALLENGE;
            }
            Duration lookback = challengeValidity.compareTo(escalateValidity) >= 0 ? challengeValidity : escalateValidity;
            Timestamp since = Timestamp.from(now.minus(lookback));
            List<Map<String, Object>> agentRows;
            if (!agentId.isBlank()) {
                agentRows = jdbc.queryForList(
                        "SELECT observation_id, request_id, final_action, COALESCE(decided_at, created_at) AS effective_at "
                                + "FROM ctxa_ai_security_decision_observation "
                                + "WHERE ((user_id IN (?, ?, ?)) OR (user_id IN (?, ?, ?) AND ("
                                + "metadata_json LIKE ? OR metadata_json LIKE ? OR metadata_json LIKE ? OR "
                                + "metadata_json LIKE ? OR metadata_json LIKE ? OR metadata_json LIKE ?))) "
                                + "AND UPPER(actor_kind) = 'AGENT' "
                                + "AND final_action IS NOT NULL "
                                + "AND (decision_boundary_mode IS NULL OR UPPER(decision_boundary_mode) <> 'SHADOW') "
                                + "AND created_at >= ? "
                                + "ORDER BY created_at DESC LIMIT 1",
                        rawKey, normalizedKey, upperKey,
                        rawDelegator, delegatorKey, upperDelegator,
                        "%\"agentId\":\"" + rawAgentId + "\"%", "%\"agentId\":\"" + agentId + "\"%",
                        "%\"agentId\":\"" + upperAgentId + "\"%",
                        "%\"agentId\": \"" + rawAgentId + "\"%", "%\"agentId\": \"" + agentId + "\"%",
                        "%\"agentId\": \"" + upperAgentId + "\"%",
                        since);
            } else {
                agentRows = jdbc.queryForList(
                        "SELECT observation_id, request_id, final_action, COALESCE(decided_at, created_at) AS effective_at "
                                + "FROM ctxa_ai_security_decision_observation "
                                + "WHERE user_id IN (?, ?, ?) "
                                + "AND UPPER(actor_kind) = 'AGENT' "
                                + "AND final_action IS NOT NULL "
                                + "AND (decision_boundary_mode IS NULL OR UPPER(decision_boundary_mode) <> 'SHADOW') "
                                + "AND created_at >= ? "
                                + "ORDER BY created_at DESC LIMIT 1",
                        rawKey, normalizedKey, upperKey, since);
            }
            return resolveUnresolvedChallengeOrEscalate(jdbc, agentRows, rawKey, normalizedKey, upperKey,
                    challengeValidity, escalateValidity, now);
        }
        Duration lookback = challengeValidity.compareTo(escalateValidity) >= 0 ? challengeValidity : escalateValidity;
        Timestamp since = Timestamp.from(now.minus(lookback));
        List<Map<String, Object>> rows = jdbc.queryForList(
                "SELECT observation_id, request_id, final_action, COALESCE(decided_at, created_at) AS effective_at "
                        + "FROM ctxa_ai_security_decision_observation "
                        + "WHERE user_id IN (?, ?, ?) "
                        + "AND (actor_kind IS NULL OR UPPER(actor_kind) <> 'AGENT') "
                        + "AND final_action IS NOT NULL "
                        + "AND (decision_boundary_mode IS NULL OR UPPER(decision_boundary_mode) <> 'SHADOW') "
                        + "AND created_at >= ? "
                        + "ORDER BY created_at DESC LIMIT 1",
                rawKey, normalizedKey, upperKey, since);
        return resolveUnresolvedChallengeOrEscalate(jdbc, rows, rawKey, normalizedKey, upperKey,
                challengeValidity, escalateValidity, now);
    }

    private static ZeroTrustAction resolveUnresolvedChallengeOrEscalate(
            JdbcOperations jdbc,
            List<Map<String, Object>> rows,
            String rawKey,
            String normalizedKey,
            String upperKey,
            Duration challengeValidity,
            Duration escalateValidity,
            Instant now) {
        if (rows == null || rows.isEmpty()) {
            return null;
        }
        Map<String, Object> latest = rows.get(0);
        Object rawAction = latest.get("final_action");
        if (rawAction == null) {
            return null;
        }
        ZeroTrustAction action = ZeroTrustAction.fromString(rawAction.toString());
        // BLOCK authority is strictly ctxa_blocked_user (already checked via blockRecord) or SUSPENDED registry;
        // never resurrect a resolved BLOCK from historical observation rows.
        if (action != ZeroTrustAction.ESCALATE && action != ZeroTrustAction.CHALLENGE) {
            return null;
        }
        Object rawAt = latest.get("effective_at");
        Instant effectiveAt = rawAt instanceof Timestamp ts ? ts.toInstant() : now;
        Duration validity = action == ZeroTrustAction.ESCALATE ? escalateValidity : challengeValidity;
        if (effectiveAt.plus(validity).isBefore(now)) {
            return null;
        }
        if (hasResolutionOutcome(jdbc, latest.get("observation_id"), latest.get("request_id"),
                rawKey, normalizedKey, upperKey, effectiveAt)) {
            return null;
        }
        return action;
    }

    private static boolean hasResolutionOutcome(
            JdbcOperations jdbc,
            Object observationId,
            Object requestId,
            String rawKey,
            String normalizedKey,
            String upperKey,
            Instant effectiveAt) {
        try {
            if (observationId != null && !observationId.toString().isBlank()) {
                Integer resolvedByObs = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM ctxa_zt_decision_outcome "
                                + "WHERE observation_id = ? "
                                + "AND outcome_kind IN ('ADMIN_RELEASED', 'CHALLENGE_PASSED', 'CHALLENGE_EXPIRED')",
                        Integer.class, observationId.toString());
                if (resolvedByObs != null && resolvedByObs > 0) {
                    return true;
                }
            }
            if (requestId != null && !requestId.toString().isBlank()) {
                Integer resolvedByReq = jdbc.queryForObject(
                        "SELECT COUNT(*) FROM ctxa_zt_decision_outcome "
                                + "WHERE request_id = ? "
                                + "AND outcome_kind IN ('ADMIN_RELEASED', 'CHALLENGE_PASSED', 'CHALLENGE_EXPIRED')",
                        Integer.class, requestId.toString());
                if (resolvedByReq != null && resolvedByReq > 0) {
                    return true;
                }
            }
            Integer resolvedByUser = jdbc.queryForObject(
                    "SELECT COUNT(*) FROM ctxa_zt_decision_outcome "
                            + "WHERE user_id IN (?, ?, ?) "
                            + "AND occurred_at >= ? "
                            + "AND outcome_kind IN ('ADMIN_RELEASED', 'CHALLENGE_PASSED', 'CHALLENGE_EXPIRED')",
                    Integer.class, rawKey, normalizedKey, upperKey, Timestamp.from(effectiveAt));
            return resolvedByUser != null && resolvedByUser > 0;
        } catch (Exception ignored) {
            // If ctxa_zt_decision_outcome is absent in a minimal schema, keep fail-safe restriction.
            return false;
        }
    }

    /** Discards the late writes of a deleted account's requests for the analysis budget and a margin. */
    @Bean(name = "contexaDeletedAccountWriteFence")
    @ConditionalOnMissingBean
    public DeletedAccountWriteFence deletedAccountWriteFence(
            ObjectProvider<SecurityContextDataStore> securityContextDataStore,
            ObjectProvider<SecurityPlaneProperties> securityPlaneProperties) {
        SecurityPlaneProperties.AgentSettings agent =
                securityPlaneProperties.getIfAvailable(SecurityPlaneProperties::new).getAgent();
        Duration retention = DeletedAccountWriteFence.retention(
                agent.getEventTimeoutMs(), agent.getMaxDeferredRetries(), agent.getDeletedAccountFenceMarginMs());
        return new DeletedAccountWriteFence(securityContextDataStore.getIfAvailable(), retention);
    }

    @Bean(name = "contexaUserEngineStatePurger")
    @ConditionalOnMissingBean
    public UserEngineStatePurger userEngineStatePurger(
            ZeroTrustActionRepository zeroTrustActionRepository,
            ObjectProvider<BlockingSignalBroadcaster> blockingSignalBroadcaster,
            ObjectProvider<BlockMfaStateStore> blockMfaStateStore,
            ObjectProvider<BaselineDataStore> baselineDataStore,
            ObjectProvider<SecurityContextDataStore> securityContextDataStore,
            ObjectProvider<ColdPathEventProcessor> coldPathEventProcessor,
            @Qualifier("contexaVectorStore") ObjectProvider<VectorStore> vectorStore,
            ObjectProvider<IForceLogoutService> forceLogoutService,
            ObjectProvider<UserStatePurgeContributor> contributors,
            ObjectProvider<VectorStoreCacheLayer> vectorStoreCacheLayer,
            ObjectProvider<DeletedAccountWriteFence> deletedAccountWriteFence,
            ObjectProvider<ShadowDecisionMemory> shadowMemory) {
        UserEngineStatePurger purger = new UserEngineStatePurger(
                zeroTrustActionRepository,
                blockingSignalBroadcaster.getIfAvailable(),
                blockMfaStateStore.getIfAvailable(),
                baselineDataStore.getIfAvailable(),
                securityContextDataStore.getIfAvailable(),
                coldPathEventProcessor.getIfAvailable(),
                vectorStore.getIfUnique(),
                forceLogoutService.getIfAvailable(),
                contributors.orderedStream().toList());
        purger.setVectorStoreCacheLayer(vectorStoreCacheLayer.getIfAvailable());
        shadowMemory.ifAvailable(memory -> purger.setShadowMemory(memory.remembers()));
        purger.setDeletedAccountWriteFence(deletedAccountWriteFence.getIfAvailable());
        return purger;
    }

    /** Removes the security bridge's mirror users of a deleted account; skips itself without the user tables. */
    @Bean(name = "contexaBridgeMirrorUserStatePurgeContributor")
    public UserStatePurgeContributor bridgeMirrorUserStatePurgeContributor(
            ObjectProvider<UserRepository> userRepository,
            ObjectProvider<BridgeUserProfileRepository> bridgeUserProfileRepository,
            ObjectProvider<UserRolePermissionRepository> userRolePermissionRepository,
            @Qualifier("contexaTransactionManager") ObjectProvider<PlatformTransactionManager> contexaTransactionManager) {
        return new BridgeMirrorUserStatePurgeContributor(userRepository, bridgeUserProfileRepository,
                userRolePermissionRepository, contexaTransactionManager);
    }

    @Bean(name = "contexaUserAccountDeletionListener")
    @ConditionalOnMissingBean
    public UserAccountDeletionListener userAccountDeletionListener(UserEngineStatePurger contexaUserEngineStatePurger) {
        return new UserAccountDeletionListener(contexaUserEngineStatePurger);
    }

    /** A change of accounts reaches the sessions that are open once it has committed. */
    @Bean(name = "contexaUserAccountChangeListener")
    @ConditionalOnMissingBean
    public UserAccountChangeListener userAccountChangeListener(
            ObjectProvider<SecurityContextDataStore> securityContextDataStore,
            ObjectProvider<IForceLogoutService> forceLogoutService,
            ObjectProvider<ContexaStores> contexaStores,
            ObjectProvider<AgentRegistry> agentRegistry,
            ObjectProvider<AgentContainmentService> agentContainment) {
        UserAccountChangeListener listener = new UserAccountChangeListener(securityContextDataStore, forceLogoutService);
        contexaStores.ifAvailable(listener::setContexaStores);
        listener.setAgentRegistry(agentRegistry);
        listener.setAgentContainment(agentContainment);
        return listener;
    }

    @Bean(name = "contexaInMemoryStateSweeper", destroyMethod = "close")
    @ConditionalOnMissingBean
    public InMemoryStateSweeper inMemoryStateSweeper(ObjectProvider<ExpiringStateStore> expiringStateStores) {
        return new InMemoryStateSweeper(
                () -> expiringStateStores.orderedStream().toList(), InMemoryStateSweeper.DEFAULT_INTERVAL);
    }
}





