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
package io.contexa.autoconfigure.identity;

import tools.jackson.databind.ObjectMapper;
import io.contexa.autoconfigure.core.infra.CoreInfrastructureAutoConfiguration;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.network.ClientIpResolutionPolicy;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.autoconfigure.ai.ContexaSlotFilterRegistration;
import io.contexa.autoconfigure.ai.ContexaServletFilterOrder;
import io.contexa.contexaidentity.security.zerotrust.SandboxStepUp;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.web.filter.OncePerRequestFilter;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.UnanalysedRequestRecorder;
import io.contexa.contexacore.autonomous.service.VerificationLearningService;
import io.contexa.contexacore.infra.lock.DistributedLockService;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexaidentity.security.statemachine.core.service.MfaStateMachineService;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import io.contexa.contexaidentity.security.core.session.HttpSessionCleanupListener;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexaidentity.security.core.bootstrap.*;
import io.contexa.contexaidentity.security.core.bootstrap.configurer.*;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.context.DefaultPlatformContext;
import io.contexa.contexaidentity.security.core.context.FlowContextFactory;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.IdentityDslRegistry;
import io.contexa.contexaidentity.security.core.mfa.policy.MfaPolicyProvider;
import io.contexa.contexaidentity.security.core.validator.*;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.filter.MfaFormAuthenticationFilter;
import io.contexa.contexaidentity.security.filter.MfaPendingAccessControlFilter;
import io.contexa.contexaidentity.security.filter.MfaRestAuthenticationFilter;
import io.contexa.contexaidentity.security.filter.RestAuthenticationFilter;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import io.contexa.contexaidentity.security.zerotrust.ChallengeMfaInitializer;
import io.contexa.contexaidentity.security.zerotrust.IngressRateLimitFilter;
import io.contexa.contexaidentity.security.zerotrust.PasskeyRegistrationGate;
import io.contexa.contexaidentity.security.zerotrust.ZeroTrustAccessControlFilter;
import io.contexa.contexaidentity.security.zerotrust.ZeroTrustChallengeFilter;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexaidentity.security.zerotrust.AgentConfirmationGate;
import io.contexa.contexacore.autonomous.agent.DelegationRegistry;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.agent.EnumerationDetector;
import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import io.contexa.contexacore.autonomous.context.registry.ResourceContextRegistry;
import jakarta.servlet.Filter;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Lazy;
import org.springframework.context.annotation.Bean;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.authentication.ott.OneTimeTokenAuthenticationFilter;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthenticationFilter;



@Slf4j
@AutoConfiguration
@AutoConfigureAfter(CoreInfrastructureAutoConfiguration.class)
@EnableConfigurationProperties({AuthContextProperties.class })
@ConditionalOnProperty(prefix = "contexa.identity.security-core", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnBean(PlatformConfig.class)
@Import(IdentitySignInConfiguration.class)
public class IdentitySecurityCoreAutoConfiguration {

    public IdentitySecurityCoreAutoConfiguration() {
    }

    @Bean(name = "contexaIdentityDslRegistry")
    @ConditionalOnMissingBean
    public IdentityDslRegistry identityDslRegistry(ApplicationContext applicationContext) {
        return new IdentityDslRegistry(applicationContext);
    }

    @Bean(name = "contexaDslValidator")
    @ConditionalOnMissingBean
    public DslValidator dslValidator(
            ObjectProvider<List<Validator<PlatformConfig>>> platformConfigValidatorsProvider,
            ObjectProvider<List<Validator<List<AuthenticationFlowConfig>>>> flowListValidatorsProvider,
            ObjectProvider<List<Validator<AuthenticationFlowConfig>>> singleFlowValidatorsProvider,
            ObjectProvider<List<Validator<AuthenticationStepConfig>>> stepValidatorsProvider) {

        List<Validator<PlatformConfig>> platformValidators = platformConfigValidatorsProvider
                .getIfAvailable(Collections::emptyList);
        List<Validator<List<AuthenticationFlowConfig>>> flowListValidators = flowListValidatorsProvider
                .getIfAvailable(Collections::emptyList);
        List<Validator<AuthenticationFlowConfig>> singleFlowValidators = singleFlowValidatorsProvider
                .getIfAvailable(Collections::emptyList);
        List<Validator<AuthenticationStepConfig>> stepValidators = stepValidatorsProvider
                .getIfAvailable(Collections::emptyList);

        return new DslValidator(
                platformValidators,
                flowListValidators,
                singleFlowValidators,
                stepValidators);
    }

    @Bean(name = "contexaLoginProcessingUrlUniquenessValidator")
    @ConditionalOnMissingBean
    public LoginProcessingUrlUniquenessValidator loginProcessingUrlUniquenessValidator() {
        return new LoginProcessingUrlUniquenessValidator();
    }

    @Bean(name = "contexaMfaFlowStructureValidator")
    @ConditionalOnMissingBean
    public MfaFlowStructureValidator mfaFlowStructureValidator() {
        return new MfaFlowStructureValidator();
    }

    @Bean(name = "contexaPasskeyOptionsValidator")
    @ConditionalOnMissingBean
    public PasskeyOptionsValidator passkeyOptionsValidator() {
        return new PasskeyOptionsValidator();
    }

    @Bean(name = "contexaMfaPasskeyRegistrationPathValidator")
    @ConditionalOnMissingBean
    public MfaPasskeyRegistrationPathValidator mfaPasskeyRegistrationPathValidator() {
        return new MfaPasskeyRegistrationPathValidator();
    }

    @Bean(name = "contexaFeatureAvailabilityValidator")
    @ConditionalOnMissingBean
    public AdapterAvailabilityValidator featureAvailabilityValidator(AdapterRegistry contexaAdapterRegistry) {
        return new AdapterAvailabilityValidator(contexaAdapterRegistry);
    }

    @Bean(name = "contexaDuplicateFlowTypeNameValidator")
    @ConditionalOnMissingBean
    public DuplicateFlowTypeNameValidator duplicateFlowTypeNameValidator() {
        return new DuplicateFlowTypeNameValidator();
    }

    @Bean(name = "contexaPlatformContext")
    @ConditionalOnMissingBean
    public PlatformContext platformContext(ApplicationContext ctx, ObjectProvider<HttpSecurity> provider) {
        return new DefaultPlatformContext(ctx, provider);
    }

    @Bean(name = "contexaAdapterRegistry")
    @ConditionalOnMissingBean
    public AdapterRegistry adapterRegistry(ApplicationContext applicationContext) {
        return new AdapterRegistry(applicationContext);
    }

    @Bean(name = "contexaPlatformContextInitializer")
    @ConditionalOnMissingBean
    public PlatformContextInitializer platformContextInitializer(PlatformContext contexaPlatformContext,
            AuthContextProperties authContextProperties,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new PlatformContextInitializer(contexaPlatformContext, authContextProperties, objectMapper);
    }

    @Bean(name = "contexaFlowConfigurer")
    @ConditionalOnMissingBean(FlowConfigurer.class)
    public SecurityConfigurer flowConfigurer() {
        return new FlowConfigurer();
    }

    @Bean(name = "contexaGlobalConfigurer")
    @ConditionalOnMissingBean(GlobalConfigurer.class)
    public SecurityConfigurer globalConfigurer() {
        return new GlobalConfigurer();
    }

    @Bean(name = "contexaFactorFilterProvider")
    @ConditionalOnMissingBean
    public ConfiguredFactorFilterProvider factorFilterProvider() {
        return new ConfiguredFactorFilterProvider();
    }

    @Bean(name = "contexaSecurityFilterChainRegistrar")
    @ConditionalOnMissingBean
    public SecurityFilterChainRegistrar securityFilterChainRegistrar(
            ConfiguredFactorFilterProvider contexaFactorFilterProvider,
            AdapterRegistry contexaAdapterRegistry) {
        Map<String, Class<? extends Filter>> stepFilterClasses = Map.ofEntries(
                Map.entry("form", UsernamePasswordAuthenticationFilter.class),
                Map.entry("rest", RestAuthenticationFilter.class),
                Map.entry("mfa_rest", MfaRestAuthenticationFilter.class),
                Map.entry("mfa_form", MfaFormAuthenticationFilter.class),
                Map.entry("ott", OneTimeTokenAuthenticationFilter.class),
                Map.entry("mfa_ott", OneTimeTokenAuthenticationFilter.class),
                Map.entry("passkey", WebAuthnAuthenticationFilter.class),
                Map.entry("mfa_passkey", WebAuthnAuthenticationFilter.class));
        return new SecurityFilterChainRegistrar(contexaFactorFilterProvider, stepFilterClasses);
    }

    @Bean(name = "contexaFlowContextFactory")
    @ConditionalOnMissingBean
    public FlowContextFactory flowContextFactory(ApplicationContext applicationContext) {
        return new FlowContextFactory(applicationContext);
    }

    @Bean(name = "contexaSecurityPlatform")
    @ConditionalOnMissingBean
    public SecurityPlatform securityPlatform(PlatformContext context,
            ObjectProvider<SecurityConfigurer> allRegisteredConfigurersProvider,
            AdapterRegistry contexaAdapterRegistry,
            PlatformContextInitializer contexaPlatformContextInitializer,
            SecurityFilterChainRegistrar contexaSecurityFilterChainRegistrar,
            FlowContextFactory contexaFlowContextFactory,
            PlatformConfig platformConfig) {
        contexaPlatformContextInitializer.initializeSharedObjects();

        DefaultSecurityConfigurerProvider configurerProvider = new DefaultSecurityConfigurerProvider(
                allRegisteredConfigurersProvider, contexaAdapterRegistry);

        return new SecurityPlatformInitializer(
                context,
                platformConfig,
                contexaSecurityFilterChainRegistrar,
                contexaFlowContextFactory,
                new SecurityConfigurerOrchestrator(configurerProvider));
    }

    @Bean(name = "contexaPlatformBootstrap")
    @ConditionalOnMissingBean
    public PlatformBootstrap platformBootstrap(SecurityPlatform contexaSecurityPlatform,
            PlatformConfig platformConfig,
            AdapterRegistry registry,
            DslValidator contexaDslValidator,
            BridgeProperties bridgeProperties,
            ObjectProvider<SecurityConfigurer> securityConfigurerProvider) {
        securityConfigurerProvider.orderedStream().forEach(configurer -> {
            if (log.isDebugEnabled()) {
                log.debug("Materialized security configurer before platform bootstrap: {}",
                        configurer.getClass().getSimpleName());
            }
        });
        return new PlatformBootstrap(contexaSecurityPlatform, platformConfig, registry, contexaDslValidator, bridgeProperties);
    }

    @Bean(name = "contexaAuthResponseWriter")
    @ConditionalOnMissingBean
    public AuthResponseWriter authResponseWriter(@Qualifier("contexaObjectMapper") ObjectMapper objectMapper) {
        return new JsonAuthResponseWriter(objectMapper);
    }

    @Bean(name = "contexaChallengeMfaInitializer")
    @ConditionalOnMissingBean
    public ChallengeMfaInitializer challengeMfaInitializer(
            MfaSessionRepository sessionRepository,
            MfaStateMachineIntegrator stateMachineIntegrator,
            MfaPolicyProvider mfaPolicyProvider,
            PlatformConfig platformConfig) {
        return new ChallengeMfaInitializer(
                sessionRepository, stateMachineIntegrator, mfaPolicyProvider, platformConfig);
    }

    @Bean(name = "contexaZeroTrustChallengeFilter")
    @ConditionalOnMissingBean
    public ZeroTrustChallengeFilter zeroTrustChallengeFilter(
            ChallengeMfaInitializer contexaChallengeMfaInitializer,
            AuthResponseWriter responseWriter,
            AuthUrlProvider contexaAuthUrlProvider,
            MfaSessionRepository sessionRepository,
            MfaStateMachineIntegrator stateMachineIntegrator,
            DistributedLockService lockService,
            MfaFlowUrlRegistry contexaMfaFlowUrlRegistry,
            ZeroTrustActionRepository actionRepository,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<UnanalysedRequestRecorder> unanalysedRequestRecorder,
            ObjectProvider<AgentConfirmationService> agentConfirmations,
            ObjectProvider<DelegationRegistry> delegationRegistry,
            ObjectProvider<AgentScopeService> agentScopes,
            ObjectProvider<AgentCallGuard> agentCallGuard,
            ObjectProvider<ResourceContextRegistry> resourceContextRegistry,
            ObjectProvider<VerificationLearningService> verificationLearning,
            ObjectProvider<BridgeProperties> bridgeProperties,
            ObjectProvider<SandboxStepUp> sandboxStepUp) {

        ZeroTrustChallengeFilter filter = new ZeroTrustChallengeFilter(
                contexaChallengeMfaInitializer, responseWriter, contexaAuthUrlProvider,
                sessionRepository, stateMachineIntegrator, lockService, contexaMfaFlowUrlRegistry, actionRepository,
                securityZeroTrustProperties);
        filter.setUnanalysedRequestRecorder(unanalysedRequestRecorder.getIfAvailable());
        // A stored CHALLENGE is enforced under ENFORCE only.
        filter.setEnforcing(securityZeroTrustProperties::isEnforcementEnabled);
        // In mode SANDBOX, where the application signs its users in, a CHALLENGE goes to Contexa's step-up.
        if (enforcesFromFilterSlot(bridgeProperties)) {
            filter.setSandboxStepUp(sandboxStepUp.getIfAvailable());
        }
        // Agents' requests meet their accountable person's confirmation.
        AgentConfirmationService confirmations = agentConfirmations.getIfAvailable();
        if (confirmations != null) {
            SecurityZeroTrustProperties.AgentSettings agent = securityZeroTrustProperties.getAgent();
            AgentConfirmationGate gate = new AgentConfirmationGate(confirmations, actionRepository, responseWriter,
                    agent.getConfirmationMaxBodyBytes(), agent.getConfirmationLinkBaseUrl(), null);
            gate.setDelegationRegistry(delegationRegistry.getIfAvailable());
            // A request outside an agent's narrowed scope is refused.
            gate.setScopes(agentScopes.getIfAvailable());
            // The call limits and the denial alarm of agents.
            gate.setCallGuard(agentCallGuard.getIfAvailable());
            // Controller @Protectable(actions = ...) declarations are read when enforcing narrowed scopes.
            gate.setResourceContextRegistry(resourceContextRegistry.getIfAvailable());
            // The record of the decision a person's confirmation answered says so.
            gate.setVerificationLearning(verificationLearning.getIfAvailable());
            // In the report-only mode the gate records and lets the request on.
            gate.setEnforcing(securityZeroTrustProperties::isEnforcementEnabled);
            filter.setAgentConfirmationGate(gate);
        }
        return filter;
    }

    /**
     * Under mode SANDBOX Contexa builds no main chain, so the filter runs in Contexa's filter slot right after the
     * application's Spring Security chain. Under mode
     * FULL it runs inside Contexa's chain only and stays out of the slot.
     */
    @Bean(name = "contexaZeroTrustChallengeFilterRegistrationBean")
    @ConditionalOnBean(ZeroTrustChallengeFilter.class)
    public ContexaSlotFilterRegistration<ZeroTrustChallengeFilter> zeroTrustChallengeFilterRegistrationBean(
            ZeroTrustChallengeFilter contexaZeroTrustChallengeFilter,
            ObjectProvider<BridgeProperties> bridgeProperties,
            ObjectProvider<SecurityFilterProperties> securityProperties) {
        ContexaSlotFilterRegistration<ZeroTrustChallengeFilter> registration = ContexaServletFilterOrder.member(
                contexaZeroTrustChallengeFilter, "contexaZeroTrustChallengeFilter",
                ContexaServletFilterOrder.securityFilterOrder(securityProperties), ContexaServletFilterOrder.CHALLENGE);
        registration.setEnabled(enforcesFromFilterSlot(bridgeProperties));
        return registration;
    }

    /** Whether Contexa enforces from its filter slot (mode SANDBOX, no main chain of Contexa's); the mode decides it. */
    private static boolean enforcesFromFilterSlot(ObjectProvider<BridgeProperties> bridgeProperties) {
        BridgeProperties properties = bridgeProperties != null ? bridgeProperties.getIfAvailable() : null;
        return properties != null && properties.operatingBehaviour().enforcesFromServletFilters();
    }

    @Bean(name = "contexaZeroTrustChallengeConfigurer")
    @ConditionalOnMissingBean
    public ZeroTrustChallengeConfigurer zeroTrustChallengeConfigurer(
            ZeroTrustChallengeFilter contexaZeroTrustChallengeFilter) {
        return new ZeroTrustChallengeConfigurer(contexaZeroTrustChallengeFilter);
    }

    @Bean(name = "contexaZeroTrustAccessControlFilter")
    @ConditionalOnMissingBean
    public ZeroTrustAccessControlFilter zeroTrustAccessControlFilter(
            ZeroTrustActionRepository actionRedisRepository,
            AuthResponseWriter responseWriter,
            IBlockedUserRecorder contexaBlockedUserRecorder,
            ChallengeMfaInitializer contexaChallengeMfaInitializer,
            AuthUrlProvider contexaAuthUrlProvider,
            BlockingSignalBroadcaster contexaBlockingDecisionRegistry,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            MfaFlowUrlRegistry contexaMfaFlowUrlRegistry,
            ObjectProvider<UnanalysedRequestRecorder> unanalysedRequestRecorder,
            ObjectProvider<AgentContainmentService> agentContainment,
            ObjectProvider<BridgeProperties> bridgeProperties,
            ObjectProvider<SandboxStepUp> sandboxStepUp,
            ObjectProvider<TieredStrategyProperties> tieredStrategyProperties,
            ObjectProvider<BlockMfaStateStore> blockMfaStateStore) {
        ZeroTrustAccessControlFilter filter = new ZeroTrustAccessControlFilter(actionRedisRepository, responseWriter,
                contexaBlockedUserRecorder, contexaChallengeMfaInitializer, contexaAuthUrlProvider, contexaBlockingDecisionRegistry,
                securityZeroTrustProperties.getMaxBlockMfaAttempts(), contexaMfaFlowUrlRegistry);
        filter.setUnanalysedRequestRecorder(unanalysedRequestRecorder.getIfAvailable());
        // An administrator under a BLOCK who passed MFA reaches the block list.
        filter.setBlockMfaStateStore(blockMfaStateStore.getIfAvailable());
        // A stored BLOCK or ESCALATE is enforced under ENFORCE only.
        filter.setEnforcing(securityZeroTrustProperties::isEnforcementEnabled);
        filter.setMonitoringHeaders(securityZeroTrustProperties.isMonitoringHeaders());
        // An agent whose escalation turns into a block is stopped.
        agentContainment.ifAvailable(filter::setAgentContainment);
        // With allow-escalate-final-action off an ESCALATE is never held or promoted here.
        filter.setEscalateTerminalAction(tieredStrategyProperties.getIfAvailable(TieredStrategyProperties::new)
                .getLayer2().escalateTerminalAction());
        // In mode SANDBOX, where the application signs its users in, a BLOCK's release by MFA goes to the step-up.
        if (enforcesFromFilterSlot(bridgeProperties)) {
            filter.setSandboxStepUp(sandboxStepUp.getIfAvailable());
        }
        return filter;
    }

    /** Attaches opt-in subject-tier ingress rate limiter and enumeration detector to ZeroTrustAccessControlFilter. */
    @Bean(name = "contexaZeroTrustAccessControlGuardsBinding")
    public SmartInitializingSingleton zeroTrustAccessControlGuardsBinding(
            ObjectProvider<ZeroTrustAccessControlFilter> filterProvider,
            ObjectProvider<IngressRateLimitService> ingressRateLimitProvider,
            ObjectProvider<EnumerationDetector> enumerationDetectorProvider) {
        return () -> filterProvider.ifAvailable(filter -> {
            filter.setIngressRateLimitService(ingressRateLimitProvider.getIfAvailable());
            filter.setEnumerationDetector(enumerationDetectorProvider.getIfAvailable());
        });
    }

    /** Pre-authentication GLOBAL/IP/CONFIRMATION_POLL/AUTHZEN rate limiter (registered only when explicitly enabled). */
    @Bean(name = "contexaIngressRateLimitFilterRegistration")
    @ConditionalOnMissingBean(name = "contexaIngressRateLimitFilterRegistration")
    @ConditionalOnProperty(prefix = "contexa.security.zerotrust.agent.ingress-rate-limit", name = "enabled", havingValue = "true")
    public FilterRegistrationBean<IngressRateLimitFilter> ingressRateLimitFilterRegistration(
            IngressRateLimitService rateLimiter,
            ObjectProvider<TieredStrategyProperties> tieredStrategyProperties,
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustProperties,
            ObjectProvider<SecurityFilterProperties> securityProperties) {
        TieredStrategyProperties tiered = tieredStrategyProperties.getIfAvailable(TieredStrategyProperties::new);
        SecurityZeroTrustProperties zt = zeroTrustProperties.getIfAvailable(SecurityZeroTrustProperties::new);
        TieredStrategyProperties.Security sec = tiered.getSecurity();
        ClientIpResolutionPolicy ipPolicy = ClientIpResolutionPolicy.of(
                sec.isTrustedProxyValidationEnabled(), sec.getTrustedProxies());
        IngressRateLimitFilter filter = new IngressRateLimitFilter(
                rateLimiter, ipPolicy, zt.getAuthzen().getBasePath());
        FilterRegistrationBean<IngressRateLimitFilter> reg = new FilterRegistrationBean<>(filter);
        reg.setName("contexaIngressRateLimitFilter");
        reg.setOrder(ContexaServletFilterOrder.securityFilterOrder(securityProperties)
                + ContexaServletFilterOrder.INGRESS_RATE_LIMIT);
        reg.addUrlPatterns("/*");
        return reg;
    }

    /** As the CHALLENGE filter: in Contexa's filter slot under mode SANDBOX, inside Contexa's chain only under mode FULL. */
    @Bean(name = "contexaZeroTrustAccessControlFilterRegistrationBean")
    @ConditionalOnBean(ZeroTrustAccessControlFilter.class)
    public ContexaSlotFilterRegistration<ZeroTrustAccessControlFilter> zeroTrustAccessControlFilterRegistrationBean(
            ZeroTrustAccessControlFilter contexaZeroTrustAccessControlFilter,
            ObjectProvider<BridgeProperties> bridgeProperties,
            ObjectProvider<SecurityFilterProperties> securityProperties) {
        ContexaSlotFilterRegistration<ZeroTrustAccessControlFilter> registration = ContexaServletFilterOrder.member(
                contexaZeroTrustAccessControlFilter, "contexaZeroTrustAccessControlFilter",
                ContexaServletFilterOrder.securityFilterOrder(securityProperties), ContexaServletFilterOrder.ACCESS_CONTROL);
        registration.setEnabled(enforcesFromFilterSlot(bridgeProperties));
        return registration;
    }

    @Bean(name = "contexaZeroTrustAccessControlConfigurer")
    @ConditionalOnMissingBean
    @ConditionalOnBean(ZeroTrustAccessControlFilter.class)
    public ZeroTrustAccessControlConfigurer zeroTrustAccessControlConfigurer(
            ZeroTrustAccessControlFilter contexaZeroTrustAccessControlFilter) {
        return new ZeroTrustAccessControlConfigurer(contexaZeroTrustAccessControlFilter);
    }

    @Bean(name = "contexaMfaPendingAccessControlFilter")
    @ConditionalOnMissingBean
    public MfaPendingAccessControlFilter mfaPendingAccessControlFilter(
            AuthUrlProvider contexaAuthUrlProvider,
            MfaFlowUrlRegistry contexaMfaFlowUrlRegistry,
            MfaSessionRepository contexaMfaSessionRepository,
            AuthResponseWriter contexaAuthResponseWriter,
            Environment environment) {
        String errorPath = environment.getProperty("spring.web.error.path",
                environment.getProperty("error.path", "/error"));
        return new MfaPendingAccessControlFilter(contexaAuthUrlProvider, contexaMfaFlowUrlRegistry,
                contexaMfaSessionRepository, contexaAuthResponseWriter, errorPath);
    }

    /**
     * Holds the passkey registration of Contexa's own sign-in to the gate. The flow is looked up when a request
     * comes, as the chains that say whether one exists are built after this bean, and for the realm of that request:
     * the console's administrators verify in their own flow, the application's users in one of the application's.
     */
    @Bean(name = "contexaPasskeyRegistrationGate")
    @Lazy(false)
    @ConditionalOnMissingBean
    @ConditionalOnBean(MfaPendingAccessControlFilter.class)
    public PasskeyRegistrationGate passkeyRegistrationGate(
            MfaPendingAccessControlFilter contexaMfaPendingAccessControlFilter,
            ZeroTrustActionRepository actionRepository,
            SecurityZeroTrustProperties securityZeroTrustProperties,
            ObjectProvider<ZeroTrustChallengeFilter> challengeFilter) {
        PasskeyRegistrationGate gate = new PasskeyRegistrationGate(actionRepository,
                securityZeroTrustProperties::isEnforcementEnabled, request -> {
                    ZeroTrustChallengeFilter challenge = challengeFilter.getIfAvailable();
                    return challenge != null && challenge.challengeProcedureAvailable(request);
                });
        contexaMfaPendingAccessControlFilter.setPasskeyRegistrationGate(gate, challengeFilter::getIfAvailable);
        return gate;
    }

    @Bean(name = "contexaMfaPendingAccessControlFilterRegistrationBean")
    @ConditionalOnBean(MfaPendingAccessControlFilter.class)
    public FilterRegistrationBean<MfaPendingAccessControlFilter> mfaPendingAccessControlFilterRegistrationBean(
            MfaPendingAccessControlFilter contexaMfaPendingAccessControlFilter) {
        FilterRegistrationBean<MfaPendingAccessControlFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(contexaMfaPendingAccessControlFilter);
        registrationBean.setEnabled(false);
        return registrationBean;
    }

    /**
     * Contexa's flow chains carry the restriction of a pending sign-in themselves. This member of the filter slot holds the
     * requests of every other chain to it, in every mode: an application chain reads a pending sign-in from the session.
     */
    @Bean(name = "contexaPendingSignInFilterRegistrationBean")
    @ConditionalOnBean(MfaPendingAccessControlFilter.class)
    public ContexaSlotFilterRegistration<OncePerRequestFilter> pendingSignInFilterRegistrationBean(
            MfaPendingAccessControlFilter contexaMfaPendingAccessControlFilter,
            ObjectProvider<SecurityFilterProperties> securityProperties) {
        return ContexaServletFilterOrder.member(
                contexaMfaPendingAccessControlFilter.applicationChainFilter(), "contexaPendingSignInFilter",
                ContexaServletFilterOrder.securityFilterOrder(securityProperties), ContexaServletFilterOrder.PENDING_SIGN_IN);
    }

    @Bean(name = "contexaMfaPendingAccessControlConfigurer")
    @ConditionalOnMissingBean
    @ConditionalOnBean(MfaPendingAccessControlFilter.class)
    public MfaPendingAccessControlConfigurer mfaPendingAccessControlConfigurer(
            MfaPendingAccessControlFilter contexaMfaPendingAccessControlFilter) {
        return new MfaPendingAccessControlConfigurer(contexaMfaPendingAccessControlFilter);
    }

    @Bean(name = "contexaHttpSessionCleanupListener")
    @ConditionalOnMissingBean
    public HttpSessionCleanupListener httpSessionCleanupListener(
            ObjectProvider<ZeroTrustSecurityService> zeroTrustSecurityService,
            ObjectProvider<MfaSessionRepository> mfaSessionRepository,
            ObjectProvider<MfaStateMachineService> mfaStateMachineService) {
        return new HttpSessionCleanupListener(zeroTrustSecurityService, mfaSessionRepository, mfaStateMachineService);
    }
}
