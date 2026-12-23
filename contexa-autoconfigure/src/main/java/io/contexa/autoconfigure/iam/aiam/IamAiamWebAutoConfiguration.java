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
package io.contexa.autoconfigure.iam.aiam;

import io.contexa.autoconfigure.core.ContexaOwnBeans;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.autonomous.store.InMemoryBlockMfaStateStore;
import io.contexa.contexacore.autonomous.store.RedisBlockMfaStateStore;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexacore.std.streaming.StandardStreamingService;
import io.contexa.contexaiam.admin.web.auth.service.BlockedUserService;
import io.contexa.contexaiam.admin.web.i18n.SeedTexts;
import io.contexa.contexaiam.aiam.interpretation.InterpretationSources;
import io.contexa.contexaiam.aiam.interpretation.MethodTargets;
import io.contexa.contexaiam.aiam.interpretation.PolicyDrafts;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretationService;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.event.ZeroTrustSsePublisher;
import io.contexa.contexaiam.aiam.web.*;
import io.contexa.contexaiam.properties.SecurityStepUpProperties;
import io.contexa.contexaiam.repository.BlockedUserJpaRepository;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDecisionEvaluator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyDraftSimulator;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.DomainPermissionEvaluator;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.config.ConfigurableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;


@AutoConfiguration
@AutoConfigureAfter(name = {
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration",
        "io.contexa.contexacommon.config.redis.CommonRedisAutoConfiguration"
})
@EnableConfigurationProperties(SecurityStepUpProperties.class)
public class IamAiamWebAutoConfiguration {

    @Bean(name = "contexaAiApiController")
    @ConditionalOnMissingBean
    public AiApiController aiApiController(
            AICoreOperations<PolicyContext> contexaAiNativeProcessor,
            StandardStreamingService streamingService,
            ObjectProvider<MessageSource> messageSource) {
        return new AiApiController(contexaAiNativeProcessor, streamingService, messageSource.getIfAvailable());
    }

    /** Works out what a policy request means for this installation: its roles, its conditions and the resource chosen. */
    @Bean(name = "contexaPolicyInterpretationService")
    @ConditionalOnMissingBean
    public PolicyInterpretationService policyInterpretationService(
            RoleRepository roleRepository,
            PermissionRepository permissionRepository,
            ManagedResourceRepository managedResourceRepository,
            ConditionTemplateRepository conditionTemplateRepository,
            PolicyRepository policyRepository,
            BusinessPolicyService contexaBusinessPolicyService,
            PolicyDecisionEvaluator contexaPolicyDecisionEvaluator,
            ObjectProvider<DomainPermissionEvaluator> domainPermissionEvaluators,
            ObjectProvider<SeedTexts> seedTexts,
            ConfigurableBeanFactory beanFactory,
            MessageSource messageSource) {
        RoleHierarchy roleHierarchy = ContexaOwnBeans.roleHierarchy(beanFactory);
        InterpretationSources sources = new InterpretationSources(roleRepository, permissionRepository, managedResourceRepository,
                conditionTemplateRepository, roleHierarchy, seedTexts.getIfAvailable(), messageSource);
        PolicyDraftSimulator simulator = new PolicyDraftSimulator(policyRepository, roleRepository, roleHierarchy,
                contexaPolicyDecisionEvaluator);
        return new PolicyInterpretationService(sources,
                new MethodTargets(beanFactory.getBeanClassLoader(), domainPermissionEvaluators.orderedStream().toList()),
                new PolicyDrafts(sources, contexaBusinessPolicyService, simulator, policyRepository, conditionTemplateRepository));
    }

    @Bean(name = "contexaPolicyInterpretationController")
    @ConditionalOnMissingBean
    public PolicyInterpretationController policyInterpretationController(
            AICoreOperations<PolicyContext> contexaAiNativeProcessor,
            StandardStreamingService streamingService,
            PolicyInterpretationService contexaPolicyInterpretationService,
            MessageSource messageSource) {
        return new PolicyInterpretationController(contexaAiNativeProcessor, streamingService, contexaPolicyInterpretationService,
                messageSource);
    }

    @Bean(name = "contexaZeroTrustSseController")
    @ConditionalOnMissingBean
    public ZeroTrustSseController zeroTrustSseController(
            ZeroTrustSsePublisher contexaZeroTrustSsePublisher) {
        return new ZeroTrustSseController(contexaZeroTrustSsePublisher);
    }

    @Bean(name = "contexaZeroTrustPageController")
    @ConditionalOnMissingBean
    public ZeroTrustPageController zeroTrustPageController(BlockMfaStateStore blockMfaStateStore,
                                                            BlockedUserService contexaBlockedUserService,
                                                            SecurityZeroTrustProperties securityZeroTrustProperties,
                                                            ObjectProvider<BridgeProperties> bridgeProperties) {
        ZeroTrustPageController controller = new ZeroTrustPageController(blockMfaStateStore, contexaBlockedUserService,
                securityZeroTrustProperties);
        // In mode SANDBOX the block list lies behind the sign-in of the flow of Contexa's administrators.
        BridgeProperties bridge = bridgeProperties.getIfAvailable();
        controller.setBlockListOffered(bridge == null || !bridge.operatingBehaviour().enforcesFromServletFilters());
        return controller;
    }

    @Bean(name = "contexaZeroTrustUnblockController")
    @ConditionalOnMissingBean
    public ZeroTrustUnblockController zeroTrustUnblockController(
            BlockedUserService contexaBlockedUserService, BlockMfaStateStore blockMfaStateStore,
            SecurityZeroTrustProperties securityZeroTrustProperties) {
        return new ZeroTrustUnblockController(contexaBlockedUserService, blockMfaStateStore, securityZeroTrustProperties);
    }

    @Configuration
    @ConditionalOnProperty(name = "contexa.infrastructure.mode", havingValue = "distributed")
    @ConditionalOnBean(type = "org.springframework.data.redis.core.StringRedisTemplate")
    static class DistributedBlockMfaConfig {

        @Bean(name = "contexaRedisBlockMfaStateStore")
        @ConditionalOnMissingBean(BlockMfaStateStore.class)
        public RedisBlockMfaStateStore redisBlockMfaStateStore(ObjectProvider<StringRedisTemplate> stringRedisTemplate,
                                                               @Qualifier("contexaStringRedisTemplate") ObjectProvider<StringRedisTemplate> contexaStrings,
                                                               ZeroTrustActionRepository actionRepository) {
            // the application's template only when Contexa's own is missing (a lazy host's template is not made for nothing)
            return new RedisBlockMfaStateStore(contexaStrings.getIfAvailable(stringRedisTemplate::getObject), actionRepository);
        }
    }

    @Configuration
    static class StandaloneBlockMfaConfig {

        @Bean(name = "contexaInMemoryBlockMfaStateStore")
        @ConditionalOnMissingBean(BlockMfaStateStore.class)
        public InMemoryBlockMfaStateStore inMemoryBlockMfaStateStore(
                ZeroTrustActionRepository actionRepository) {
            return new InMemoryBlockMfaStateStore(actionRepository);
        }
    }
}

