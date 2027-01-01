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
package io.contexa.autoconfigure.iam;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import tools.jackson.databind.ObjectMapper;
import com.querydsl.jpa.impl.JPAQueryFactory;
import io.contexa.contexacore.autonomous.service.AuthorizationDenialRecorder;
import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.security.HeldBean;
import io.contexa.contexacommon.security.authority.ReloadableRoleHierarchy;
import io.contexa.contexacommon.security.bridge.web.BridgeResolutionFilter;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.repository.ProtectableRapidReentryRepository;
import io.contexa.contexacore.autonomous.service.SynchronousProtectableDecisionService;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexaiam.security.xacml.pep.AuthorizationManagerMethodInterceptor;
import io.contexa.contexaiam.security.xacml.pep.ProtectableLlmSuppressionWriter;
import io.contexa.contexaiam.security.xacml.pep.ProtectableMethodAuthorizationManager;
import io.contexa.autoconfigure.ai.ContexaServletFilterOrder;
import io.contexa.autoconfigure.ai.ContexaSlotFilterRegistration;
import io.contexa.contexaiam.security.xacml.pep.ProtectableRapidReentryGuard;
import io.contexa.contexaiam.security.xacml.pep.ProtectableRefusalFilter;
import io.contexa.contexaiam.security.xacml.pep.ProtectableResourceCertificationGate;
import io.contexa.contexaiam.security.xacml.pep.UrlPolicyEnforcementFilter;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import lombok.extern.slf4j.Slf4j;
import org.springframework.aop.Pointcut;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.aop.support.ComposablePointcut;
import org.springframework.aop.support.Pointcuts;
import org.springframework.beans.factory.annotation.Qualifier;
import io.contexa.contexaiam.security.xacml.pep.DelegatorAuthority;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.context.annotation.Import;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Role;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.orm.jpa.SharedEntityManagerCreator;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;

@Slf4j
@AutoConfiguration
@Import(IamFullModeInfrastructureConfiguration.class)
public class IamInfrastructureAutoConfiguration {

    /**
     * Contexa's query factory over Contexa's own database, in every way of running Contexa and beside a query factory of the
     * application's, which it never replaces: it is no autowire candidate, and Contexa's repositories take it by its name.
     */
    @Bean(name = "contexaJpaQueryFactory", defaultCandidate = false)
    @ConditionalOnMissingBean(name = "contexaJpaQueryFactory")
    public JPAQueryFactory jpaQueryFactory(
            @Qualifier("contexaEntityManagerFactory") EntityManagerFactory entityManagerFactory) {
        EntityManager entityManager = SharedEntityManagerCreator.createSharedEntityManager(entityManagerFactory);
        return new JPAQueryFactory(entityManager);
    }

    /**
     * The encoder of Contexa's own accounts; not the application's PasswordEncoder. Held in a bean of no shared type: Spring Security looks
     * a PasswordEncoder up by type for the application's authentication and finds a sole one even if it is no autowire candidate.
     */
    @Bean(name = "contexaPasswordEncoder")
    @ConditionalOnMissingBean(name = "contexaPasswordEncoder")
    public HeldBean<PasswordEncoder> passwordEncoder() {
        return new HeldBean<>(PasswordEncoderFactories.createDelegatingPasswordEncoder());
    }

    @Bean(name = "contexaProtectableRapidReentryGuard")
    @ConditionalOnMissingBean
    public ProtectableRapidReentryGuard protectableRapidReentryGuard(
            ProtectableRapidReentryRepository protectableRapidReentryRepository,
            SecurityZeroTrustProperties zeroTrustProperties) {
        return new ProtectableRapidReentryGuard(
                protectableRapidReentryRepository,
                Duration.ofMillis(Math.max(0L, zeroTrustProperties.getProtectable().getRapidReentryWindowMs())));
    }

    /**
     * The @Protectable method advisor. The auto-proxy creator looks advisors up while post-processors are registered,
     * so this advisor takes its collaborators as providers and resolves them once every singleton exists (or at its
     * first call): resolving them at its creation made their whole graph (the decision service, the language models,
     * the data sources) miss the post-processors not yet registered, and left @Protectable methods among them
     * unprotected. It is an infrastructure bean, as Spring Security's method advisors are. The bridge's resolution of the
     * request resolves, at the decision, a user the application made known after Contexa's request filters.
     */
    @Bean(name = "contexaProtectableAuthorizationAdvisor")
    @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
    @ConditionalOnMissingBean
    public static AuthorizationManagerMethodInterceptor protectableAuthorizationAdvisor(
            ObjectProvider<ProtectableMethodAuthorizationManager> protectableMethodAuthorizationManager,
            ObjectProvider<ProtectableRapidReentryGuard> protectableRapidReentryGuard,
            ObjectProvider<ZeroTrustEventPublisher> zeroTrustEventPublisher,
            ObjectProvider<SynchronousProtectableDecisionService> synchronousProtectableDecisionServiceProvider,
            ObjectProvider<ProtectableResourceCertificationGate> protectableResourceCertificationGateProvider,
            ObjectProvider<ProtectableLlmSuppressionWriter> protectableLlmSuppressionWriterProvider,
            ObjectProvider<AuthorizationDenialRecorder> authorizationDenialRecorderProvider,
            ObjectProvider<SecurityZeroTrustProperties> securityZeroTrustProperties,
            ObjectProvider<DelegatorAuthority> delegatorAuthorityProvider,
            ObjectProvider<ZeroTrustCoverageCounter> coverageCounterProvider,
            ObjectProvider<BridgeResolutionFilter> bridgeResolutionFilterProvider) {

        Pointcut pointcut = new ComposablePointcut(classOrMethod());
        AtomicReference<AuthorizationManagerMethodInterceptor> advisor = new AtomicReference<>();
        AuthorizationManagerMethodInterceptor interceptor = new AuthorizationManagerMethodInterceptor(pointcut, () -> {
            AuthorizationManagerMethodInterceptor resolving = advisor.get();
            resolving.setAuthorizationManager(protectableMethodAuthorizationManager.getObject());
            resolving.setRapidReentryGuard(protectableRapidReentryGuard.getObject());
            resolving.setZeroTrustEventPublisher(zeroTrustEventPublisher.getObject());
            synchronousProtectableDecisionServiceProvider.ifAvailable(resolving::setSynchronousProtectableDecisionService);
            protectableResourceCertificationGateProvider.ifAvailable(resolving::setProtectableResourceCertificationGate);
            protectableLlmSuppressionWriterProvider.ifAvailable(resolving::setProtectableLlmSuppressionWriter);
            authorizationDenialRecorderProvider.ifAvailable(resolving::setAuthorizationDenialRecorder);
            SecurityZeroTrustProperties ztProps = securityZeroTrustProperties.getObject();
            resolving.setSecurityZeroTrustProperties(ztProps);
            resolving.setFailClosedOnStoreFailureForSensitive(
                    ztProps.getProtectable().isFailClosedOnStoreFailureForSensitive());
            delegatorAuthorityProvider.ifAvailable(resolving::setDelegatorAuthority);
            coverageCounterProvider.ifAvailable(resolving::setCoverageCounter);
            bridgeResolutionFilterProvider.ifAvailable(bridge -> {
                resolving.setIdentityResolution(bridge::resolveAtDecision);
                resolving.setIdentityWithoutRequest(bridge::identityWithoutRequest);
            });
        });
        advisor.set(interceptor);
        return interceptor;
    }

    /**
     * Answers a refusal of the advisor that no Spring Security chain answered, on a path no chain of the application covers
     * (the servlet container answered 500 there). It runs right ahead of the Spring Security filter, so on a path a chain
     * covers that chain's exception translation answers first, as it did. In every way of running Contexa: Contexa's own chain
     * covers every path only while its sign-in flow has no URL prefix.
     */
    @Bean(name = "contexaProtectableRefusalFilterRegistration")
    @ConditionalOnMissingBean(name = "contexaProtectableRefusalFilterRegistration")
    public FilterRegistrationBean<ProtectableRefusalFilter> protectableRefusalFilterRegistration(
            ObjectProvider<SecurityFilterProperties> securityProperties) {
        FilterRegistrationBean<ProtectableRefusalFilter> registration =
                new FilterRegistrationBean<>(new ProtectableRefusalFilter());
        registration.setName("contexaProtectableRefusalFilter");
        registration.setOrder(ContexaServletFilterOrder.securityFilterOrder(securityProperties) - 1);
        registration.addUrlPatterns("/*");
        return registration;
    }

    /** The advisor exists before the stores do: it is told about them once every singleton exists. */
    @Bean(name = "contexaProtectableAdvisorStores")
    public SmartInitializingSingleton protectableAdvisorStores(
            ObjectProvider<AuthorizationManagerMethodInterceptor> advisor, ObjectProvider<ContexaStores> contexaStores) {
        return () -> contexaStores.ifAvailable(stores -> advisor.ifAvailable(found -> found.setContexaStores(stores)));
    }

    /** Wires AgentScopeService into the advisor once singletons exist so @Service @Protectable(EXPORT) enforces narrowing. */
    @Bean(name = "contexaProtectableAdvisorAgentScope")
    public SmartInitializingSingleton protectableAdvisorAgentScope(
            ObjectProvider<AuthorizationManagerMethodInterceptor> advisor,
            ObjectProvider<AgentScopeService> agentScopeService) {
        return () -> agentScopeService.ifAvailable(scope -> advisor.ifAvailable(found -> found.setAgentScopeService(scope)));
    }

    @Bean(name = "contexaProtectableLlmSuppressionWriter")
    @ConditionalOnMissingBean
    public ProtectableLlmSuppressionWriter protectableLlmSuppressionWriter(
            @Qualifier("contexaJdbcTemplate") ObjectProvider<JdbcOperations> jdbcOperationsProvider,
            @Qualifier("contexaObjectMapper") ObjectProvider<ObjectMapper> objectMapperProvider,
            @Qualifier("contexaTransactionManager") PlatformTransactionManager transactionManager) {
        ObjectMapper objectMapper = objectMapperProvider.getIfAvailable(ContexaJsonMappers::mapper);
        return new ProtectableLlmSuppressionWriter(
                jdbcOperationsProvider::getIfAvailable,
                objectMapper,
                transactionManager);
    }

    private static Pointcut classOrMethod() {
        return Pointcuts.union(
                new AnnotationMatchingPointcut(null, Protectable.class, true),
                new AnnotationMatchingPointcut(Protectable.class, true));
    }

    /**
     * Contexa's own role hierarchy, for Contexa's own accounts. Held in a bean of no shared type: Spring Security looks a RoleHierarchy up
     * by type for the application's authorization and finds a sole one even if it is no autowire candidate, and the application's
     * decisions would follow the rules the console of Contexa loads into it.
     */
    @Bean(name = "contexaRoleHierarchy")
    @ConditionalOnMissingBean(name = "contexaRoleHierarchy")
    public HeldBean<ReloadableRoleHierarchy> roleHierarchy() {
        return new HeldBean<>(new ReloadableRoleHierarchy());
    }

    /** Wires opt-in fail-closed URL policy evaluation while keeping IamXacmlPepAutoConfiguration bean count unchanged. */
    @Bean(name = "contexaUrlPolicyEnforcementFilterPolicy")
    public SmartInitializingSingleton urlPolicyEnforcementFilterPolicy(
            @Qualifier("contexaUrlPolicyEnforcementFilterRegistration")
            ObjectProvider<ContexaSlotFilterRegistration<UrlPolicyEnforcementFilter>> registrationProvider,
            ObjectProvider<SecurityZeroTrustProperties> zeroTrustPropertiesProvider) {
        return () -> registrationProvider.ifAvailable(registration -> {
            SecurityZeroTrustProperties props = zeroTrustPropertiesProvider.getIfAvailable();
            UrlPolicyEnforcementFilter filter = registration.getFilter();
            if (filter != null && props != null && props.getUrlPolicy() != null) {
                filter.setFailClosedOnError(props.getUrlPolicy().isFailClosedOnError());
            }
        });
    }

}


