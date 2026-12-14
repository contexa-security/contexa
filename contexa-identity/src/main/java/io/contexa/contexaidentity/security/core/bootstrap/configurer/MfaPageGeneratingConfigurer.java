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
package io.contexa.contexaidentity.security.core.bootstrap.configurer;

import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.properties.MfaPageConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.exceptionhandling.MfaAuthenticationEntryPoint;
import io.contexa.contexaidentity.security.filter.DefaultMfaPageGeneratingFilter;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import java.util.Arrays;
import java.util.Collections;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.ExceptionHandlingConfigurer;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.util.matcher.*;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;
import org.springframework.web.accept.ContentNegotiationStrategy;
import org.springframework.web.accept.HeaderContentNegotiationStrategy;

@Slf4j
@Component
public class MfaPageGeneratingConfigurer implements SecurityConfigurer {

    private static final String CONTEXA_JDBC_TEMPLATE = "contexaJdbcTemplate";

    private final ApplicationContext applicationContext;

    public MfaPageGeneratingConfigurer(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
    }

    @Override
    public void init(PlatformContext platformContext, PlatformConfig config) {
    }

    /** Contexa's accounts live in Contexa's database: a lookup by type would find the application's. */
    static JdbcTemplate accountStore(ApplicationContext applicationContext) {
        return applicationContext.getBean(CONTEXA_JDBC_TEMPLATE, JdbcTemplate.class);
    }

    @Override
    public void configure(FlowContext flowContext) {
        AuthenticationFlowConfig flowConfig = flowContext.flow();

        if (!MfaFlowTypeUtils.isMfaFlow(flowConfig.getTypeName())) {
            log.debug("Skipping MfaPageGeneratingFilter for non-MFA flow: {}", flowConfig.getTypeName());
            return;
        }

        try {
            MfaStateMachineIntegrator stateMachineIntegrator =
                    applicationContext.getBean(MfaStateMachineIntegrator.class);
            MfaFlowUrlRegistry flowUrlRegistry =
                    applicationContext.getBean(MfaFlowUrlRegistry.class);
            AuthUrlProvider authUrlProvider = flowUrlRegistry.getProvider(flowConfig.getTypeName());
            if (authUrlProvider == null && (StringUtils.hasText(flowConfig.getUrlPrefix())
                    || flowConfig.getPrimaryAuthenticationOptions() != null)) {
                authUrlProvider = flowUrlRegistry.createAndRegister(
                        flowConfig.getTypeName(),
                        flowConfig.getPrimaryAuthenticationOptions(),
                        flowConfig.getRegisteredFactorOptions(),
                        flowConfig.getMfaPageConfig(),
                        flowConfig.getUrlPrefix());
            }
            if (authUrlProvider == null) {
                authUrlProvider = applicationContext.getBean(AuthUrlProvider.class);
            }
            AuthContextProperties authContextProperties =
                    applicationContext.getBean(AuthContextProperties.class);

            boolean mailConfigured = false;
            try {
                EmailService emailService = applicationContext.getBean(EmailService.class);
                mailConfigured = emailService.isMailSenderConfigured();
            } catch (Exception e) {
                log.warn("EmailService bean not found or failed to check configuration. Defaulting mailConfigured to false.");
            }
            boolean failOnEmailError = true;
            try {
                Environment environment = applicationContext.getBean(Environment.class);
                failOnEmailError = environment.getProperty("contexa.auth.ott.fail-on-email-error", Boolean.class, true);
            } catch (Exception e) {
                log.warn("Failed to resolve contexa.auth.ott.fail-on-email-error. Defaulting to true.");
            }

            DefaultMfaPageGeneratingFilter mfaPageFilter = new DefaultMfaPageGeneratingFilter(
                    flowConfig,
                    stateMachineIntegrator,
                    authUrlProvider,
                    authContextProperties.getMfa(),
                    authContextProperties.getTokenPersistence(),
                    mailConfigured,
                    failOnEmailError
            );
            if (applicationContext != null) {
                mfaPageFilter.setMessageSource(applicationContext);
                mfaPageFilter.setLocaleSource(applicationContext);
                // the same rule as the code service: in development the pages say where the code is
                boolean effectiveMailConfigured = mailConfigured
                        || StringUtils.hasText(applicationContext.getEnvironment().getProperty("spring.mail.host"));
                mfaPageFilter.setCodeToConsole(authContextProperties.getOtt().writesCodesToConsole(
                        applicationContext.getEnvironment().getActiveProfiles(), effectiveMailConfigured));
            }
            try {
                mfaPageFilter.setJdbcTemplate(accountStore(applicationContext));
            } catch (Exception ignored) {
            }

            flowContext.http().setSharedObject(DefaultMfaPageGeneratingFilter.class, mfaPageFilter);
            flowContext.http().addFilterBefore(mfaPageFilter, UsernamePasswordAuthenticationFilter.class);

            registerMfaAuthenticationEntryPoint(
                    flowContext,
                    flowConfig,
                    authUrlProvider,
                    flowUrlRegistry,
                    stateMachineIntegrator);

            String customPagesInfo = buildCustomPagesInfo(flowConfig);
            if (StringUtils.hasText(customPagesInfo)) {
                log.info("Custom pages configured: {}", customPagesInfo);
            }
        } catch (Exception e) {
            log.error(" CRITICAL: Failed to register DefaultMfaPageGeneratingFilter for MFA flow", e);
            throw new RuntimeException("Failed to configure MFA Page Generating Filter", e);
        }
    }

    @Override
    public int getOrder() {
        return SecurityConfigurer.HIGHEST_PRECEDENCE + 150;
    }

    private void registerMfaAuthenticationEntryPoint(
            FlowContext flowContext,
            AuthenticationFlowConfig flowConfig,
            AuthUrlProvider authUrlProvider,
            MfaFlowUrlRegistry flowUrlRegistry,
            MfaStateMachineIntegrator stateMachineIntegrator) {
        MfaAuthenticationEntryPoint entryPoint = flowConfig.getMfaAuthenticationEntryPoint();

        if (entryPoint == null) {
            throw new IllegalStateException(
                    "MfaAuthenticationEntryPoint is required for MFA flow but was null in flowConfig [" +
                            flowConfig.getTypeName() + "]. " +
                            "This indicates a configuration error in MfaDslConfigurerImpl. " +
                            "Check that primaryAuthenticationOptions is properly configured and EntryPoint is created in build() method."
            );
        }

        entryPoint = entryPoint.withRuntimeDependencies(
                authUrlProvider,
                flowUrlRegistry,
                stateMachineIntegrator);

        try {
            ExceptionHandlingConfigurer<HttpSecurity> exceptionHandling =
                    (ExceptionHandlingConfigurer<HttpSecurity>)
                            flowContext.http().getConfigurer(ExceptionHandlingConfigurer.class);

            if (exceptionHandling == null) {
                throw new IllegalStateException(
                        "ExceptionHandlingConfigurer not found in HttpSecurity for MFA flow [" +
                                flowConfig.getTypeName() + "]. " +
                                "This indicates a Spring Security configuration issue. " +
                                "Ensure HttpSecurity is properly initialized with exception handling support."
                );
            }

            RequestMatcher entryPointMatcher = createMfaEntryPointMatcher(flowContext);
            exceptionHandling.defaultAuthenticationEntryPointFor(entryPoint, entryPointMatcher);

        } catch (Exception e) {
            log.error(" Failed to register MfaAuthenticationEntryPoint", e);
            throw new RuntimeException("Failed to register MFA AuthenticationEntryPoint", e);
        }
    }

    private RequestMatcher createMfaEntryPointMatcher(FlowContext flowContext) {
        ContentNegotiationStrategy contentNegotiationStrategy =
                flowContext.http().getSharedObject(ContentNegotiationStrategy.class);

        if (contentNegotiationStrategy == null) {
            contentNegotiationStrategy = new HeaderContentNegotiationStrategy();
        }
        MediaTypeRequestMatcher mediaMatcher = new MediaTypeRequestMatcher(
                contentNegotiationStrategy,
                MediaType.APPLICATION_XHTML_XML,
                new MediaType("image", "*"),
                MediaType.TEXT_HTML,
                MediaType.TEXT_PLAIN
        );
        mediaMatcher.setIgnoredMediaTypes(Collections.singleton(MediaType.ALL));
        RequestMatcher notXRequestedWith = new NegatedRequestMatcher(
                new RequestHeaderRequestMatcher("X-Requested-With", "XMLHttpRequest")
        );
        return new AndRequestMatcher(Arrays.asList(notXRequestedWith, mediaMatcher));
    }

    private String buildCustomPagesInfo(AuthenticationFlowConfig flowConfig) {
        MfaPageConfig pageConfig = flowConfig.getMfaPageConfig();
        if (pageConfig == null) {
            return "";
        }

        StringBuilder info = new StringBuilder();

        if (pageConfig.hasCustomSelectFactorPage()) {
            info.append("selectFactor=").append(pageConfig.getSelectFactorPageUrl()).append(", ");
        }
        if (pageConfig.hasCustomOttRequestPage()) {
            info.append("ottRequest=").append(pageConfig.getOttRequestPageUrl()).append(", ");
        }
        if (pageConfig.hasCustomOttVerifyPage()) {
            info.append("ottVerify=").append(pageConfig.getOttVerifyPageUrl()).append(", ");
        }
        if (pageConfig.hasCustomPasskeyPage()) {
            info.append("passkey=").append(pageConfig.getPasskeyChallengePageUrl()).append(", ");
        }
        if (pageConfig.hasCustomConfigurePage()) {
            info.append("configure=").append(pageConfig.getConfigurePageUrl()).append(", ");
        }
        if (pageConfig.hasCustomFailurePage()) {
            info.append("failure=").append(pageConfig.getFailurePageUrl());
        }

        String result = info.toString();
        return result.endsWith(", ") ? result.substring(0, result.length() - 2) : result;
    }
}
