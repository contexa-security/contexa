/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.enums.OAuth2ServerMode;
import io.contexa.contexacommon.enums.TokenTransportType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaidentity.security.core.adapter.StateAdapter;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaOwnObjects;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.handler.logout.OAuth2LogoutSuccessHandler;
import io.contexa.contexaidentity.security.token.service.OAuth2TokenService;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import lombok.extern.slf4j.Slf4j;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.http.HttpMethod;
import org.springframework.lang.Nullable;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.authentication.logout.LogoutHandler;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.HttpSessionCsrfTokenRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPendingSessionMarker;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.utils.UrlPrefixes;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.util.StringUtils;

@Slf4j
public final class OAuth2StateAdapter implements StateAdapter {

    /** The decoder of the tokens Contexa issues. */
    public static final String CONTEXA_JWT_DECODER = "contexaJwtDecoder";
    /** The encoder Contexa signs its tokens with, with its keys. */
    public static final String CONTEXA_JWT_ENCODER = "contexaJwtEncoder";
    /** The keys of Contexa's authorization server, the ones its JWK set publishes. */
    public static final String CONTEXA_JWK_SOURCE = "contexaJwkSource";
    /** The store of the authorizations (the tokens) Contexa's authorization server issued. */
    public static final String CONTEXA_AUTHORIZATION_SERVICE = "contexaAuthorizationService";
    /** The clients of Contexa's authorization server: its internal client and the agents' clients. */
    public static final String CONTEXA_REGISTERED_CLIENTS = "contexaRegisteredClientRepository";
    /** The endpoints and the issuer of Contexa's authorization server. */
    public static final String CONTEXA_SERVER_SETTINGS = "contexaAuthorizationServerSettings";

    /**
     * The configuration of Spring Boot that makes a JWK source of a key it generates at every start and a decoder of it, wherever
     * no bean of those types is offered by type.
     */
    private static final String BOOT_GENERATED_KEYS =
            "org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration";

    private static final String ID = "oauth2";
    private static final String OAUTH2_LOGOUT_SUCCESS_HANDLER = "contexaOauth2LogoutSuccessHandler";
    private static final String TOKEN_PERSISTENCE_MEMORY = "memory";
    private static final AtomicBoolean PAGE_NAVIGATION_LIMIT_REPORTED = new AtomicBoolean();

    @Override
    public String getId() {
        return ID;
    }

    @Override
    public void apply(HttpSecurity http, PlatformContext platformCtx) {
        apply(http, platformCtx, http != null ? http.getSharedObject(AuthenticationFlowConfig.class) : null);
    }

    /** Applies the state to the flow's chain, with the customizer the flow's {@code .oauth2(customizer)} gave. */
    @Override
    public void apply(HttpSecurity http, PlatformContext platformCtx, AuthenticationFlowConfig flowConfig) {
        Objects.requireNonNull(http, "HttpSecurity cannot be null for OAuth2StateAdapter.apply");
        Objects.requireNonNull(platformCtx, "PlatformContext cannot be null for OAuth2StateAdapter.apply");
        ApplicationContext appContext = Objects.requireNonNull(
                platformCtx.applicationContext(), "ApplicationContext from PlatformContext cannot be null");

        configureSharedInfrastructure(http, appContext);
        reportPageNavigationLimit(appContext);
        OAuth2ServerMode mode = resolveMode(appContext);
        if (mode.includesResourceServer()) {
            configureResourceServer(http, appContext);
        }
        if (mode.includesAuthorizationServer()) {
            configureAuthorizationServer(http, appContext);
            configureLogout(http, appContext, flowConfig);
        }
        configureOptionalTokenService(http, appContext);
        // Runs after every authentication adapter and global configurer, so the chain neither reads nor
        // writes the HTTP session regardless of the factor order; this is the Spring stateless default.
        http.setSharedObject(SecurityContextRepository.class, new RequestAttributeSecurityContextRepository());
        http.with(new OAuth2StateConfigurer(mode), flowConfig != null
                ? flowConfig.stateCustomizer(OAuth2StateConfigurer.class)
                : Customizer.withDefaults());
    }

    private void configureSharedInfrastructure(HttpSecurity http, ApplicationContext appContext) {
        try {
            ObjectMapper objectMapper = appContext.getBean("contexaObjectMapper", ObjectMapper.class);
            JsonAuthResponseWriter responseWriter = appContext.getBean(JsonAuthResponseWriter.class);
            http.setSharedObject(ObjectMapper.class, objectMapper);
            http.setSharedObject(JsonAuthResponseWriter.class, responseWriter);
        } catch (NoSuchBeanDefinitionException e) {
            throw new IllegalStateException(
                    "Required bean for OAuth2 state configuration not found: " + e.getMessage(), e);
        }
    }

    /**
     * With header transports a page navigation of the browser cannot carry the access token, and with the
     * memory persistence the token is gone after the navigation that ends the generated MFA pages.
     * The combination works for SPAs only, so it is reported once at startup.
     */
    private void reportPageNavigationLimit(ApplicationContext appContext) {
        try {
            AuthContextProperties properties = appContext.getBean(AuthContextProperties.class);
            if (properties != null
                    && properties.getTokenTransportType() != TokenTransportType.COOKIE
                    && TOKEN_PERSISTENCE_MEMORY.equalsIgnoreCase(properties.getTokenPersistence())
                    && PAGE_NAVIGATION_LIMIT_REPORTED.compareAndSet(false, true)) {
                // Valid for an SPA, so a warning rather than an error.
                log.warn("OAuth2 state with the {} token transport and memory token persistence: browser page "
                                + "navigations carry no access token, so server-rendered pages stay unauthenticated "
                                + "after login. Use the COOKIE transport for server-rendered pages.",
                        properties.getTokenTransportType());
            }
        } catch (NoSuchBeanDefinitionException ignored) {
        }
    }

    private OAuth2ServerMode resolveMode(ApplicationContext appContext) {
        try {
            AuthContextProperties properties = appContext.getBean(AuthContextProperties.class);
            return properties != null && properties.getOauth2ServerMode() != null
                    ? properties.getOauth2ServerMode()
                    : OAuth2ServerMode.COMBINED;
        } catch (NoSuchBeanDefinitionException ignored) {
            return OAuth2ServerMode.COMBINED;
        }
    }

    private void configureResourceServer(HttpSecurity http, ApplicationContext appContext) {
        try {
            http.setSharedObject(JwtDecoder.class, resourceServerDecoder(appContext));
        } catch (NoSuchBeanDefinitionException e) {
            throw new IllegalStateException("JwtDecoder is required for Resource Server mode", e);
        }
    }

    /**
     * What Contexa issues it checks with its own keys, taken by its name (it is a
     * held bean wherever the application could take it). A resource server only checks another issuer's tokens, so there the
     * application's decoder (Boot's for an issuer-uri, or its own) serves when it has exactly one.
     */
    private JwtDecoder resourceServerDecoder(ApplicationContext appContext) {
        if (resolveMode(appContext) == OAuth2ServerMode.RESOURCE_SERVER) {
            JwtDecoder application = applicationDecoder(appContext);
            if (application != null) {
                return application;
            }
        }
        return ContexaOwnObjects.own(appContext, CONTEXA_JWT_DECODER, JwtDecoder.class);
    }

    /**
     * The application's decoder, when it has exactly one. Where Contexa's keys and decoder are held (every way of running
     * Contexa but FULL), Spring Boot's authorization server configuration makes a decoder of a key it generates at the start;
     * that one verifies the tokens of no issuer, so it is not the application's decoder and Contexa's own serves instead.
     */
    @Nullable
    private static JwtDecoder applicationDecoder(ApplicationContext appContext) {
        JwtDecoder application = appContext.getBeanProvider(JwtDecoder.class).getIfUnique();
        if (application == null || !(appContext instanceof ConfigurableApplicationContext configurable)) {
            return application;
        }
        ConfigurableListableBeanFactory beanFactory = configurable.getBeanFactory();
        for (String name : beanFactory.getBeanNamesForType(JwtDecoder.class)) {
            if (beanFactory.containsBeanDefinition(name) && madeOfBootsGeneratedKey(beanFactory.getBeanDefinition(name))
                    && beanFactory.getBean(name) == application) {
                return null;
            }
        }
        return application;
    }

    private static boolean madeOfBootsGeneratedKey(BeanDefinition definition) {
        String factory = definition.getFactoryBeanName();
        return factory != null && factory.startsWith(BOOT_GENERATED_KEYS);
    }

    /**
     * Gives the authorization server of this chain Contexa's own encoder, keys, stores and settings, each by its name: wherever
     * the application could take them they are held beans, and asked for by type
     * the server would find the application's or Spring Boot's.
     */
    private void configureAuthorizationServer(HttpSecurity http, ApplicationContext appContext) {
        try {
            http.setSharedObject(JwtEncoder.class, ContexaOwnObjects.own(appContext, CONTEXA_JWT_ENCODER, JwtEncoder.class));
            http.setSharedObject(JWKSource.class, contexaKeys(appContext));
            http.setSharedObject(OAuth2AuthorizationService.class,
                    ContexaOwnObjects.own(appContext, CONTEXA_AUTHORIZATION_SERVICE, OAuth2AuthorizationService.class));
            http.setSharedObject(RegisteredClientRepository.class,
                    ContexaOwnObjects.own(appContext, CONTEXA_REGISTERED_CLIENTS, RegisteredClientRepository.class));
            http.setSharedObject(AuthorizationServerSettings.class, chainSettings(appContext));
            // An application's own generator issues the tokens, with Contexa's token checks in front of it; without one
            // the authorization server builds Spring's, which adds Spring's default claims (act, cnf) before Contexa's
            // token customizer.
            OAuth2TokenGenerator<?> applicationGenerator = appContext.getBeanProvider(OAuth2TokenGenerator.class).getIfUnique();
            if (applicationGenerator != null) {
                http.setSharedObject(OAuth2TokenGenerator.class,
                        withContexasChecks(applicationGenerator, appContext));
            }
            http.setSharedObject(UserRepository.class, appContext.getBean(UserRepository.class));
        } catch (NoSuchBeanDefinitionException e) {
            throw new IllegalStateException("Authorization Server beans are required for AUTHORIZATION_SERVER mode", e);
        }
    }

    /**
     * The authorization server asks a token customizer only from the generator it builds, so the generator an application
     * declared issues its tokens without any of Contexa's checks. Contexa's checks go in front of it. Where there are none
     * to put there (the application took the place of Contexa's token customizer by its bean name, or Contexa's token
     * checks are not part of this application), the generator is used as it is, and the start says so.
     */
    private OAuth2TokenGenerator<?> withContexasChecks(OAuth2TokenGenerator<?> applicationGenerator,
                                                       ApplicationContext appContext) {
        ObjectProvider<ContexaTokenChecks> provider = appContext.getBeanProvider(ContexaTokenChecks.class);
        ContexaTokenChecks checks = provider != null ? provider.getIfUnique() : null;
        String generator = applicationGenerator.getClass().getSimpleName();
        if (checks == null) {
            log.warn("[OAuth2] The application declares its own token generator ({}) and Contexa's token checks are not "
                    + "part of this application: nothing refuses the token of a suspended agent, checks the renewal of a "
                    + "person's token or limits a token exchange. Remove the generator, or let Contexa's token customizer "
                    + "stand in the bean named contexaTokenCustomizer.", generator);
            return applicationGenerator;
        }
        log.info("[OAuth2] The application declares its own token generator ({}): Contexa's token checks (agent suspension, "
                + "renewal, token exchange) run before it, and the claims they write are added to the tokens it issues.",
                generator);
        return new CheckedTokenGenerator(applicationGenerator, checks,
                ContexaOwnObjects.own(appContext, CONTEXA_JWT_ENCODER, JwtEncoder.class), contexaKeys(appContext));
    }

    /**
     * The keys of Contexa's authorization server, by their name. The chain publishes them in its JWK set: asked for by type,
     * the authorization server would publish Spring Boot's generated key wherever Contexa's keys are held,
     * and no token the chain signs would verify against it.
     */
    @SuppressWarnings("unchecked")
    private static JWKSource<SecurityContext> contexaKeys(ApplicationContext appContext) {
        return ContexaOwnObjects.own(appContext, CONTEXA_JWK_SOURCE, JWKSource.class);
    }

    /**
     * What this chain issues under: Contexa's settings by their name, with the issuer of {@link AuthorizationServerIssuer}; the
     * bean itself stays as it is.
     */
    private AuthorizationServerSettings chainSettings(ApplicationContext appContext) {
        AuthorizationServerSettings settings = ContexaOwnObjects.own(appContext, CONTEXA_SERVER_SETTINGS,
                AuthorizationServerSettings.class);
        AuthContextProperties properties = appContext.getBean(AuthContextProperties.class);
        return properties != null ? AuthorizationServerIssuer.applyTo(settings, properties.getOauth2()) : settings;
    }

    private void configureOptionalTokenService(HttpSecurity http, ApplicationContext appContext) {
        try {
            http.setSharedObject(TokenService.class, appContext.getBean(OAuth2TokenService.class));
        } catch (NoSuchBeanDefinitionException e) {
        }
    }

    /**
     * Uses the logout success handler bean. The default handler additionally sends plain browser
     * submissions to the sign-in page of the flow; a handler defined by the application is used as is.
     */
    private LogoutSuccessHandler resolveLogoutSuccessHandler(HttpSecurity http, ApplicationContext appContext,
                                                             @Nullable AuthenticationFlowConfig flowConfig) {
        LogoutSuccessHandler handler;
        try {
            handler = appContext.getBean(OAUTH2_LOGOUT_SUCCESS_HANDLER, LogoutSuccessHandler.class);
        } catch (NoSuchBeanDefinitionException e) {
            handler = new OAuth2LogoutSuccessHandler(appContext.getBean(AuthResponseWriter.class));
        }
        if (handler instanceof OAuth2LogoutSuccessHandler defaultHandler) {
            return defaultHandler.withLogoutSuccessUrl(resolveSignInPage(http, appContext, flowConfig));
        }
        return handler;
    }

    String resolveSignInPage(HttpSecurity http, ApplicationContext appContext,
                             @Nullable AuthenticationFlowConfig flowConfig) {
        AuthenticationFlowConfig effectiveFlow = flowConfig != null
                ? flowConfig : http.getSharedObject(AuthenticationFlowConfig.class);
        if (effectiveFlow != null) {
            if (MfaFlowTypeUtils.isMfaFlow(effectiveFlow.getTypeName())) {
                try {
                    AuthUrlProvider provider = appContext.getBean(MfaFlowUrlRegistry.class).getProvider(effectiveFlow.getTypeName());
                    if (provider != null) {
                        return provider.getPrimaryLoginPage();
                    }
                } catch (NoSuchBeanDefinitionException ignored) {
                }
                return appContext.getBean(AuthContextProperties.class).getUrls().getPrimary().getFormLoginPage();
            }
            return resolveSingleSignInPage(effectiveFlow, appContext);
        }
        return appContext.getBean(AuthContextProperties.class).getUrls().getPrimary().getFormLoginPage();
    }

    private String resolveSingleSignInPage(AuthenticationFlowConfig flowConfig, ApplicationContext appContext) {
        AuthContextProperties authProps = appContext.getBean(AuthContextProperties.class);
        String prefix = flowConfig.getUrlPrefix();
        for (AuthenticationStepConfig step : flowConfig.getStepConfigs()) {
            Object options = step.getOption(AuthenticationStepConfig.OPTIONS_KEY);
            if (options instanceof FormOptions formOptions) {
                String page = formOptions.getEffectiveLoginPage();
                return UrlPrefixes.apply(prefix, StringUtils.hasText(page)
                        ? page : authProps.getUrls().getSingle().getFormLoginPage());
            }
            if (options instanceof RestOptions restOptions) {
                String page = restOptions.getLoginProcessingUrl();
                return UrlPrefixes.apply(prefix, StringUtils.hasText(page)
                        ? page : authProps.getUrls().getSingle().getRestLoginProcessing());
            }
            if (options instanceof PasskeyOptions passkeyOptions) {
                String page = passkeyOptions.getLoginProcessingUrl();
                return UrlPrefixes.apply(prefix, StringUtils.hasText(page)
                        ? page : authProps.getUrls().getSingle().getPasskey().getLoginPage());
            }
        }
        return UrlPrefixes.apply(prefix, authProps.getUrls().getSingle().getFormLoginPage());
    }

    private void configureLogout(HttpSecurity http, ApplicationContext appContext,
                                 @Nullable AuthenticationFlowConfig flowConfig) {
        try {
            LogoutHandler logoutHandler = appContext.getBean("contexaCompositeLogoutHandler", LogoutHandler.class);
            LogoutSuccessHandler logoutSuccessHandler = resolveLogoutSuccessHandler(http, appContext, flowConfig);
            AuthenticationFlowConfig effectiveFlow = flowConfig != null
                    ? flowConfig : http.getSharedObject(AuthenticationFlowConfig.class);
            String logoutUrl = UrlPrefixes.apply(effectiveFlow != null ? effectiveFlow.getUrlPrefix() : null, "/logout");
            http.setSharedObject(LogoutHandler.class, logoutHandler);
            // End the HTTP session unless Contexa's admin console shares it, in which case only non-admin attributes
            // are removed so an application sign-out never logs out the administrator in the same browser.
            HttpSessionCsrfTokenRepository csrfRepository = new HttpSessionCsrfTokenRepository();
            http.logout(logout -> logout
                    .logoutRequestMatcher(PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.POST, logoutUrl))
                    .addLogoutHandler(logoutHandler)
                    .addLogoutHandler((req, res, auth) -> clearOrInvalidateSession(req, res, csrfRepository))
                    .logoutSuccessHandler(logoutSuccessHandler)
                    .invalidateHttpSession(false)
                    .clearAuthentication(true));
        } catch (NoSuchBeanDefinitionException e) {
            log.warn("OAuth2StateAdapter: skipping logout configuration for flow '{}' because a required bean is missing: {}",
                    flowConfig != null ? flowConfig.getTypeName() : "?", e.getMessage());
        }
    }

    private static void clearOrInvalidateSession(HttpServletRequest request,
                                                 HttpServletResponse response,
                                                 HttpSessionCsrfTokenRepository csrfRepository) {
        HttpSession session = request.getSession(false);
        if (session == null) {
            return;
        }
        try {
            if (session.getAttribute(ContexaAdminRealm.CONTEXT_KEY) != null) {
                session.removeAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY);
                csrfRepository.saveToken(null, request, response);
                if (!ContexaSignInRealm.isAdminFlowType(MfaPendingSessionMarker.getPendingFlowTypeName(request))) {
                    MfaPendingSessionMarker.clear(request);
                }
                return;
            }
            session.invalidate();
        } catch (IllegalStateException ignored) {
            // Already invalidated by an earlier handler.
        }
    }
}
