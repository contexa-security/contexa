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

import io.contexa.contexacommon.enums.OAuth2ServerMode;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacore.security.AIOAuth2SecurityContextRepository;
import io.contexa.contexacore.security.AIOAuth2ZeroTrustFilter;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaOwnObjects;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationConverter;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationProvider;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2TokenExchangeAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2TokenExchangeAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.authentication.AuthenticationEntryPointFailureHandler;
import org.springframework.security.web.authentication.AuthenticationFailureHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import io.contexa.contexacommon.enums.TokenTransportType;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.security.oauth2.server.resource.web.DefaultBearerTokenResolver;
import org.springframework.security.web.util.matcher.RequestMatcher;
import io.contexa.contexaidentity.security.token.service.TokenService;
import org.springframework.security.oauth2.server.resource.web.BearerTokenResolver;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import io.contexa.contexaidentity.security.utils.UrlPrefixes;
import io.contexa.contexaidentity.security.zerotrust.stepup.StepUpOptionsStore;
import org.springframework.lang.Nullable;

@Slf4j
public final class OAuth2StateConfigurer extends AbstractHttpConfigurer<OAuth2StateConfigurer, HttpSecurity> {

    private static final String OAUTH2_CSRF_PROPERTY = "contexa.auth.oauth2-csrf";

    private final OAuth2ServerMode mode;
    private OAuth2RequestScope requestScope = OAuth2RequestScope.ALL_REQUESTS;
    private final List<RequestMatcher> tokenScopeRequests = new ArrayList<>();
    private BearerTokenResolver tokenResolver;
    private OAuth2AuthorizationServerConfigurer authorizationServer;

    public OAuth2StateConfigurer() {
        this(OAuth2ServerMode.COMBINED);
    }

    public OAuth2StateConfigurer(OAuth2ServerMode mode) {
        this.mode = Objects.requireNonNull(mode, "OAuth2 server mode cannot be null");
    }

    public OAuth2ServerMode getMode() {
        return mode;
    }

    /**
     * Which requests this flow's chain takes. {@link OAuth2RequestScope#TOKEN_REQUESTS} lets a session flow
     * ordered after this one serve every other request; the default takes every request the flow covers.
     */
    public OAuth2StateConfigurer requestScope(OAuth2RequestScope requestScope) {
        this.requestScope = Objects.requireNonNull(requestScope, "requestScope cannot be null");
        return this;
    }

    public OAuth2RequestScope getRequestScope() {
        return requestScope;
    }

    /**
     * Further requests the chain takes with {@link OAuth2RequestScope#TOKEN_REQUESTS}, such as a protected resource
     * metadata path that clients read before they hold a token.
     */
    public OAuth2StateConfigurer tokenScopeRequests(RequestMatcher... requests) {
        this.tokenScopeRequests.addAll(Arrays.asList(requests));
        return this;
    }

    @Override
    public void init(HttpSecurity http) {
        AuthenticationFlowConfig signInFlow = http.getSharedObject(AuthenticationFlowConfig.class);
        if (!mode.includesAuthorizationServer() && signInFlow != null) {
            // Validate-only: no token can be issued, so the flow's sign-in started and answered 500 when it succeeded.
            throw new IllegalStateException("Flow '" + signInFlow.getTypeName() + "' keeps its sign-in in tokens "
                    + "(oauth2 state), but contexa.auth.oauth2-server-mode=" + mode + " issues no tokens. Use COMBINED "
                    + "(or AUTHORIZATION_SERVER) where this application signs people in, or give the flow the session state.");
        }
        if (mode.includesResourceServer()) {
            configureResourceServer(http);
        }
        if (mode.includesAuthorizationServer()) {
            configureAuthorizationServer(http);
        }
        configureRequestScope(http);
    }

    /** Narrows the chain to the token requests when the flow asks for it; otherwise the chain stays as it is. */
    void configureRequestScope(HttpSecurity http) {
        if (requestScope != OAuth2RequestScope.TOKEN_REQUESTS) {
            return;
        }
        ApplicationContext appContext = http.getSharedObject(ApplicationContext.class);
        AuthenticationFlowConfig flow = http.getSharedObject(AuthenticationFlowConfig.class);
        String refreshUri = mode.includesAuthorizationServer() && appContext != null
                ? flowRefreshUri(appContext.getBean(AuthContextProperties.class), flow)
                : null;
        Set<String> paths = TokenRequestScope.flowPaths(flow, mfaUrls(appContext, flow), refreshUri);
        http.securityMatcher(TokenRequestScope.matcher(
                mode.includesResourceServer() ? tokenResolver : null,
                authorizationServer != null ? authorizationServer.getEndpointsMatcher() : null,
                paths, List.copyOf(tokenScopeRequests)));
        log.info("OAuth2 flow '{}' takes token requests only: access tokens, {}authentication paths {}{}; "
                        + "other requests pass to the next flow",
                flow != null ? flow.getTypeName() : "?",
                authorizationServer != null ? "authorization server endpoints, " : "", paths,
                tokenScopeRequests.isEmpty() ? "" : " and " + tokenScopeRequests);
    }

    /**
     * The refresh address of the flow's chain: the configured one, under the flow's URL prefix when the flow has one.
     * A prefixed MFA chain matches only {@code <prefix>/**}, so the unprefixed address reached no chain of the flow.
     */
    private static void enableDpopIfSupported(OAuth2ResourceServerConfigurer<HttpSecurity> oauth2) {
        // Spring Security 7.0.x registers DPoP automatically without a dPoP(...) method; 7.1+ requires opt-in.
        try {
            Method dpop = OAuth2ResourceServerConfigurer.class.getMethod("dPoP", Customizer.class);
            dpop.invoke(oauth2, Customizer.withDefaults());
        } catch (NoSuchMethodException ignored) {
            log.debug("OAuth2ResourceServerConfigurer.dPoP(Customizer) unavailable; assuming Spring Security 7.0 auto-registration");
        } catch (IllegalAccessException | InvocationTargetException ex) {
            throw new IllegalStateException("Failed to enable DPoP on OAuth2ResourceServerConfigurer", ex);
        }
    }

    static String flowRefreshUri(AuthContextProperties properties, @Nullable AuthenticationFlowConfig flow) {
        String refreshUri = properties.getInternal().getRefreshUri();
        return flow != null ? UrlPrefixes.apply(flow.getUrlPrefix(), refreshUri) : refreshUri;
    }

    private AuthUrlProvider mfaUrls(ApplicationContext appContext, AuthenticationFlowConfig flow) {
        if (appContext == null || flow == null || !MfaFlowTypeUtils.isMfaFlow(flow.getTypeName())) {
            return null;
        }
        try {
            return appContext.getBean(MfaFlowUrlRegistry.class).getProvider(flow.getTypeName());
        } catch (NoSuchBeanDefinitionException ignored) {
            return null;
        }
    }

    private void configureResourceServer(HttpSecurity http) {
        ApplicationContext appContext = getBuilder().getSharedObject(ApplicationContext.class);
        OAuth2AuthenticationEntryPoint entryPoint = new OAuth2AuthenticationEntryPoint();
        OAuth2CookieTokenSupport cookieTokenSupport = resolveCookieTokenSupport(http, appContext);
        tokenResolver = chainTokenResolver(appContext, cookieTokenSupport);

        http.oauth2ResourceServer(oauth2 -> {
            // named here: jwt() on its own asks the context for the only JwtDecoder, and the application may have several
            oauth2.jwt(jwt -> {
                        JwtDecoder decoder = http.getSharedObject(JwtDecoder.class);
                        if (decoder != null) {
                            jwt.decoder(decoder);
                        }
                        jwt.jwtAuthenticationConverter(new OAuth2JwtAuthenticationConverter(http));
                    })
                    .protectedResourceMetadata(prm -> prm.protectedResourceMetadataCustomizer(
                            metadata -> metadata.tlsClientCertificateBoundAccessTokens(false)))
                    .authenticationEntryPoint(entryPoint)
                    .accessDeniedHandler(new OAuth2AccessDeniedHandler());
            enableDpopIfSupported(oauth2);
            if (cookieTokenSupport != null) {
                OAuth2CookieTokenWindow.install(http, oauth2,
                        new OAuth2AccessTokenResolver(cookieTokenSupport.tokenService()),
                        new OAuth2CookieTokenFailureHandler(cookieTokenSupport, entryPoint));
            }
        }).sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS));

        if (cookieTokenSupport != null) {
            // The refresh entry point is registered only where this chain also hosts the authorization server.
            String refreshUri = mode.includesAuthorizationServer()
                    ? flowRefreshUri(appContext.getBean(AuthContextProperties.class),
                            http.getSharedObject(AuthenticationFlowConfig.class))
                    : null;
            http.addFilterBefore(new OAuth2CookieTokenRefreshFilter(cookieTokenSupport, refreshUri),
                    BearerTokenAuthenticationFilter.class);
        }

        if (appContext == null) {
            throw new IllegalStateException(
                    "OAuth2StateConfigurer: ApplicationContext is missing; cannot register AIOAuth2ZeroTrustFilter.");
        }
        AIOAuth2SecurityContextRepository repository = ContexaOwnObjects.own(
                appContext, AIOAuth2SecurityContextRepository.BEAN_NAME, AIOAuth2SecurityContextRepository.class);
        AIOAuth2ZeroTrustFilter zeroTrustFilter = cookieTokenSupport != null
                ? new AIOAuth2ZeroTrustFilter(repository,
                new OAuth2CookieTokenFailureHandler(cookieTokenSupport, entryPoint))
                : new AIOAuth2ZeroTrustFilter(repository, new AuthenticationEntryPointFailureHandler(entryPoint));
        http.addFilterAfter(zeroTrustFilter, BearerTokenAuthenticationFilter.class);
    }

    /** The resolver the bearer token filter of this chain reads tokens with. */
    private BearerTokenResolver chainTokenResolver(ApplicationContext appContext, OAuth2CookieTokenSupport cookieTokenSupport) {
        if (cookieTokenSupport != null) {
            return new OAuth2AccessTokenResolver(cookieTokenSupport.tokenService());
        }
        BearerTokenResolver applicationResolver = appContext != null
                ? appContext.getBeanProvider(BearerTokenResolver.class).getIfUnique()
                : null;
        return applicationResolver != null ? applicationResolver : new DefaultBearerTokenResolver();
    }

    /**
     * Returns the cookie token handling when access tokens travel in cookies and the application has not
     * defined its own {@link BearerTokenResolver}; otherwise {@code null}.
     */
    private OAuth2CookieTokenSupport resolveCookieTokenSupport(HttpSecurity http, ApplicationContext appContext) {
        if (appContext == null || appContext.getBeanNamesForType(BearerTokenResolver.class).length > 0) {
            return null;
        }
        AuthContextProperties properties = appContext.getBean(AuthContextProperties.class);
        TokenService tokenService = http.getSharedObject(TokenService.class);
        if (properties.getTokenTransportType() != TokenTransportType.COOKIE || tokenService == null) {
            return null;
        }
        StepUpOptionsStore sharedStore = appContext.getBeanProvider(StepUpOptionsStore.class).getIfAvailable();
        return new OAuth2CookieTokenSupport(tokenService, sharedStore);
    }

    private void configureAuthorizationServer(HttpSecurity http) {
        OAuth2AuthorizationService authorizationService = http.getSharedObject(OAuth2AuthorizationService.class);
        RegisteredClientRepository clientRepository = http.getSharedObject(RegisteredClientRepository.class);
        AuthorizationServerSettings serverSettings = http.getSharedObject(AuthorizationServerSettings.class);
        OAuth2TokenGenerator<?> tokenGenerator = http.getSharedObject(OAuth2TokenGenerator.class);
        UserRepository userRepository = http.getSharedObject(UserRepository.class);

        if (authorizationService == null || clientRepository == null) {
            throw new IllegalStateException(
                    "OAuth2AuthorizationService and RegisteredClientRepository are required for AUTHORIZATION_SERVER mode");
        }

        authorizationServer = new OAuth2AuthorizationServerConfigurer();
        ApplicationContext appContext = getBuilder().getSharedObject(ApplicationContext.class);
        http.with(authorizationServer, configurer -> {
            configurer.authorizationService(authorizationService).registeredClientRepository(clientRepository);
            if (serverSettings != null) {
                configurer.authorizationServerSettings(serverSettings);
            }

            TransactionTemplate transactionTemplate = getOptionalBean(
                    appContext, "contexaTransactionTemplate", TransactionTemplate.class);
            if (transactionTemplate != null) {
                if (userRepository == null) {
                    throw new IllegalStateException("UserRepository is required for the authenticated-user grant");
                }
                UserDetailsService hostStore = appContext != null
                        && !ContexaSignInRealm.signsInContexaAccounts(http, appContext)
                        ? ContexaSignInRealm.store(http, appContext)
                        : null;
                configurer.tokenEndpoint(endpoint -> endpoint
                        .accessTokenRequestConverter(new AuthenticatedUserGrantAuthenticationConverter())
                        .authenticationProvider(new AuthenticatedUserGrantAuthenticationProvider(
                                authorizationService, chainTokenGenerator(http, tokenGenerator), userRepository,
                                transactionTemplate, hostStore)));
            }

            boolean reuseDetection = refreshTokenReuseDetectionEnabled(appContext);
            boolean tokenExchange = tokenExchangeEnabled(appContext);
            configurer.tokenEndpoint(endpoint -> {
                // Spring keeps a single consumer of the provider list, and a second call replaces the first. So it is
                // set once here, with everything Contexa changes in that list.
                endpoint.authenticationProviders(providers -> {
                    if (reuseDetection
                            && authorizationService instanceof DeviceAwareOAuth2AuthorizationService deviceAuthService) {
                        providers.replaceAll(provider ->
                                provider instanceof OAuth2RefreshTokenAuthenticationProvider refreshProvider
                                        ? new RefreshTokenReuseDetectingAuthenticationProvider(refreshProvider, deviceAuthService)
                                        : provider);
                    }
                    if (!tokenExchange) {
                        providers.removeIf(OAuth2TokenExchangeAuthenticationProvider.class::isInstance);
                    }
                });
                if (!tokenExchange) {
                    // Off: Spring's token exchange grant is taken out, so every client's request is refused as an
                    // unsupported grant type.
                    endpoint.accessTokenRequestConverters(converters ->
                            converters.removeIf(OAuth2TokenExchangeAuthenticationConverter.class::isInstance));
                }
            });

            configurer.tokenEndpoint(endpoint -> {
                AuthenticationSuccessHandler successHandler = getOptionalBean(
                        appContext, "contexaOauth2TokenSuccessHandler", AuthenticationSuccessHandler.class);
                if (successHandler != null) {
                    endpoint.accessTokenResponseHandler(successHandler);
                }
                AuthenticationFailureHandler failureHandler = getOptionalBean(
                        appContext, "oauth2TokenFailureHandler", AuthenticationFailureHandler.class);
                if (failureHandler != null) {
                    endpoint.errorResponseHandler(failureHandler);
                }
            });
            // The device authorization grant (RFC 8628): the authorization server of Spring Security 6 served its two
            // endpoints by default and the one of Spring Security 7 serves them only when asked, so they are asked for.
            configurer.deviceAuthorizationEndpoint(Customizer.withDefaults());
            configurer.deviceVerificationEndpoint(Customizer.withDefaults());
            configurer.oidc(Customizer.withDefaults());
        });

        AuthContextProperties properties = appContext != null
                ? appContext.getBean(AuthContextProperties.class)
                : new AuthContextProperties();
        http.with(new OAuth2CsrfConfigurer(resolveCsrfEnabled(properties, appContext)), Customizer.withDefaults());

        TokenService tokenService = http.getSharedObject(TokenService.class);
        JsonAuthResponseWriter responseWriter = http.getSharedObject(JsonAuthResponseWriter.class);
        if (tokenService != null && responseWriter != null) {
            // Placed before the bearer token filter, so an expired access token sent along with the
            // refresh request cannot block the renewal.
            http.addFilterBefore(new OAuth2TokenRefreshFilter(
                    flowRefreshUri(properties, http.getSharedObject(AuthenticationFlowConfig.class)), tokenService,
                    properties.getTokenTransportType(), responseWriter), BearerTokenAuthenticationFilter.class);
        }
    }

    /**
     * The generator the authenticated-user grant issues with: the application's own, or else the one the authorization
     * server builds for this chain (Spring's default claims and Contexa's token customizer), resolved on first
     * use because the authorization server builds it after this configurer.
     */
    private static OAuth2TokenGenerator<?> chainTokenGenerator(HttpSecurity http, OAuth2TokenGenerator<?> applicationGenerator) {
        if (applicationGenerator != null) {
            return applicationGenerator;
        }
        return context -> {
            OAuth2TokenGenerator<?> generator = http.getSharedObject(OAuth2TokenGenerator.class);
            if (generator == null) {
                throw new IllegalStateException("The authorization server built no token generator for this chain");
            }
            return generator.generate(context);
        };
    }

    private boolean refreshTokenReuseDetectionEnabled(ApplicationContext appContext) {
        if (appContext == null) {
            return true;
        }
        try {
            return appContext.getBean(AuthContextProperties.class).getOauth2().isRefreshTokenReuseDetectionEnabled();
        } catch (NoSuchBeanDefinitionException noSettings) {
            return true;
        }
    }

    private boolean tokenExchangeEnabled(ApplicationContext appContext) {
        if (appContext == null) {
            return false;
        }
        try {
            return appContext.getBean(AuthContextProperties.class).getOauth2().isTokenExchangeEnabled();
        } catch (NoSuchBeanDefinitionException noSettings) {
            return false;
        }
    }

    /**
     * CSRF protection follows the transport: tokens sent automatically by the browser in cookies need it,
     * so the cookie transport always enables it and refuses an explicit opt-out.
     */
    private boolean resolveCsrfEnabled(AuthContextProperties properties, ApplicationContext appContext) {
        if (properties.getTokenTransportType() != TokenTransportType.COOKIE) {
            return properties.isOauth2Csrf();
        }
        if (appContext != null && appContext.getEnvironment().containsProperty(OAUTH2_CSRF_PROPERTY)
                && !properties.isOauth2Csrf()) {
            throw new IllegalStateException(OAUTH2_CSRF_PROPERTY + "=false cannot be combined with the COOKIE token "
                    + "transport: the browser sends the token cookies with every request, so CSRF protection is required. "
                    + "Remove the property or use the HEADER transport.");
        }
        return true;
    }

    private <T> T getOptionalBean(ApplicationContext context, String name, Class<T> type) {
        if (context == null) {
            return null;
        }
        try {
            return context.getBean(name, type);
        } catch (Exception ignored) {
            return null;
        }
    }
}
