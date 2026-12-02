/*
 * Copyright 2026 The Contexa Project
 *
 * Licensed under the Apache License, Version 2.0.
 */
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import com.nimbusds.jose.jwk.source.JWKSource;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.enums.OAuth2ServerMode;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.junit.jupiter.api.DisplayName;

@ExtendWith(MockitoExtension.class)
class OAuth2StateModeIsolationTest {

    @Mock
    private HttpSecurity http;
    @Mock
    private PlatformContext platformContext;
    @Mock
    private ApplicationContext applicationContext;
    @Mock
    private ObjectMapper objectMapper;
    @Mock
    private JsonAuthResponseWriter responseWriter;

    @BeforeEach
    void setUp() {
        when(platformContext.applicationContext()).thenReturn(applicationContext);
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(responseWriter);
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(responseWriter);
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("Resource server mode does not require authorization server beans")
    void resourceServerModeDoesNotRequireAuthorizationServerBeans() throws Exception {
        AuthContextProperties properties = new AuthContextProperties();
        properties.setOauth2ServerMode(OAuth2ServerMode.RESOURCE_SERVER);
        JwtDecoder decoder = mock(JwtDecoder.class);
        ObjectProvider<JwtDecoder> noneOrSeveral = applicationDecoders(null);
        when(applicationContext.getBean(AuthContextProperties.class)).thenReturn(properties);
        when(applicationContext.getBeanProvider(JwtDecoder.class)).thenReturn(noneOrSeveral);
        contexaBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER, decoder);

        new OAuth2StateAdapter().apply(http, platformContext);

        verify(http).setSharedObject(JwtDecoder.class, decoder);
        verify(applicationContext, never()).containsBean(OAuth2StateAdapter.CONTEXA_JWT_ENCODER);
        verify(http).with(any(OAuth2StateConfigurer.class), any(Customizer.class));
    }

    @Test
    @DisplayName("A resource server checks another issuer's tokens with the application's only decoder")
    void aResourceServerChecksAnotherIssuersTokensWithTheApplicationsOnlyDecoder() throws Exception {
        AuthContextProperties properties = new AuthContextProperties();
        properties.setOauth2ServerMode(OAuth2ServerMode.RESOURCE_SERVER);
        JwtDecoder application = mock(JwtDecoder.class);
        ObjectProvider<JwtDecoder> theOnlyOne = applicationDecoders(application);
        when(applicationContext.getBean(AuthContextProperties.class)).thenReturn(properties);
        when(applicationContext.getBeanProvider(JwtDecoder.class)).thenReturn(theOnlyOne);

        new OAuth2StateAdapter().apply(http, platformContext);

        verify(http).setSharedObject(JwtDecoder.class, application);
        verify(applicationContext, never()).containsBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER);
    }

    /**
     * Contexa's own beans of the authorization server under their names: wherever the application could take them they are
     * held, so the adapter asks for each by its name.
     */
    @SuppressWarnings("unchecked")
    private void contexasAuthorizationServerBeans(JwtEncoder encoder, OAuth2AuthorizationService authorizationService,
                                                  RegisteredClientRepository clientRepository,
                                                  AuthorizationServerSettings settings) {
        contexaBean(OAuth2StateAdapter.CONTEXA_JWT_ENCODER, encoder);
        contexaBean(OAuth2StateAdapter.CONTEXA_JWK_SOURCE, mock(JWKSource.class));
        contexaBean(OAuth2StateAdapter.CONTEXA_AUTHORIZATION_SERVICE, authorizationService);
        contexaBean(OAuth2StateAdapter.CONTEXA_REGISTERED_CLIENTS, clientRepository);
        contexaBean(OAuth2StateAdapter.CONTEXA_SERVER_SETTINGS, settings);
    }

    private void contexaBean(String name, Object bean) {
        when(applicationContext.containsBean(name)).thenReturn(true);
        when(applicationContext.getBean(name)).thenReturn(bean);
    }

    @SuppressWarnings("unchecked")
    private static ObjectProvider<JwtDecoder> applicationDecoders(JwtDecoder unique) {
        ObjectProvider<JwtDecoder> decoders = mock(ObjectProvider.class);
        when(decoders.getIfUnique()).thenReturn(unique);
        return decoders;
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("Authorization server mode does not require resource server beans")
    void authorizationServerModeDoesNotRequireResourceServerBeans() throws Exception {
        AuthContextProperties properties = new AuthContextProperties();
        properties.setOauth2ServerMode(OAuth2ServerMode.AUTHORIZATION_SERVER);
        JwtEncoder encoder = mock(JwtEncoder.class);
        OAuth2AuthorizationService authorizationService = mock(OAuth2AuthorizationService.class);
        RegisteredClientRepository clientRepository = mock(RegisteredClientRepository.class);
        AuthorizationServerSettings settings = AuthorizationServerSettings.builder().build();
        OAuth2TokenGenerator<?> tokenGenerator = mock(OAuth2TokenGenerator.class);
        UserRepository userRepository = mock(UserRepository.class);
        when(applicationContext.getBean(AuthContextProperties.class)).thenReturn(properties);
        contexasAuthorizationServerBeans(encoder, authorizationService, clientRepository, settings);
        ObjectProvider<OAuth2TokenGenerator> applicationGenerators = mock(ObjectProvider.class);
        when(applicationGenerators.getIfUnique()).thenReturn(tokenGenerator);
        when(applicationContext.getBeanProvider(OAuth2TokenGenerator.class)).thenReturn(applicationGenerators);
        when(applicationContext.getBean(UserRepository.class)).thenReturn(userRepository);

        new OAuth2StateAdapter().apply(http, platformContext);

        verify(applicationContext, never()).containsBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER);
        verify(http).setSharedObject(JwtEncoder.class, encoder);
        verify(http).with(any(OAuth2StateConfigurer.class), any(Customizer.class));
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("Without an application token generator, the authorization server builds Spring's own")
    void withoutAnApplicationTokenGeneratorTheAuthorizationServerBuildsSpringsOwn() throws Exception {
        // Spring's generator applies Spring's default claims (act, cnf) before Contexa's token customizer.
        AuthContextProperties properties = new AuthContextProperties();
        properties.setOauth2ServerMode(OAuth2ServerMode.AUTHORIZATION_SERVER);
        ObjectProvider<OAuth2TokenGenerator> noApplicationGenerator = mock(ObjectProvider.class);
        when(applicationContext.getBean(AuthContextProperties.class)).thenReturn(properties);
        contexasAuthorizationServerBeans(mock(JwtEncoder.class), mock(OAuth2AuthorizationService.class),
                mock(RegisteredClientRepository.class), AuthorizationServerSettings.builder().build());
        when(applicationContext.getBean(UserRepository.class)).thenReturn(mock(UserRepository.class));
        when(applicationContext.getBeanProvider(OAuth2TokenGenerator.class)).thenReturn(noApplicationGenerator);

        new OAuth2StateAdapter().apply(http, platformContext);

        verify(http, never()).setSharedObject(eq(OAuth2TokenGenerator.class), any());
    }
}
