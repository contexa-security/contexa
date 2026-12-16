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
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.token.service.OAuth2TokenService;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import io.contexa.contexacommon.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.slf4j.LoggerFactory;
import org.mockito.quality.Strictness;
import org.springframework.beans.factory.NoSuchBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.context.ApplicationContext;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.LogoutConfigurer;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.authentication.logout.LogoutHandler;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.RequestAttributeSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import tools.jackson.databind.ObjectMapper;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isA;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class OAuth2StateAdapterTest {

    private OAuth2StateAdapter adapter;

    @Mock
    private HttpSecurity httpSecurity;

    @Mock
    private PlatformContext platformContext;

    @Mock
    private ApplicationContext applicationContext;

    @Mock
    private ObjectMapper objectMapper;

    @Mock
    private JsonAuthResponseWriter jsonAuthResponseWriter;

    @Mock
    private JwtDecoder jwtDecoder;

    @Mock
    private JwtEncoder jwtEncoder;

    @Mock
    private JWKSource<SecurityContext> jwkSource;

    @Mock
    private OAuth2AuthorizationService authorizationService;

    @Mock
    private RegisteredClientRepository registeredClientRepository;

    @Mock
    private AuthorizationServerSettings authorizationServerSettings;

    @Mock
    private OAuth2TokenGenerator<?> tokenGenerator;

    @Mock
    private UserRepository userRepository;

    @Mock
    private OAuth2TokenService tokenService;

    @Mock
    private LogoutHandler logoutHandler;

    @Mock
    private AuthResponseWriter responseWriter;

    @BeforeEach
    void setUp() {
        adapter = new OAuth2StateAdapter();
        when(platformContext.applicationContext()).thenReturn(applicationContext);
    }

    @Test
    @DisplayName("getId should return 'oauth2'")
    void getIdReturnsOAuth2() {
        assertThat(adapter.getId()).isEqualTo("oauth2");
    }

    @Test
    @DisplayName("apply with null HttpSecurity should throw NullPointerException")
    void applyWithNullHttpThrowsException() {
        assertThatThrownBy(() -> adapter.apply(null, platformContext))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("HttpSecurity cannot be null");
    }

    @Test
    @DisplayName("apply with null PlatformContext should throw NullPointerException")
    void applyWithNullContextThrowsException() {
        assertThatThrownBy(() -> adapter.apply(httpSecurity, null))
                .isInstanceOf(NullPointerException.class)
                .hasMessageContaining("PlatformContext cannot be null");
    }

    @Test
    @DisplayName("apply when ObjectMapper is missing should throw IllegalStateException")
    void applyWhenObjectMapperMissingThrowsException() {
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class))
                .thenThrow(new NoSuchBeanDefinitionException(ObjectMapper.class));

        assertThatThrownBy(() -> adapter.apply(httpSecurity, platformContext))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Required bean for OAuth2 state configuration not found");
    }

    @Test
    @DisplayName("apply when JwtDecoder is missing should throw IllegalStateException")
    void applyWhenJwtDecoderMissingThrowsException() {
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(jsonAuthResponseWriter);
        when(applicationContext.containsBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER)).thenReturn(false);

        assertThatThrownBy(() -> adapter.apply(httpSecurity, platformContext))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JwtDecoder is required for Resource Server mode");
    }

    @Test
    @DisplayName("apply when Authorization Server beans are missing should throw IllegalStateException")
    void applyWhenAuthServerBeansMissingThrowsException() {
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(jsonAuthResponseWriter);
        contexaBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER, jwtDecoder);
        when(applicationContext.containsBean(OAuth2StateAdapter.CONTEXA_JWT_ENCODER)).thenReturn(false);

        assertThatThrownBy(() -> adapter.apply(httpSecurity, platformContext))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Authorization Server beans are required");
    }

    @Test
    @DisplayName("apply when all required beans are present should apply successfully")
    @SuppressWarnings("unchecked")
    void applyWithAllBeansSucceeds() {
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(jsonAuthResponseWriter);
        contexasAuthorizationServerBeans();
        ObjectProvider<OAuth2TokenGenerator> applicationGenerators = mock(ObjectProvider.class);
        when(applicationGenerators.getIfUnique()).thenReturn(tokenGenerator);
        when(applicationContext.getBeanProvider(OAuth2TokenGenerator.class)).thenReturn(applicationGenerators);
        when(applicationContext.getBean(UserRepository.class)).thenReturn(userRepository);
        when(applicationContext.getBean(OAuth2TokenService.class)).thenReturn(tokenService);
        when(applicationContext.getBean("contexaCompositeLogoutHandler", LogoutHandler.class)).thenReturn(logoutHandler);
        when(applicationContext.getBean(AuthResponseWriter.class)).thenReturn(responseWriter);

        LogoutConfigurer<HttpSecurity> mockLogoutConfigurer = mock(LogoutConfigurer.class);
        when(mockLogoutConfigurer.logoutRequestMatcher(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.addLogoutHandler(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.logoutSuccessHandler(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.invalidateHttpSession(any(Boolean.class))).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.clearAuthentication(any(Boolean.class))).thenReturn(mockLogoutConfigurer);

        doAnswer(invocation -> {
            Customizer<LogoutConfigurer<HttpSecurity>> customizer = invocation.getArgument(0);
            customizer.customize(mockLogoutConfigurer);
            return httpSecurity;
        }).when(httpSecurity).logout(any(Customizer.class));

        adapter.apply(httpSecurity, platformContext);

        verify(httpSecurity).setSharedObject(ObjectMapper.class, objectMapper);
        verify(httpSecurity).setSharedObject(JsonAuthResponseWriter.class, jsonAuthResponseWriter);
        verify(httpSecurity).setSharedObject(JwtDecoder.class, jwtDecoder);
        verify(httpSecurity).setSharedObject(JwtEncoder.class, jwtEncoder);
        verify(httpSecurity).setSharedObject(JWKSource.class, jwkSource);
        verify(httpSecurity).setSharedObject(OAuth2AuthorizationService.class, authorizationService);
        verify(httpSecurity).setSharedObject(RegisteredClientRepository.class, registeredClientRepository);
        verify(httpSecurity).setSharedObject(AuthorizationServerSettings.class, authorizationServerSettings);
        verify(httpSecurity).setSharedObject(OAuth2TokenGenerator.class, tokenGenerator);
        verify(httpSecurity).setSharedObject(UserRepository.class, userRepository);
        verify(httpSecurity).setSharedObject(eq(SecurityContextRepository.class),
                isA(RequestAttributeSecurityContextRepository.class));

        verify(httpSecurity).with(any(OAuth2StateConfigurer.class), any(Customizer.class));
        verify(mockLogoutConfigurer).invalidateHttpSession(false);

        ArgumentCaptor<LogoutHandler> handlers = ArgumentCaptor.forClass(LogoutHandler.class);
        verify(mockLogoutConfigurer, times(2)).addLogoutHandler(handlers.capture());
        LogoutHandler sessionCleaner = handlers.getAllValues().get(1);

        MockHttpSession shared = new MockHttpSession();
        shared.setAttribute(ContexaAdminRealm.CONTEXT_KEY, "admin-ctx");
        shared.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, "app-ctx");
        MockHttpServletRequest sharedReq = new MockHttpServletRequest();
        sharedReq.setSession(shared);
        sessionCleaner.logout(sharedReq, new MockHttpServletResponse(), null);
        assertThat(shared.isInvalid()).isFalse();
        assertThat(shared.getAttribute(ContexaAdminRealm.CONTEXT_KEY)).isEqualTo("admin-ctx");
        assertThat(shared.getAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY)).isNull();

        MockHttpSession unshared = new MockHttpSession();
        unshared.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY, "app-ctx");
        MockHttpServletRequest unsharedReq = new MockHttpServletRequest();
        unsharedReq.setSession(unshared);
        sessionCleaner.logout(unsharedReq, new MockHttpServletResponse(), null);
        assertThat(unshared.isInvalid()).isTrue();
    }

    /**
     * The authorization server asks a token customizer only from the generator it builds, so the generator an application
     * declared would issue without Contexa's checks. The chain gets that generator with Contexa's checks in front of it.
     */
    @Test
    @DisplayName("an application's token generator is given to the chain with Contexa's token checks in front of it")
    void theApplicationsTokenGeneratorGetsContexasChecksInFrontOfIt() {
        ContexaTokenChecks checks = context -> { };
        stubAuthorizationServerBeans(checks);

        adapter.apply(httpSecurity, platformContext);

        verify(httpSecurity).setSharedObject(eq(OAuth2TokenGenerator.class), argThat(given ->
                given instanceof CheckedTokenGenerator checked && checked.application() == tokenGenerator));
    }

    @Test
    @DisplayName("without Contexa's token checks the application's generator is used as it is, and the start says that nothing checks its tokens")
    void withoutContexasChecksTheApplicationsGeneratorIsUsedAsItIsAndTheStartSaysSo() {
        stubAuthorizationServerBeans(null);
        ListAppender<ILoggingEvent> logged = new ListAppender<>();
        Logger logger = (Logger) LoggerFactory.getLogger(OAuth2StateAdapter.class);
        logged.start();
        logger.addAppender(logged);
        try {
            adapter.apply(httpSecurity, platformContext);
        } finally {
            logger.detachAppender(logged);
        }

        verify(httpSecurity).setSharedObject(OAuth2TokenGenerator.class, tokenGenerator);
        assertThat(logged.list).filteredOn(event -> event.getLevel() == Level.WARN)
                .singleElement().satisfies(event -> assertThat(event.getFormattedMessage())
                        .contains("token generator", "Contexa's token checks are not part of this application"));
    }

    /**
     * Contexa's own beans of the authorization server, under their names: wherever the application could take them they are
     * held, so the adapter asks for each by its name and never by its type.
     */
    private void contexasAuthorizationServerBeans() {
        contexaBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER, jwtDecoder);
        contexaBean(OAuth2StateAdapter.CONTEXA_JWT_ENCODER, jwtEncoder);
        contexaBean(OAuth2StateAdapter.CONTEXA_JWK_SOURCE, jwkSource);
        contexaBean(OAuth2StateAdapter.CONTEXA_AUTHORIZATION_SERVICE, authorizationService);
        contexaBean(OAuth2StateAdapter.CONTEXA_REGISTERED_CLIENTS, registeredClientRepository);
        contexaBean(OAuth2StateAdapter.CONTEXA_SERVER_SETTINGS, authorizationServerSettings);
    }

    private void contexaBean(String name, Object bean) {
        when(applicationContext.containsBean(name)).thenReturn(true);
        when(applicationContext.getBean(name)).thenReturn(bean);
    }

    @Test
    @DisplayName("resolveSignInPage returns each single flow's own sign-in URL instead of /mfa/login")
    void resolveSignInPageUsesSingleFlowSignInUrl() {
        AuthContextProperties props = new AuthContextProperties();
        when(applicationContext.getBean(AuthContextProperties.class)).thenReturn(props);
        when(applicationContext.getBean(AuthUrlProvider.class)).thenReturn(new AuthUrlProvider(props));
        when(applicationContext.getEnvironment()).thenReturn(new MockEnvironment());

        AuthenticationStepConfig formStep = new AuthenticationStepConfig(AuthType.FORM.name().toLowerCase(), 1);
        formStep.addOption(AuthenticationStepConfig.OPTIONS_KEY, FormOptions.builder(applicationContext).build());
        AuthenticationFlowConfig formFlow = new AuthenticationFlowConfig.Builder("form").stepConfigs(List.of(formStep)).build();
        assertThat(adapter.resolveSignInPage(httpSecurity, applicationContext, formFlow)).isEqualTo("/login");

        AuthenticationStepConfig defaultUrlFormStep = new AuthenticationStepConfig(AuthType.FORM.name().toLowerCase(), 1);
        defaultUrlFormStep.addOption(AuthenticationStepConfig.OPTIONS_KEY,
                FormOptions.builder(applicationContext).defaultLoginUrl("/signin").build());
        AuthenticationFlowConfig defaultUrlFormFlow = new AuthenticationFlowConfig.Builder("form")
                .stepConfigs(List.of(defaultUrlFormStep)).build();
        assertThat(adapter.resolveSignInPage(httpSecurity, applicationContext, defaultUrlFormFlow)).isEqualTo("/signin");

        AuthenticationStepConfig restStep = new AuthenticationStepConfig(AuthType.REST.name().toLowerCase(), 1);
        restStep.addOption(AuthenticationStepConfig.OPTIONS_KEY, RestOptions.builder(applicationContext).build());
        AuthenticationFlowConfig restFlow = new AuthenticationFlowConfig.Builder("rest").stepConfigs(List.of(restStep)).build();
        assertThat(adapter.resolveSignInPage(httpSecurity, applicationContext, restFlow)).isEqualTo("/api/login");

        AuthenticationStepConfig pkStep = new AuthenticationStepConfig(AuthType.PASSKEY.name().toLowerCase(), 1);
        pkStep.addOption(AuthenticationStepConfig.OPTIONS_KEY,
                PasskeyOptions.builder(applicationContext).rpId("localhost").rpName("RP").loginProcessingUrl("/custom-pk/login").build());
        AuthenticationFlowConfig pkFlow = new AuthenticationFlowConfig.Builder("passkey").stepConfigs(List.of(pkStep)).build();
        assertThat(adapter.resolveSignInPage(httpSecurity, applicationContext, pkFlow)).isEqualTo("/custom-pk/login");

        AuthenticationStepConfig ottStep = new AuthenticationStepConfig(AuthType.OTT.name().toLowerCase(), 1);
        AuthenticationFlowConfig ottFlow = new AuthenticationFlowConfig.Builder("ott").stepConfigs(List.of(ottStep)).build();
        assertThat(adapter.resolveSignInPage(httpSecurity, applicationContext, ottFlow)).isEqualTo("/login");
    }

    /** What an authorization server chain needs from the application context, with the application's own token generator. */
    @SuppressWarnings("unchecked")
    private void stubAuthorizationServerBeans(ContexaTokenChecks checks) {
        when(applicationContext.getBean("contexaObjectMapper", ObjectMapper.class)).thenReturn(objectMapper);
        when(applicationContext.getBean(JsonAuthResponseWriter.class)).thenReturn(jsonAuthResponseWriter);
        contexasAuthorizationServerBeans();
        ObjectProvider<OAuth2TokenGenerator> applicationGenerators = mock(ObjectProvider.class);
        when(applicationGenerators.getIfUnique()).thenReturn(tokenGenerator);
        when(applicationContext.getBeanProvider(OAuth2TokenGenerator.class)).thenReturn(applicationGenerators);
        ObjectProvider<ContexaTokenChecks> contexasChecks = mock(ObjectProvider.class);
        when(contexasChecks.getIfUnique()).thenReturn(checks);
        when(applicationContext.getBeanProvider(ContexaTokenChecks.class)).thenReturn(contexasChecks);
        when(applicationContext.getBean(UserRepository.class)).thenReturn(userRepository);
        when(applicationContext.getBean(OAuth2TokenService.class)).thenReturn(tokenService);
        when(applicationContext.getBean("contexaCompositeLogoutHandler", LogoutHandler.class)).thenReturn(logoutHandler);
        when(applicationContext.getBean(AuthResponseWriter.class)).thenReturn(responseWriter);

        LogoutConfigurer<HttpSecurity> mockLogoutConfigurer = mock(LogoutConfigurer.class);
        when(mockLogoutConfigurer.logoutRequestMatcher(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.addLogoutHandler(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.logoutSuccessHandler(any())).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.invalidateHttpSession(any(Boolean.class))).thenReturn(mockLogoutConfigurer);
        when(mockLogoutConfigurer.clearAuthentication(any(Boolean.class))).thenReturn(mockLogoutConfigurer);
        doAnswer(invocation -> {
            Customizer<LogoutConfigurer<HttpSecurity>> customizer = invocation.getArgument(0);
            customizer.customize(mockLogoutConfigurer);
            return httpSecurity;
        }).when(httpSecurity).logout(any(Customizer.class));
    }
}
