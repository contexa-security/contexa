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
package io.contexa.contexaidentity.security.core.dsl;

import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexaidentity.security.core.asep.configurer.AsepConfigurer;
import io.contexa.contexaidentity.security.core.asep.dsl.FormAsepAttributes;
import io.contexa.contexaidentity.security.core.asep.filter.ASEPFilter;
import io.contexa.contexaidentity.security.core.asep.handler.SecurityExceptionHandlerInvoker;
import io.contexa.contexaidentity.security.core.asep.handler.SecurityExceptionHandlerMethodRegistry;
import io.contexa.contexaidentity.security.core.asep.handler.argumentresolver.SecurityHandlerMethodArgumentResolver;
import io.contexa.contexaidentity.security.core.asep.handler.model.HandlerMethod;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.SecurityHandlerMethodReturnValueHandler;
import io.contexa.contexaidentity.security.core.bootstrap.customizer.PasskeyFilterCustomizer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.filter.DefaultPasskeyLoginPageGeneratingFilter;
import io.contexa.contexaidentity.security.handler.logout.SessionLogoutStrategy;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.security.web.webauthn.authentication.PublicKeyCredentialRequestOptionsFilter;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ContexaIdentityDslFixesRegressionTest {

    @Test
    @DisplayName("DSL-Fix #1: AsepConfigurer registers ASEPFilter before ExceptionTranslationFilter only when custom ASEP is configured on the flow")
    void asepConfigurerRegistersFilterOnlyWhenConfigured() throws Exception {
        SecurityExceptionHandlerMethodRegistry registry = mock(SecurityExceptionHandlerMethodRegistry.class);
        when(registry.hasAnyMappings()).thenReturn(true);

        AsepConfigurer configurer = new AsepConfigurer(registry, List.of(), List.of(), List.of(), Map.of());
        HttpSecurity httpDefault = mock(HttpSecurity.class);
        AuthenticationFlowConfig defaultFlow = new AuthenticationFlowConfig.Builder("form_flow")
                .stepConfigs(List.of(new AuthenticationStepConfig(AuthType.FORM.name().toLowerCase(), 1)))
                .build();
        FlowContext ctxDefault = mock(FlowContext.class);
        when(ctxDefault.http()).thenReturn(httpDefault);
        when(ctxDefault.flow()).thenReturn(defaultFlow);

        configurer.configure(ctxDefault);
        verify(httpDefault, never()).addFilterBefore(any(), any());
        verify(httpDefault, never()).addFilterAfter(any(), any());

        FormAsepAttributes attrs = mock(FormAsepAttributes.class);
        when(attrs.getCustomArgumentResolvers()).thenReturn(List.of(mock(SecurityHandlerMethodArgumentResolver.class)));
        when(attrs.getCustomReturnValueHandlers()).thenReturn(List.of());
        FormOptions formOpts = mock(FormOptions.class);
        when(formOpts.getAsepAttributes()).thenReturn(attrs);
        AuthenticationStepConfig customStep = new AuthenticationStepConfig(AuthType.FORM.name().toLowerCase(), 1);
        customStep.addOption(AuthenticationStepConfig.OPTIONS_KEY, formOpts);
        AuthenticationFlowConfig customFlow = new AuthenticationFlowConfig.Builder("form_custom")
                .stepConfigs(List.of(customStep))
                .build();
        HttpSecurity httpCustom = mock(HttpSecurity.class);
        FlowContext ctxCustom = mock(FlowContext.class);
        when(ctxCustom.http()).thenReturn(httpCustom);
        when(ctxCustom.flow()).thenReturn(customFlow);

        configurer.configure(ctxCustom);
        verify(httpCustom).addFilterBefore(any(ASEPFilter.class), eq(ExceptionTranslationFilter.class));
    }

    @Test
    @DisplayName("DSL-Fix #3: PasskeyFilterCustomizer.customizeSingle applies custom assertion options URL")
    void passkeyCustomizeSingleAppliesCustomAssertionUrl() {
        AuthContextProperties props = new AuthContextProperties();
        ApplicationContext appContext = mock(ApplicationContext.class);
        when(appContext.getEnvironment()).thenReturn(new MockEnvironment());
        when(appContext.getBean(AuthContextProperties.class)).thenReturn(props);
        when(appContext.getBean(AuthUrlProvider.class)).thenReturn(new AuthUrlProvider(props));

        PasskeyOptions opts = PasskeyOptions.builder(appContext)
                .rpId("localhost")
                .rpName("Test RP")
                .allowedOrigins("http://localhost:8080")
                .loginProcessingUrl("/custom/pk/login")
                .assertionOptionsEndpoint("/custom/pk/options")
                .build();

        PublicKeyCredentialRequestOptionsFilter optionsFilter = mock(PublicKeyCredentialRequestOptionsFilter.class);
        DefaultSecurityFilterChain chain = new DefaultSecurityFilterChain(req -> true, List.of(optionsFilter));

        new PasskeyFilterCustomizer().customizeSingle(chain, opts, props);

        verify(optionsFilter).setRequestMatcher(any());
    }

    @Test
    @DisplayName("DSL-Fix #6: SessionLogoutStrategy supports hybrid session flow and console logout even when global stateType is OAUTH2")
    void sessionLogoutStrategySupportsHybridAndConsoleWhenGlobalOauth2() {
        AuthContextProperties props = new AuthContextProperties();
        props.setStateType(StateType.OAUTH2);
        SessionLogoutStrategy strategy = new SessionLogoutStrategy(null, props);
        TestingAuthenticationToken sessionAuth = new TestingAuthenticationToken("alice", null, "ROLE_USER");

        MockHttpServletRequest plainOauth2Req = new MockHttpServletRequest("POST", "/logout");
        assertThat(strategy.supports(plainOauth2Req, sessionAuth)).isFalse();

        MockHttpServletRequest hybridSessionReq = new MockHttpServletRequest("POST", "/logout");
        hybridSessionReq.setAttribute(SessionLogoutStrategy.SESSION_FLOW_LOGOUT_ATTRIBUTE, Boolean.TRUE);
        assertThat(strategy.supports(hybridSessionReq, sessionAuth)).isTrue();

        MockHttpServletRequest consoleReq = new MockHttpServletRequest("POST", "/contexa/admin/logout");
        ConsoleSession.mark(consoleReq);
        assertThat(strategy.supports(consoleReq, sessionAuth)).isTrue();

        Jwt jwt = Jwt.withTokenValue("tok")
                .header("alg", "none")
                .subject("alice")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .build();
        JwtAuthenticationToken jwtAuth = new JwtAuthenticationToken(jwt);
        assertThat(strategy.supports(hybridSessionReq, jwtAuth)).isFalse();
    }

    @Test
    @DisplayName("DSL-Fix #7: DefaultPasskeyLoginPageGeneratingFilter serves GET page with custom URLs and passes POST through")
    void defaultPasskeyLoginPageFilterServesGetAndPassesPost() throws Exception {
        DefaultPasskeyLoginPageGeneratingFilter filter =
                new DefaultPasskeyLoginPageGeneratingFilter("/custom-pk/login", "/custom-pk/options", "/custom-pk/login");

        MockHttpServletRequest getReq = new MockHttpServletRequest("GET", "/custom-pk/login");
        getReq.setAttribute("_csrf", new DefaultCsrfToken("X-XSRF-TOKEN", "_csrf", "tok-123"));
        MockHttpServletResponse getRes = new MockHttpServletResponse();
        AtomicBoolean getPassed = new AtomicBoolean();
        filter.doFilter(getReq, getRes, (req, res) -> getPassed.set(true));

        assertThat(getPassed).isFalse();
        assertThat(getRes.getStatus()).isEqualTo(200);
        assertThat(getRes.getContentAsString())
                .contains("id=\"passkey-signin\"")
                .contains("\\/custom-pk\\/options")
                .contains("\\/custom-pk\\/login")
                .contains("tok-123")
                .contains("navigator.credentials.get");

        MockHttpServletRequest postReq = new MockHttpServletRequest("POST", "/custom-pk/login");
        MockHttpServletResponse postRes = new MockHttpServletResponse();
        AtomicBoolean postPassed = new AtomicBoolean();
        filter.doFilter(postReq, postRes, (req, res) -> postPassed.set(true));
        assertThat(postPassed).isTrue();
    }

    @Test
    @DisplayName("DSL-Fix #8: PasskeyOptions trims whitespace around configured allowedOrigins")
    void passkeyOptionsTrimsAllowedOrigins() {
        AuthContextProperties props = new AuthContextProperties();
        props.getUrls().getFactors().getPasskey().setAllowedOrigins(" http://localhost:59600 , http://localhost:59610 , ");
        ApplicationContext appContext = mock(ApplicationContext.class);
        when(appContext.getEnvironment()).thenReturn(new MockEnvironment());
        when(appContext.getBean(AuthContextProperties.class)).thenReturn(props);
        when(appContext.getBean(AuthUrlProvider.class)).thenReturn(new AuthUrlProvider(props));

        PasskeyOptions opts = PasskeyOptions.builder(appContext)
                .rpId("localhost")
                .rpName("Test RP")
                .build();
        assertThat(opts.getAllowedOrigins()).containsExactlyInAnyOrder("http://localhost:59600", "http://localhost:59610");
    }

    @Test
    @DisplayName("DSL-Fix #9: SecurityExceptionHandlerInvoker invokes package-private advice handler methods")
    void securityExceptionHandlerInvokerInvokesPackagePrivateAdvice() throws Exception {
        PackagePrivateAdvice advice = new PackagePrivateAdvice();
        Method method = PackagePrivateAdvice.class.getDeclaredMethod("handle", IllegalArgumentException.class);
        HandlerMethod handlerMethod = new HandlerMethod(advice, method, null, 0, null);
        AtomicReference<Object> captured = new AtomicReference<>();
        SecurityHandlerMethodReturnValueHandler rvHandler = new SecurityHandlerMethodReturnValueHandler() {
            @Override
            public boolean supportsReturnType(MethodParameter returnType) {
                return returnType.getParameterType().equals(String.class);
            }

            @Override
            public void handleReturnValue(Object returnValue, MethodParameter returnType,
                                          HttpServletRequest request, HttpServletResponse response,
                                          Authentication authentication, HandlerMethod hm,
                                          MediaType resolvedMediaType) {
                captured.set(returnValue);
            }
        };
        SecurityExceptionHandlerInvoker invoker = new SecurityExceptionHandlerInvoker(List.of(), List.of(rvHandler));
        invoker.invokeHandlerMethod(new MockHttpServletRequest(), new MockHttpServletResponse(), null,
                new IllegalArgumentException("boom"), handlerMethod, MediaType.APPLICATION_JSON);
        assertThat(captured.get()).isEqualTo("handled:boom");
    }

    static class PackagePrivateAdvice {
        String handle(IllegalArgumentException ex) {
            return "handled:" + ex.getMessage();
        }
    }
}
