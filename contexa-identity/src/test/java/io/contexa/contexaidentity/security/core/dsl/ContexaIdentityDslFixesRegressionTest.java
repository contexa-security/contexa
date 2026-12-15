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

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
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
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.dsl.option.AuthenticationProcessingOptions;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.core.mfa.model.MfaDecision;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.DefaultMfaPolicyEvaluator;
import io.contexa.contexaidentity.security.core.mfa.policy.evaluator.ZeroTrustPolicyEvaluator;
import io.contexa.contexaidentity.security.filter.DefaultPasskeyLoginPageGeneratingFilter;
import io.contexa.contexaidentity.security.filter.DefaultRestLoginPageGeneratingFilter;
import io.contexa.contexaidentity.security.filter.MfaContinuationFilter;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.handler.PasskeyAuthentications;
import io.contexa.contexaidentity.security.handler.logout.SessionLogoutStrategy;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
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
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.security.web.csrf.DefaultCsrfToken;
import org.springframework.security.web.webauthn.authentication.PublicKeyCredentialRequestOptionsFilter;

import java.lang.reflect.Method;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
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

    @Test
    @DisplayName("DSL-Fix #10: MfaContinuationFilter serves GET {prefix}/mfa/status for inactive, active, and mismatched flows")
    void mfaContinuationFilterServesMfaStatusEndpoint() throws Exception {
        AuthContextProperties props = new AuthContextProperties();
        AuthUrlProvider sharedUrls = new AuthUrlProvider(props);
        AuthUrlProvider prefixedUrls = mock(AuthUrlProvider.class);
        when(prefixedUrls.getMfaStatus()).thenReturn("/admin/mfa/status");
        when(prefixedUrls.getMfaInProgressUrls()).thenReturn(Set.of("/admin/mfa/status"));
        MfaStateMachineIntegrator integrator = mock(MfaStateMachineIntegrator.class);
        MfaSessionRepository sessionRepo = mock(MfaSessionRepository.class);
        MfaFlowUrlRegistry registry = mock(MfaFlowUrlRegistry.class);
        ApplicationContext appContext = mock(ApplicationContext.class);
        when(appContext.getBean(AuthUrlProvider.class)).thenReturn(sharedUrls);
        when(appContext.getBean(MfaStateMachineIntegrator.class)).thenReturn(integrator);
        when(appContext.getBean(MfaSessionRepository.class)).thenReturn(sessionRepo);
        when(appContext.getBean(MfaFlowUrlRegistry.class)).thenReturn(registry);

        AtomicReference<Object> writtenBody = new AtomicReference<>();
        AuthResponseWriter writer = mock(AuthResponseWriter.class);
        MfaContinuationFilter filter = new MfaContinuationFilter(props, writer, appContext);
        filter.setFlowTypeName("mfa_admin");
        filter.initializeUrlMatchers(prefixedUrls);

        MockHttpServletRequest inactiveReq = new MockHttpServletRequest("GET", "/admin/mfa/status");
        MockHttpServletResponse inactiveRes = new MockHttpServletResponse();
        filter.doFilter(inactiveReq, inactiveRes, (req, res) -> {
            throw new AssertionError("status endpoint must not delegate to filter chain");
        });
        assertThat(inactiveRes.getHeader("Cache-Control")).isEqualTo("no-store");
        verify(writer).writeSuccessResponse(eq(inactiveRes), eq(Map.of(
                "active", false, "mfaSessionActive", false, "status", "NONE")), eq(200));

        TestingAuthenticationToken primary = new TestingAuthenticationToken("secret_user", null, "ROLE_USER");
        primary.setAuthenticated(true);
        FactorContext activeCtx = new FactorContext("sid-status-1", primary, MfaState.AWAITING_FACTOR_SELECTION, "mfa_admin");
        when(integrator.loadFactorContextFromRequest(any())).thenReturn(activeCtx);

        MockHttpServletRequest activeReq = new MockHttpServletRequest("GET", "/admin/mfa/status");
        MockHttpServletResponse activeRes = new MockHttpServletResponse();
        AuthResponseWriter capturingWriter = new AuthResponseWriter() {
            @Override
            public void writeSuccessResponse(HttpServletResponse response, Object data, int status) {
                response.setStatus(status);
                writtenBody.set(data);
            }

            @Override
            public void writeErrorResponse(HttpServletResponse response, int status, String code, String msg, String path) {
                response.setStatus(status);
            }

            @Override
            public void writeErrorResponse(HttpServletResponse response, int status, String code, String msg, String path,
                                           Map<String, Object> details) {
                response.setStatus(status);
            }
        };
        MfaContinuationFilter activeFilter = new MfaContinuationFilter(props, capturingWriter, appContext);
        activeFilter.setFlowTypeName("mfa_admin");
        activeFilter.initializeUrlMatchers(prefixedUrls);
        activeFilter.doFilter(activeReq, activeRes, (req, res) -> {
            throw new AssertionError("status endpoint must not delegate to filter chain");
        });
        assertThat(activeRes.getStatus()).isEqualTo(200);
        assertThat(writtenBody.get().toString())
                .contains("active=true")
                .contains("status=AWAITING_FACTOR_SELECTION")
                .doesNotContain("secret_user")
                .doesNotContain("sid-status-1");

        FactorContext otherFlowCtx = new FactorContext("sid-other", primary, MfaState.AWAITING_FACTOR_SELECTION, "mfa_user");
        when(integrator.loadFactorContextFromRequest(any())).thenReturn(otherFlowCtx);
        MockHttpServletResponse mismatchRes = new MockHttpServletResponse();
        activeFilter.doFilter(new MockHttpServletRequest("GET", "/admin/mfa/status"), mismatchRes, (req, res) -> { });
        assertThat(mismatchRes.getStatus()).isGreaterThanOrEqualTo(400);
    }

    @Test
    @DisplayName("DSL-Fix #11: HOST_OWNED MFA policy evaluators allow missing Contexa user while keeping CONTEXA_OWNED, admin, and BLOCK fail-closed")
    void hostOwnedMfaPolicyEvaluatorsAllowHostUserWithoutContexaRow() {
        UserRepository userRepo = mock(UserRepository.class);
        when(userRepo.findByUsernameWithGroupsRolesAndPermissions(any())).thenReturn(Optional.empty());
        ZeroTrustActionRepository actionRepo = mock(ZeroTrustActionRepository.class);

        AuthenticationFlowConfig userMfaFlow = mock(AuthenticationFlowConfig.class);
        when(userMfaFlow.getTypeName()).thenReturn("mfa");
        when(userMfaFlow.getRegisteredFactorOptions()).thenReturn(Map.of(AuthType.OTT, mock(AuthenticationProcessingOptions.class)));
        when(userMfaFlow.getRequiredFactorCount()).thenReturn(1);

        AuthenticationFlowConfig adminMfaFlow = mock(AuthenticationFlowConfig.class);
        when(adminMfaFlow.getTypeName()).thenReturn(ContexaSignInRealm.adminFlowTypeName());
        when(adminMfaFlow.getRegisteredFactorOptions()).thenReturn(Map.of(AuthType.OTT, mock(AuthenticationProcessingOptions.class)));
        when(adminMfaFlow.getRequiredFactorCount()).thenReturn(1);

        PlatformConfig platformConfig = mock(PlatformConfig.class);
        when(platformConfig.getFlows()).thenReturn(List.of(userMfaFlow, adminMfaFlow));

        ApplicationContext hostOwnedCtx = mock(ApplicationContext.class);
        when(hostOwnedCtx.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("contexa.bridge.ownership", "HOST_OWNED"));
        when(hostOwnedCtx.getBean(PlatformConfig.class)).thenReturn(platformConfig);

        ApplicationContext contexaOwnedCtx = mock(ApplicationContext.class);
        when(contexaOwnedCtx.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("contexa.bridge.ownership", "CONTEXA_OWNED"));
        when(contexaOwnedCtx.getBean(PlatformConfig.class)).thenReturn(platformConfig);

        TestingAuthenticationToken hostAuth = new TestingAuthenticationToken("host_alice@localhost", null, "ROLE_USER");
        hostAuth.setAuthenticated(true);
        FactorContext hostUserFactor = new FactorContext("sid-host", hostAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa");
        FactorContext adminFactor = new FactorContext("sid-admin", hostAuth, MfaState.AWAITING_FACTOR_SELECTION,
                ContexaSignInRealm.adminFlowTypeName());

        ZeroTrustPolicyEvaluator ztHost = new ZeroTrustPolicyEvaluator(userRepo, hostOwnedCtx, actionRepo, new SecurityZeroTrustProperties());
        MfaDecision ztHostDecision = ztHost.evaluatePolicy(hostUserFactor);
        assertThat(ztHostDecision.getType()).isEqualTo(MfaDecision.DecisionType.CHALLENGED);
        assertThat(ztHostDecision.isRequired()).isTrue();
        assertThat(ztHostDecision.getRequiredFactors()).containsExactly(AuthType.OTT);

        assertThat(ztHost.evaluatePolicy(adminFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        ZeroTrustPolicyEvaluator ztContexa = new ZeroTrustPolicyEvaluator(userRepo, contexaOwnedCtx, actionRepo, new SecurityZeroTrustProperties());
        assertThat(ztContexa.evaluatePolicy(hostUserFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        DefaultMfaPolicyEvaluator defHost = new DefaultMfaPolicyEvaluator(userRepo, hostOwnedCtx, actionRepo);
        assertThat(defHost.evaluatePolicy(hostUserFactor).getType()).isEqualTo(MfaDecision.DecisionType.CHALLENGED);
        assertThat(defHost.evaluatePolicy(adminFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        DefaultMfaPolicyEvaluator defContexa = new DefaultMfaPolicyEvaluator(userRepo, contexaOwnedCtx, actionRepo);
        assertThat(defContexa.evaluatePolicy(hostUserFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);

        when(actionRepo.readStoredActionOrThrow(any())).thenReturn(ZeroTrustAction.BLOCK);
        assertThat(ztHost.evaluatePolicy(hostUserFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);
        assertThat(defHost.evaluatePolicy(hostUserFactor).getType()).isEqualTo(MfaDecision.DecisionType.BLOCKED);
    }

    @Test
    @DisplayName("DSL-Fix #12: DefaultRestLoginPage maps AUTHENTICATION_FAILED without console.error on HTTP refusal and PasskeyAuthentications accepts interface")
    void restLoginPageAndPasskeyInterfaceRegression() throws Exception {
        DefaultRestLoginPageGeneratingFilter filter = new DefaultRestLoginPageGeneratingFilter("/api/login");
        MockHttpServletRequest req = new MockHttpServletRequest("GET", "/api/login");
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, (r, s) -> { });
        String html = res.getContentAsString();
        assertThat(html).contains("AUTHENTICATION_FAILED");
        assertThat(html).contains("error.message");
        assertThat(html).doesNotContain("throw new Error(refusedHere");

        PublicKeyCredentialUserEntity customEntity = new PublicKeyCredentialUserEntity() {
            private final PublicKeyCredentialUserEntity delegate = ImmutablePublicKeyCredentialUserEntity.builder()
                    .id(new Bytes(new byte[] {1, 2, 3}))
                    .name("alice")
                    .displayName("Alice")
                    .build();

            @Override
            public String getName() {
                return delegate.getName();
            }

            @Override
            public Bytes getId() {
                return delegate.getId();
            }

            @Override
            public String getDisplayName() {
                return delegate.getDisplayName();
            }
        };
        Authentication converted = PasskeyAuthentications.asContexaAccount(
                new WebAuthnAuthentication(customEntity, AuthorityUtils.createAuthorityList("ROLE_USER")));
        assertThat(converted.getName()).isEqualTo("alice");
    }

    @Test
    @DisplayName("DSL-Fix #13: explicit requiredFactors(1) is honored for admin users while unspecified preserves admin minimum of 2")
    void explicitRequiredFactorsHonoredForAdminWhileUnspecifiedKeepsMinimumTwo() {
        Users admin = mock(Users.class);
        when(admin.getUsername()).thenReturn("admin");
        when(admin.getRoleNames()).thenReturn(List.of("ROLE_ADMIN"));
        when(admin.isMfaEnabled()).thenReturn(true);

        Users member = mock(Users.class);
        when(member.getUsername()).thenReturn("member");
        when(member.getRoleNames()).thenReturn(List.of("ROLE_USER"));
        when(member.isMfaEnabled()).thenReturn(true);

        UserRepository userRepo = mock(UserRepository.class);
        when(userRepo.findByUsernameWithGroupsRolesAndPermissions("admin")).thenReturn(Optional.of(admin));
        when(userRepo.findByUsernameWithGroupsRolesAndPermissions("member")).thenReturn(Optional.of(member));
        ZeroTrustActionRepository actionRepo = mock(ZeroTrustActionRepository.class);

        AuthenticationStepConfig primaryStep = new AuthenticationStepConfig();
        primaryStep.setType("form");
        primaryStep.setPrimary(true);
        AuthenticationStepConfig ottStep = new AuthenticationStepConfig();
        ottStep.setType("ott");
        ottStep.setPrimary(false);
        AuthenticationStepConfig passkeyStep = new AuthenticationStepConfig();
        passkeyStep.setType("passkey");
        passkeyStep.setPrimary(false);

        AuthenticationFlowConfig explicitOne = mock(AuthenticationFlowConfig.class);
        when(explicitOne.getTypeName()).thenReturn("mfa_explicit_one");
        when(explicitOne.getRequiredFactorCount()).thenReturn(1);
        when(explicitOne.getStepConfigs()).thenReturn(List.of(primaryStep, ottStep, passkeyStep));
        when(explicitOne.getRegisteredFactorOptions()).thenReturn(Map.of(
                AuthType.OTT, mock(AuthenticationProcessingOptions.class),
                AuthType.PASSKEY, mock(AuthenticationProcessingOptions.class)));

        AuthenticationFlowConfig unspecified = mock(AuthenticationFlowConfig.class);
        when(unspecified.getTypeName()).thenReturn("mfa_unspecified");
        when(unspecified.getRequiredFactorCount()).thenReturn(-1);
        when(unspecified.getStepConfigs()).thenReturn(List.of(primaryStep, ottStep));
        when(unspecified.getRegisteredFactorOptions()).thenReturn(Map.of(
                AuthType.OTT, mock(AuthenticationProcessingOptions.class),
                AuthType.PASSKEY, mock(AuthenticationProcessingOptions.class)));

        PlatformConfig platformConfig = mock(PlatformConfig.class);
        when(platformConfig.getFlows()).thenReturn(List.of(explicitOne, unspecified));

        ApplicationContext ctx = mock(ApplicationContext.class);
        when(ctx.getEnvironment()).thenReturn(new MockEnvironment()
                .withProperty("contexa.bridge.ownership", "CONTEXA_OWNED"));
        when(ctx.getBean(PlatformConfig.class)).thenReturn(platformConfig);

        DefaultMfaPolicyEvaluator defEval = new DefaultMfaPolicyEvaluator(userRepo, ctx, actionRepo);
        ZeroTrustPolicyEvaluator ztEval = new ZeroTrustPolicyEvaluator(userRepo, ctx, actionRepo, new SecurityZeroTrustProperties());

        TestingAuthenticationToken adminAuth = new TestingAuthenticationToken("admin", null, "ROLE_ADMIN");
        adminAuth.setAuthenticated(true);
        TestingAuthenticationToken memberAuth = new TestingAuthenticationToken("member", null, "ROLE_USER");
        memberAuth.setAuthenticated(true);

        FactorContext adminExplicitDefCtx = new FactorContext("sid-ae-d", adminAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa_explicit_one");
        FactorContext adminExplicitZtCtx = new FactorContext("sid-ae-z", adminAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa_explicit_one");
        MfaDecision defAdminExplicit = defEval.evaluatePolicy(adminExplicitDefCtx);
        MfaDecision ztAdminExplicit = ztEval.evaluatePolicy(adminExplicitZtCtx);
        assertThat(defAdminExplicit.getFactorCount()).isEqualTo(1);
        assertThat(defAdminExplicit.getRequiredFactors()).hasSize(1);
        assertThat(ztAdminExplicit.getFactorCount()).isEqualTo(1);
        assertThat(ztAdminExplicit.getRequiredFactors()).hasSize(1);

        FactorContext adminUnspecifiedDefCtx = new FactorContext("sid-au-d", adminAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa_unspecified");
        FactorContext adminUnspecifiedZtCtx = new FactorContext("sid-au-z", adminAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa_unspecified");
        MfaDecision defAdminUnspecified = defEval.evaluatePolicy(adminUnspecifiedDefCtx);
        MfaDecision ztAdminUnspecified = ztEval.evaluatePolicy(adminUnspecifiedZtCtx);
        assertThat(defAdminUnspecified.getFactorCount()).isEqualTo(2);
        assertThat(defAdminUnspecified.getRequiredFactors()).hasSize(2);
        assertThat(ztAdminUnspecified.getFactorCount()).isEqualTo(2);
        assertThat(ztAdminUnspecified.getRequiredFactors()).hasSize(2);

        FactorContext memberUnspecifiedCtx = new FactorContext("sid-mu", memberAuth, MfaState.AWAITING_FACTOR_SELECTION, "mfa_unspecified");
        assertThat(defEval.evaluatePolicy(memberUnspecifiedCtx).getFactorCount()).isEqualTo(1);
    }
}
