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
package io.contexa.contexaidentity.security.handler;

import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.properties.MfaSettings;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.service.IBlockedUserRecorder;
import io.contexa.contexacore.autonomous.service.SecurityLearningService;
import io.contexa.contexacore.autonomous.store.BlockMfaStateStore;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import io.contexa.contexaidentity.security.token.dto.TokenPair;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import io.contexa.contexaidentity.security.utils.JsonAuthResponseWriter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The handlers an application gives a flow are called in the session state, in the token state and in the MFA flows,
 * whichever of the two methods of the contract they implement, and the response they write stands alone, sent or not.
 */
class ApplicationHandlersTest {

    private static final String OWN_BODY = "{\"app\":\"own\"}";

    private final AuthResponseWriter responseWriter = new JsonAuthResponseWriter(ContexaJsonMappers.mapperWithModules());
    private final Authentication alice = UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of());
    private final List<String> calls = new ArrayList<>();

    /** What the application implements: Spring Security's method, Contexa's, both or none. */
    private enum Written { SPRINGS, CONTEXAS, BOTH, NONE }

    private enum State { SESSION, TOKEN, MFA }

    @AfterEach
    void clearContext() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("A handler with one of the two methods is reached through both, a handler with both or none stays as it is")
    void aHandlerIsReachedThroughBothMethods() throws Exception {
        PlatformAuthenticationSuccessHandler springs = ApplicationHandlers.reachable(success(Written.SPRINGS, false));
        springs.onAuthenticationSuccess(null, new MockHttpServletResponse(), alice);
        springs.onAuthenticationSuccess(null, new MockHttpServletResponse(), alice, null);
        PlatformAuthenticationSuccessHandler contexas = ApplicationHandlers.reachable(success(Written.CONTEXAS, false));
        contexas.onAuthenticationSuccess(null, new MockHttpServletResponse(), alice);
        contexas.onAuthenticationSuccess(null, new MockHttpServletResponse(), alice,
                TokenTransportResult.builder().body(Map.of("accessToken", "access-1")).build());
        assertThat(calls).containsExactly("springs", "springs", "contexas {}", "contexas {accessToken=access-1}");

        calls.clear();
        BadCredentialsException refused = new BadCredentialsException("no");
        PlatformAuthenticationFailureHandler springsFailure = ApplicationHandlers.reachable(failure(Written.SPRINGS, false));
        springsFailure.onAuthenticationFailure(null, new MockHttpServletResponse(), refused, null, null, Map.of());
        PlatformAuthenticationFailureHandler contexasFailure = ApplicationHandlers.reachable(failure(Written.CONTEXAS, false));
        contexasFailure.onAuthenticationFailure(null, new MockHttpServletResponse(), refused);
        assertThat(calls).containsExactly("springs BadCredentialsException", "contexas PRIMARY_AUTH_FAILED {}");

        for (Written written : List.of(Written.BOTH, Written.NONE)) {
            PlatformAuthenticationSuccessHandler success = success(written, false);
            PlatformAuthenticationFailureHandler failure = failure(written, false);
            assertThat(ApplicationHandlers.reachable(success)).isSameAs(success);
            assertThat(ApplicationHandlers.reachable(failure)).isSameAs(failure);
        }
        assertThat(ApplicationHandlers.reachable((PlatformAuthenticationSuccessHandler) null)).isNull();
        assertThat(ApplicationHandlers.reachable((PlatformAuthenticationFailureHandler) null)).isNull();
    }

    @Test
    @DisplayName("The options of a flow take the handler so, one behind a class proxy included")
    void theOptionsTakeTheHandlerSo() throws Exception {
        ProxyFactory proxy = new ProxyFactory(new ProxiedHandler());
        proxy.setProxyTargetClass(true);
        FormOptions options = FormOptions.builder(context()).loginProcessingUrl("/login")
                .successHandler((PlatformAuthenticationSuccessHandler) proxy.getProxy())
                .failureHandler(failure(Written.SPRINGS, true)).build();
        MockHttpServletResponse success = new MockHttpServletResponse();
        MockHttpServletResponse failure = new MockHttpServletResponse();

        options.getSuccessHandler().onAuthenticationSuccess(jsonRequest(), success, alice, null);
        options.getFailureHandler().onAuthenticationFailure(jsonRequest(), failure, new BadCredentialsException("no"),
                null, null, Map.of());

        assertThat(success.getStatus()).isEqualTo(202);
        assertThat(failure.getContentAsString()).isEqualTo(OWN_BODY);
    }

    @ParameterizedTest
    @EnumSource(State.class)
    @DisplayName("The body a success handler wrote and did not send stands alone, whichever method wrote it")
    void theBodyOfASuccessHandlerStandsAlone(State state) throws Exception {
        for (Written written : List.of(Written.SPRINGS, Written.CONTEXAS, Written.BOTH)) {
            MockHttpServletResponse response = signIn(state, success(written, true));

            assertThat(response.getContentAsString()).as("%s %s", state, written).isEqualTo(OWN_BODY);
            assertThat(response.getStatus()).as("%s %s", state, written).isEqualTo(202);
        }
        assertThat(calls).hasSize(3);
    }

    @ParameterizedTest
    @EnumSource(State.class)
    @DisplayName("Contexa answers when the success handler only recorded the sign-in, and when there is none")
    void contexaAnswersWhenTheSuccessHandlerDidNot(State state) throws Exception {
        for (PlatformAuthenticationSuccessHandler handler : new PlatformAuthenticationSuccessHandler[]{
                success(Written.SPRINGS, false), success(Written.CONTEXAS, false), success(Written.NONE, false), null}) {
            MockHttpServletResponse response = signIn(state, handler);

            assertThat(response.getStatus()).isEqualTo(200);
            assertThat(response.getContentAsString()).startsWith("{").contains("\"redirectUrl\"").doesNotContain("app");
        }
        assertThat(calls).hasSize(2);
    }

    @ParameterizedTest
    @EnumSource(State.class)
    @DisplayName("The body a failure handler wrote and did not send stands alone, whichever method wrote it")
    void theBodyOfAFailureHandlerStandsAlone(State state) throws Exception {
        for (Written written : List.of(Written.SPRINGS, Written.CONTEXAS, Written.BOTH)) {
            MockHttpServletResponse response = refuse(state, failure(written, true), new BadCredentialsException("no"));

            assertThat(response.getContentAsString()).as("%s %s", state, written).isEqualTo(OWN_BODY);
            assertThat(response.getStatus()).as("%s %s", state, written).isEqualTo(418);
        }
        for (PlatformAuthenticationFailureHandler handler : new PlatformAuthenticationFailureHandler[]{
                failure(Written.SPRINGS, false), null}) {
            MockHttpServletResponse response = refuse(state, handler, new BadCredentialsException("no"));

            assertThat(response.getStatus()).isEqualTo(401);
            assertThat(response.getContentAsString()).startsWith("{").contains("Invalid username or password.");
        }
    }

    @ParameterizedTest
    @EnumSource(value = State.class, names = {"SESSION", "TOKEN"})
    @DisplayName("A single flow hands an expired password to the application first, then leads to the password change")
    void anExpiredPasswordGoesToTheApplicationFirst(State state) throws Exception {
        CredentialsExpiredException expired = new CredentialsExpiredException("expired");

        MockHttpServletResponse own = refuse(state, failure(Written.SPRINGS, true), expired);
        MockHttpServletResponse contexas = refuse(state, failure(Written.SPRINGS, false), expired);

        assertThat(calls).containsExactly("springs CredentialsExpiredException", "springs CredentialsExpiredException");
        assertThat(own.getContentAsString()).isEqualTo(OWN_BODY);
        assertThat(contexas.getStatus()).isEqualTo(401);
        assertThat(contexas.getContentAsString()).contains("CREDENTIALS_EXPIRED", "/contexa/password-change?expired=true");
    }

    @Test
    @DisplayName("A handler that fails in the token state leaves nothing of its body; in the session state its failure is not hidden")
    void aHandlerThatFails() throws Exception {
        PlatformAuthenticationSuccessHandler failing = new PlatformAuthenticationSuccessHandler() {
            @Override
            public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                Authentication authentication) throws IOException {
                response.getWriter().write("{\"half\":");
                throw new IllegalStateException("the application's own failure");
            }
        };

        MockHttpServletResponse response = signIn(State.TOKEN, failing);

        assertThat(response.getContentAsString()).startsWith("{").contains("access-1").doesNotContain("half");
        assertThatThrownBy(() -> signIn(State.SESSION, failing)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("In the session state the page asked for before the sign-in is still there for the handler")
    void theSavedRequestIsLeftForTheHandler() throws Exception {
        HttpSessionRequestCache cache = new HttpSessionRequestCache();
        MockHttpServletRequest request = jsonRequest();
        MockHttpServletRequest page = new MockHttpServletRequest("GET", "/orders");
        page.setSession(request.getSession(true));
        cache.saveRequest(page, new MockHttpServletResponse());
        PlatformAuthenticationSuccessHandler handler = new PlatformAuthenticationSuccessHandler() {
            @Override
            public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                Authentication authentication) throws IOException {
                response.sendRedirect(cache.getRequest(request, response).getRedirectUrl());
            }
        };
        MockHttpServletResponse response = new MockHttpServletResponse();

        StepScopedSuccessHandler.of(new SessionSingleAuthSuccessHandler(responseWriter, new AuthContextProperties(), null),
                ApplicationHandlers.reachable(handler)).onAuthenticationSuccess(request, response, alice);

        assertThat(response.getRedirectedUrl()).contains("/orders");
    }

    private MockHttpServletResponse signIn(State state, PlatformAuthenticationSuccessHandler handler) throws Exception {
        PlatformAuthenticationSuccessHandler application = ApplicationHandlers.reachable(handler);
        MockHttpServletResponse response = new MockHttpServletResponse();
        PlatformAuthenticationSuccessHandler shared = switch (state) {
            case SESSION -> new SessionSingleAuthSuccessHandler(responseWriter, new AuthContextProperties(), null);
            case TOKEN -> new OAuth2SingleAuthSuccessHandler(tokens(), responseWriter, new AuthContextProperties(), null);
            case MFA -> new CompletedMfa(responseWriter);
        };
        StepScopedSuccessHandler.of(shared, application).onAuthenticationSuccess(jsonRequest(), response, alice);
        return response;
    }

    private MockHttpServletResponse refuse(State state, PlatformAuthenticationFailureHandler handler,
                                           AuthenticationException reason) throws Exception {
        PlatformAuthenticationFailureHandler application = ApplicationHandlers.reachable(handler);
        MockHttpServletResponse response = new MockHttpServletResponse();
        PlatformAuthenticationFailureHandler shared = switch (state) {
            case SESSION -> new SessionSingleAuthFailureHandler(responseWriter, new AuthContextProperties(), null);
            case TOKEN -> new OAuth2SingleAuthFailureHandler(responseWriter, null);
            case MFA -> new UnifiedAuthenticationFailureHandler(responseWriter, mock(MfaStateMachineIntegrator.class),
                    mock(MfaSessionRepository.class), mock(ZeroTrustActionRepository.class), new MfaSettings(),
                    mock(IBlockedUserRecorder.class), null, null);
        };
        StepScopedFailureHandler.of(shared, application).onAuthenticationFailure(jsonRequest(), response, reason);
        return response;
    }

    private static GenericApplicationContext context() {
        AuthUrlProvider addresses = mock(AuthUrlProvider.class);
        when(addresses.getSingleFormLoginProcessing()).thenReturn("/login");
        GenericApplicationContext context = new GenericApplicationContext();
        context.registerBean(AuthUrlProvider.class, () -> addresses);
        context.refresh();
        return context;
    }

    private static TokenService tokens() {
        TokenService tokens = mock(TokenService.class);
        when(tokens.createTokenPair(any(), any(), any(), any()))
                .thenReturn(TokenPair.builder().accessToken("access-1").refreshToken("refresh-1").build());
        when(tokens.prepareTokensForTransport("access-1", "refresh-1"))
                .thenReturn(TokenTransportResult.builder().body(Map.of("accessToken", "access-1")).build());
        return tokens;
    }

    private static MockHttpServletRequest jsonRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/api/login");
        request.addHeader("Accept", "application/json");
        return request;
    }

    /** Records the call and, when told to answer, writes a body and does not send it. */
    private void called(String call, HttpServletResponse response, int status, boolean answers) throws IOException {
        calls.add(call);
        response.setHeader("X-Recorded", "yes");
        if (answers) {
            response.setStatus(status);
            response.getWriter().write(OWN_BODY);
        }
    }

    private PlatformAuthenticationSuccessHandler success(Written written, boolean answers) {
        return switch (written) {
            case SPRINGS -> new PlatformAuthenticationSuccessHandler() {
                @Override
                public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                    Authentication authentication) throws IOException {
                    called("springs", response, 202, answers);
                }
            };
            case CONTEXAS -> new PlatformAuthenticationSuccessHandler() {
                @Override
                public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                    Authentication authentication, TokenTransportResult result)
                        throws IOException {
                    called("contexas " + result.getBody(), response, 202, answers);
                }
            };
            case BOTH -> new PlatformAuthenticationSuccessHandler() {
                @Override
                public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                    Authentication authentication) throws IOException {
                    called("springs", response, 202, answers);
                }

                @Override
                public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                                    Authentication authentication, TokenTransportResult result)
                        throws IOException {
                    called("contexas", response, 202, answers);
                }
            };
            case NONE -> new PlatformAuthenticationSuccessHandler() {
            };
        };
    }

    private PlatformAuthenticationFailureHandler failure(Written written, boolean answers) {
        return switch (written) {
            case SPRINGS -> new PlatformAuthenticationFailureHandler() {
                @Override
                public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                                    AuthenticationException exception) throws IOException {
                    called("springs " + exception.getClass().getSimpleName(), response, 418, answers);
                }
            };
            case CONTEXAS -> new PlatformAuthenticationFailureHandler() {
                @Override
                public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                                    AuthenticationException exception, FactorContext factorContext,
                                                    FailureType failureType, Map<String, Object> errorDetails)
                        throws IOException {
                    called("contexas " + failureType + " " + errorDetails, response, 418, answers);
                }
            };
            case BOTH -> new PlatformAuthenticationFailureHandler() {
                @Override
                public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                                    AuthenticationException exception) throws IOException {
                    called("springs", response, 418, answers);
                }

                @Override
                public void onAuthenticationFailure(HttpServletRequest request, HttpServletResponse response,
                                                    AuthenticationException exception, FactorContext factorContext,
                                                    FailureType failureType, Map<String, Object> errorDetails)
                        throws IOException {
                    called("contexas", response, 418, answers);
                }
            };
            case NONE -> new PlatformAuthenticationFailureHandler() {
            };
        };
    }

    /** Seen through a class proxy, which declares both methods of the contract. */
    public static class ProxiedHandler implements PlatformAuthenticationSuccessHandler {

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) {
            response.setStatus(202);
        }
    }

    /** An MFA sign-in whose last step is done. */
    private static final class CompletedMfa extends AbstractMfaAuthenticationSuccessHandler {

        private CompletedMfa(AuthResponseWriter responseWriter) {
            super(tokens(), responseWriter, mock(MfaSessionRepository.class), mock(MfaStateMachineIntegrator.class),
                    tokenState(), mock(ZeroTrustEventPublisher.class), mock(ZeroTrustActionRepository.class),
                    mock(SecurityLearningService.class), context(), mock(AuthUrlProvider.class),
                    mock(MfaFlowUrlRegistry.class), mock(IBlockedUserRecorder.class), mock(BlockMfaStateStore.class),
                    mock(CentralAuditFacade.class), mock(BlockingSignalBroadcaster.class));
        }

        private static AuthContextProperties tokenState() {
            AuthContextProperties properties = new AuthContextProperties();
            properties.setStateType(StateType.OAUTH2);
            return properties;
        }

        @Override
        public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                            Authentication authentication) throws IOException {
            handleFinalAuthenticationSuccess(request, response, authentication, null);
        }

        @Override
        protected String determineTargetUrl(HttpServletRequest request, HttpServletResponse response) {
            return "/home";
        }
    }
}
