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
package io.contexa.autoconfigure.ai;

import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.resolver.AgentAccountDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.AuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.AuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.DelegationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.TokenDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserEmailProvider;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.web.BridgeResolutionFilter;
import io.contexa.contexaidentity.security.core.bootstrap.configurer.BridgeResolutionConfigurer;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class AiBridgeConfigurationTest {

    /** The message of the start report on the settings Contexa no longer reads. */
    private static final String REMOVED_SETTINGS_REPORT = "Contexa no longer reads the settings";

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(AiBridgeConfiguration.class);

    @AfterEach
    void tearDown() {
        SecurityContextHolder.clearContext();
    }

    /** The stamps of a request come from the Spring Security user only; no other channel is registered. */
    @Test
    @DisplayName("Only the Spring Security authentication and authorization stamp resolvers are registered, one each")
    void shouldRegisterBridgeBeansWhenEnabled() {
        contextRunner.run(context -> {
            assertThat(context).hasSingleBean(BridgeProperties.class);
            assertThat(context).hasSingleBean(BridgeRuntimeSupport.class);
            assertThat(context).hasSingleBean(BridgeResolutionFilter.class);
            assertThat(context.getBeanProvider(AuthenticationStampResolver.class).orderedStream().toList())
                    .singleElement().isInstanceOf(SecurityContextAuthenticationStampResolver.class);
            assertThat(context.getBeanProvider(AuthorizationStampResolver.class).orderedStream().toList())
                    .singleElement().isInstanceOf(SecurityContextAuthorizationStampResolver.class);
        });
    }

    /** The access token's delegation is read first; an approved agent's own account is asked last. */
    @Test
    @DisplayName("The delegation resolvers read the token delegation first and an approved agent's account last, with no other channel")
    void shouldRegisterTheTokenDelegationResolverFirstAndTheAgentAccountLast() {
        contextRunner.run(context -> {
            List<DelegationStampResolver> resolvers =
                    context.getBeanProvider(DelegationStampResolver.class).orderedStream().toList();

            assertThat(resolvers).hasSize(2);
            assertThat(resolvers.get(0)).isInstanceOf(TokenDelegationStampResolver.class);
            assertThat(resolvers.get(1)).isInstanceOf(AgentAccountDelegationStampResolver.class);
            assertThat(context.getBean(BridgeProperties.class).getDelegation().getToken().isEnabled()).isTrue();
        });
    }

    /**
     * An installation that still sets the old channels is told at start, once, which keys are no
     * longer read and what replaces them; the values it set are never written.
     */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("A removed bridge setting key is reported once at start at error level, with its name and its replacement, never its value")
    void aRemovedSettingIsReportedOnceByItsNameAtStart(CapturedOutput output) {
        contextRunner.withPropertyValues(
                        "contexa.bridge.authentication.session.attribute=LEGACY_LOGIN_VO_VALUE",
                        "contexa.bridge.authorization.request-attributes.attribute=AUTHZ_VALUE_7",
                        "contexa.bridge.delegation.headers.enabled=true",
                        "contexa.ai.security.auth-object.attribute=LEGACY_HINT_VALUE")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    String printed = output.toString();
                    assertThat(printed).contains(REMOVED_SETTINGS_REPORT)
                            .contains("contexa.ai.security.auth-object.attribute")
                            .doesNotContain("LEGACY_HINT_VALUE")
                            .contains("contexa.bridge.authentication.session.attribute")
                            .contains("contexa.bridge.authorization.request-attributes.attribute")
                            .contains("contexa.bridge.delegation.headers.enabled")
                            .contains("ContexaSubjectResolver")
                            .contains("ctxa.subject")
                            .contains("ERROR")
                            .doesNotContain("LEGACY_LOGIN_VO_VALUE")
                            .doesNotContain("AUTHZ_VALUE_7");
                    assertThat(printed.split(REMOVED_SETTINGS_REPORT, -1)).hasSize(2);
                });
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("Two mail address providers do not stop the start, and the log names them and says that neither is asked")
    void twoMailAddressProvidersAreReported(CapturedOutput output) {
        contextRunner.withBean("hrMail", BridgeUserEmailProvider.class, () -> userId -> userId + "@hr.example")
                .withBean("directoryMail", BridgeUserEmailProvider.class, () -> userId -> userId + "@directory.example")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(output).contains("2 beans of BridgeUserEmailProvider", "hrMail", "directoryMail");
                });
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("One mail address provider is not reported")
    void oneMailAddressProviderIsNotReported(CapturedOutput output) {
        contextRunner.withBean("hrMail", BridgeUserEmailProvider.class, () -> userId -> userId + "@hr.example")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(output).doesNotContain("beans of BridgeUserEmailProvider");
                });
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    @DisplayName("The bridge settings still read (security-context keys, token delegation, network) give no removed-setting notice")
    void theSettingsStillReadAreNotReported(CapturedOutput output) {
        contextRunner.withPropertyValues(
                        "contexa.bridge.authentication.security-context.mfa-keys[0]=mfa",
                        "contexa.bridge.authorization.security-context.role-keys[0]=roles",
                        "contexa.bridge.delegation.token.enabled=true",
                        "contexa.bridge.network.trusted-proxies[0]=10.0.0.0/24")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(output.toString()).doesNotContain(REMOVED_SETTINGS_REPORT);
                });
    }

    @Test
    @DisplayName("A removed setting given as an environment variable is found under the same key name")
    void aRemovedSettingGivenAsAnEnvironmentVariableIsFound() {
        StandardEnvironment environment = new StandardEnvironment();
        environment.getPropertySources().replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                        Map.of("CONTEXA_BRIDGE_AUTHENTICATION_HEADERS_ENABLED", "true",
                                "CONTEXA_BRIDGE_DELEGATION_TOKEN_ENABLED", "true")));

        assertThat(AiBridgeConfiguration.removedBridgeSettings(environment))
                .containsExactly("contexa.bridge.authentication.headers.enabled");
    }

    @Test
    @DisplayName("The bridge filter is registered and the bridge stays disabled when contexa.bridge.enabled is false")
    void shouldRegisterBridgeFilterButKeepDisabledPropertyWhenDisabledPropertyIsSet() {
        contextRunner.withPropertyValues("contexa.bridge.enabled=false")
                .run(context -> {
                    assertThat(context).hasSingleBean(BridgeResolutionFilter.class);
                    assertThat(context.getBean(BridgeProperties.class).isEnabled()).isFalse();
                });
    }

    @Test
    @DisplayName("The bridge resolution configurer is registered when the application provides its own PlatformConfig")
    void shouldRegisterBridgeResolutionConfigurerWhenUserProvidesPlatformConfig() {
        new ApplicationContextRunner()
                .withUserConfiguration(AiSecurityConfiguration.class, ContexaAdminFlowBeans.class)
                .withBean(PlatformConfig.class, () -> PlatformConfig.builder().build())
                .run(context -> {
                    assertThat(context).hasSingleBean(BridgeResolutionFilter.class);
                    assertThat(context).hasSingleBean(BridgeResolutionConfigurer.class);
                    assertThat(context).hasSingleBean(PlatformConfig.class);
                });
    }

    @Test
    @DisplayName("The bridge filter resolves with the BridgeRuntimeSupport the application provides")
    void shouldUseProvidedBridgeRuntimeSupportForFilterResolution() {
        CountingBridgeRuntimeSupport runtimeSupport = new CountingBridgeRuntimeSupport();

        contextRunner.withBean(BridgeRuntimeSupport.class, () -> runtimeSupport)
                .run(context -> {
                    SecurityContextHolder.getContext().setAuthentication(
                            UsernamePasswordAuthenticationToken.authenticated("host-user", "n/a", List.of()));
                    BridgeResolutionFilter filter = context.getBean(BridgeResolutionFilter.class);
                    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/reports/export");

                    filter.doFilter(request, new MockHttpServletResponse(), new MockFilterChain());

                    assertThat(runtimeSupport.synchronizeUserCalls()).isEqualTo(1);
                });
    }

    @Test
    @DisplayName("The bridge network trusted proxies reach the request context collector")
    void shouldApplyBridgeNetworkTrustedProxyConfigToRequestContextCollector() {
        contextRunner.withPropertyValues("contexa.bridge.network.trusted-proxies[0]=10.0.0.0/24")
                .run(context -> {
                    RequestContextCollector collector = context.getBean(RequestContextCollector.class);
                    MockHttpServletRequest request = new MockHttpServletRequest("GET", "/reports/export");
                    request.setRemoteAddr("10.0.0.10");
                    request.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.10");

                    RequestContextSnapshot snapshot = collector.collect(request);

                    assertThat(snapshot.clientIp()).isEqualTo("203.0.113.10");
                });
    }

    private static class CountingBridgeRuntimeSupport extends BridgeRuntimeSupport {
        private final AtomicInteger synchronizeUserCalls = new AtomicInteger();

        CountingBridgeRuntimeSupport() {
            super(new BridgeProperties(), null);
        }

        @Override
        public BridgeUserMirrorSyncResult synchronizeUser(
                Authentication authentication,
                AuthenticationStamp authenticationStamp,
                AuthorizationStamp authorizationStamp,
                RequestContextSnapshot requestContext,
                boolean waitForTheDatabase) {
            synchronizeUserCalls.incrementAndGet();
            return super.synchronizeUser(authentication, authenticationStamp, authorizationStamp, requestContext,
                    waitForTheDatabase);
        }

        int synchronizeUserCalls() {
            return synchronizeUserCalls.get();
        }
    }
}
