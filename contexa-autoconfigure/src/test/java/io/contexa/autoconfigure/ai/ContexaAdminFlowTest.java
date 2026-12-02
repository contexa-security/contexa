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

import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaAdminRealm;
import io.contexa.contexaidentity.security.core.adapter.auth.ContexaSignInRealm;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.dsl.IdentityDslRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.PriorityOrdered;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * The flow of Contexa's administrators is part of every configuration of
 * flows wherever they sign in apart from the application's users, the application's own included, and is declared once.
 */
@DisplayName("Contexa's administrator flow joins a flow configuration the application declares, exactly once")
class ContexaAdminFlowTest {

    private final AnnotationConfigApplicationContext context = new AnnotationConfigApplicationContext();

    @AfterEach
    void close() {
        context.close();
    }

    @Test
    @DisplayName("FULL + HOST_OWNED: the administrator flow is added after the application's flows, whose flows and global settings stay as they are")
    void theAdministratorsFlowJoinsTheApplicationsOwnConfiguration() throws Exception {
        start("FULL", "HOST_OWNED");
        PlatformConfig application = applicationConfiguration();

        PlatformConfig joined = postProcessed(application);

        assertThat(typeNames(joined)).containsExactly("form_flow", ContexaSignInRealm.adminFlowTypeName());
        assertThat(joined.getFlows().get(0)).isSameAs(application.getFlows().get(0));
        assertThat(joined.getGlobalCustomizer()).isSameAs(application.getGlobalCustomizer());
        AuthenticationFlowConfig admin = joined.getFlows().get(1);
        assertThat(admin.getUrlPrefix()).isEqualTo(ContexaAdminRealm.URL_PREFIX);
        assertThat(admin.getOrder()).isEqualTo(ContexaAdminRealm.FLOW_ORDER);
    }

    @Test
    @DisplayName("FULL + CONTEXA_OWNED: administrators and application users are one, so nothing is added to the application's flow configuration")
    void nothingJoinsWhereTheAdministratorsAndTheUsersAreOne() throws Exception {
        start("FULL", "CONTEXA_OWNED");
        PlatformConfig application = applicationConfiguration();

        assertThat(postProcessed(application)).isSameAs(application);
    }

    @Test
    @DisplayName("A configuration that already has the administrator flow is left as it is, so the flow is never there twice")
    void aConfigurationWithTheFlowKeepsItOnce() throws Exception {
        start("SANDBOX", "HOST_OWNED");
        IdentityDslRegistry<HttpSecurity> registry = new IdentityDslRegistry<>(context);
        ContexaAdminFlow.declare(registry);
        PlatformConfig withTheFlow = registry.build();

        assertThat(postProcessed(withTheFlow)).isSameAs(withTheFlow);
    }

    @Test
    @DisplayName("The default flow configuration has the administrator flow once, as before, and the post-processor does not add it again")
    void theDefaultConfigurationHasTheFlowOnce() throws Exception {
        start("FULL", "HOST_OWNED");
        PlatformConfig defaults = new AiSecurityConfiguration(context.getEnvironment())
                .platformDslConfig(context, mock(CustomDynamicAuthorizationManager.class));

        PlatformConfig processed = postProcessed(defaults);

        assertThat(processed).isSameAs(defaults);
        assertThat(typeNames(processed)).containsExactly("mfa", ContexaSignInRealm.adminFlowTypeName());
    }

    /** Spring orders a post-processor by the type its factory method declares, before the post-processor is made. */
    @Test
    @DisplayName("The post-processor is declared among the first registered ones (PriorityOrdered), so no flow configuration is missed by a late registration")
    void thePostProcessorIsDeclaredWithTheFirstOnes() throws Exception {
        Class<?> declared = AiSecurityConfiguration.class.getMethod("contexaAdminFlowPostProcessor").getReturnType();

        assertThat(PriorityOrdered.class).isAssignableFrom(declared);
    }

    private void start(String mode, String ownership) {
        context.setEnvironment(new MockEnvironment()
                .withProperty("contexa.ai.security.mode", mode)
                .withProperty("contexa.bridge.ownership", ownership));
        context.register(ContexaAdminFlowBeans.class);
        context.refresh();
    }

    private PlatformConfig applicationConfiguration() throws Exception {
        return new IdentityDslRegistry<HttpSecurity>(context)
                .global(http -> http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated()))
                .form(form -> form.defaultSuccessUrl("/signed-in"))
                .session(Customizer.withDefaults())
                .build();
    }

    private PlatformConfig postProcessed(PlatformConfig config) {
        ContexaAdminFlow.PostProcessor postProcessor = AiSecurityConfiguration.contexaAdminFlowPostProcessor();
        postProcessor.setApplicationContext(context);
        return (PlatformConfig) postProcessor.postProcessAfterInitialization(config, "applicationPlatform");
    }

    private static List<String> typeNames(PlatformConfig config) {
        return config.getFlows().stream().map(AuthenticationFlowConfig::getTypeName).toList();
    }
}
