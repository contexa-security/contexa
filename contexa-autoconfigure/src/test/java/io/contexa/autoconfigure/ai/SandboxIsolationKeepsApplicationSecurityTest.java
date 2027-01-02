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

import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.AbstractBeanDefinition;
import org.springframework.beans.factory.support.BeanDefinitionRegistryPostProcessor;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.web.OAuth2ResourceServerWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.assertj.AssertableWebApplicationContext;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.RequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.config.Customizer.withDefaults;

/**
 * Spring Boot's own auto-configurations next to Contexa's, in the order Spring Boot sorts them: whatever secured the
 * application before Contexa came still secures it. A sign-in configured by settings alone was replaced by the isolation
 * chain, which let every request through, and a library whose class name sorts after Contexa's failed the start.
 */
@DisplayName("With SANDBOX an application keeps the security its settings or its libraries give it")
class SandboxIsolationKeepsApplicationSecurityTest {

    private static final String RESOURCE_SERVER = "spring.security.oauth2.resourceserver.";
    private static final String CLIENT = "spring.security.oauth2.client.";

    private final WebApplicationContextRunner application = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SandboxIsolationAutoConfiguration.class, WebMvcAutoConfiguration.class,
                    SecurityAutoConfiguration.class, UserDetailsServiceAutoConfiguration.class,
                    ServletWebSecurityAutoConfiguration.class, OAuth2ResourceServerAutoConfiguration.class,
                    OAuth2ResourceServerWebSecurityAutoConfiguration.class, OAuth2ClientAutoConfiguration.class,
                    OAuth2ClientWebSecurityAutoConfiguration.class))
            .withPropertyValues("contexa.ai.security.mode=SANDBOX");

    /** The status of a request without a sign-in: 200 when no filter of Spring Security stopped it. */
    private static int statusWithoutASignIn(AssertableWebApplicationContext context) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setServletPath("/orders");
        MockHttpServletResponse response = new MockHttpServletResponse();
        context.getBean("springSecurityFilterChain", FilterChainProxy.class).doFilter(request, response, new MockFilterChain());
        return response.getStatus();
    }

    @Test
    @DisplayName("JWT checks switched on by settings alone still refuse a request without a token")
    void jwtBySettingsAlone() {
        application.withPropertyValues(RESOURCE_SERVER + "jwt.jwk-set-uri=http://127.0.0.1:1/keys").run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
            assertThat(statusWithoutASignIn(context)).isEqualTo(401);
        });
    }

    @Test
    @DisplayName("Opaque token checks switched on by settings alone still refuse a request without a token")
    void opaqueTokenBySettingsAlone() {
        application.withPropertyValues(RESOURCE_SERVER + "opaquetoken.introspection-uri=http://127.0.0.1:1/introspect",
                RESOURCE_SERVER + "opaquetoken.client-id=shop", RESOURCE_SERVER + "opaquetoken.client-secret=secret")
                .run(context -> {
                    assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
                    assertThat(statusWithoutASignIn(context)).isEqualTo(401);
                });
    }

    @Test
    @DisplayName("An OAuth2 sign-in switched on by settings alone still sends a visitor to the sign-in")
    void oauth2SignInBySettingsAlone() {
        application.withPropertyValues(CLIENT + "registration.company.client-id=shop",
                CLIENT + "registration.company.client-secret=secret",
                CLIENT + "registration.company.authorization-grant-type=authorization_code",
                CLIENT + "registration.company.redirect-uri={baseUrl}/login/oauth2/code/{registrationId}",
                CLIENT + "provider.company.authorization-uri=http://127.0.0.1:1/authorize",
                CLIENT + "provider.company.token-uri=http://127.0.0.1:1/token").run(context -> {
                    assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
                    assertThat(statusWithoutASignIn(context)).isEqualTo(302);
                });
    }

    @Test
    @DisplayName("A chain of a library read after Contexa's auto-configuration starts and keeps its rules")
    void aLibraryReadAfterContexa() {
        application.withConfiguration(AutoConfigurations.of(ZCompanySecurityAutoConfiguration.class)).run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
            assertThat(statusWithoutASignIn(context)).isEqualTo(401);
        });
    }

    @Test
    @DisplayName("Users of a library read after Contexa's auto-configuration keep Spring Boot's default chain")
    void aLibrarysUsersReadAfterContexa() {
        application.withConfiguration(AutoConfigurations.of(ZCompanyUsersAutoConfiguration.class)).run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
            assertThat(statusWithoutASignIn(context)).isIn(302, 401);
        });
    }

    @Test
    @DisplayName("A chain registered by a bean definition registrar without an order keeps its rules")
    void aChainRegisteredLate() {
        application.withUserConfiguration(LateRegistrar.class).run(context -> {
            assertThat(context).hasNotFailed().doesNotHaveBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
            assertThat(context).hasBean("companyLateChain");
            assertThat(statusWithoutASignIn(context)).isIn(302, 401);
        });
    }

    @Test
    @DisplayName("Without any of them the isolation chain alone stands and lets the request through")
    void withoutSecurityOfItsOwn() {
        application.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBeanNamesForType(SecurityFilterChain.class))
                    .containsExactly(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN);
            assertThat(statusWithoutASignIn(context)).isEqualTo(200);
        });
    }

    /** A company's shared starter, in the order Spring Boot asks for and no word about Contexa's. */
    @AutoConfiguration(before = ServletWebSecurityAutoConfiguration.class)
    static class ZCompanySecurityAutoConfiguration {

        @Bean
        SecurityFilterChain companyChain(HttpSecurity http) throws Exception {
            return http.authorizeHttpRequests(requests -> requests.anyRequest().authenticated()).httpBasic(withDefaults()).build();
        }
    }

    /** Registers the chain once every configuration class has been read, as a framework that scans for its own rules does. */
    @Configuration(proxyBeanMethods = false)
    static class LateRegistrar {

        @Bean
        static BeanDefinitionRegistryPostProcessor companyRegistrar() {
            return registry -> {
                RootBeanDefinition chain = new RootBeanDefinition(SecurityFilterChain.class,
                        () -> new DefaultSecurityFilterChain(new CompanyPaths()));
                chain.setAttribute(AbstractBeanDefinition.ORDER_ATTRIBUTE, 1);
                registry.registerBeanDefinition("companyLateChain", chain);
            };
        }
    }

    /** The company's own paths. */
    static final class CompanyPaths implements RequestMatcher {

        @Override
        public boolean matches(HttpServletRequest request) {
            return request.getRequestURI().startsWith("/company/");
        }
    }

    @AutoConfiguration(before = UserDetailsServiceAutoConfiguration.class)
    static class ZCompanyUsersAutoConfiguration {

        @Bean
        UserDetailsService companyUsers() {
            return new InMemoryUserDetailsManager(User.withUsername("emp1").password("{noop}1111").roles("USER").build());
        }
    }
}
