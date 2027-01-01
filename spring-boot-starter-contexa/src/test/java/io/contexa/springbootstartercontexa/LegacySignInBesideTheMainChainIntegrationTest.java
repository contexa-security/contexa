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
package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.annotation.EnableAISecurity;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Source;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.dsl.IdentityDslRegistry;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Way;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.web.filter.OncePerRequestFilter;
import tools.jackson.databind.JsonNode;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Mode FULL, where Contexa's main chain signs the users in: the user is the account the chain signed in, with a session and
 * with a token, and what the application still has of its own sign-in (a resolver, a request attribute) names nobody.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInBesideTheMainChainIntegrationTest {

    private static final String PASSWORD = "Legacy-Full-2027!";

    @Test
    void theSessionOfTheMainChain() throws Exception {
        try (LegacySignInApplication application = start(SessionApplication.class)) {
            connected(application, "fullsession", user -> {
                account(application, user);
                Browser browser = application.browser();
                assertThat(browser.post("/login", Map.of("username", user, "password", PASSWORD)).status()).isEqualTo(200);
                return browser;
            });
        }
    }

    @Test
    void theTokenOfTheMainChain() throws Exception {
        try (LegacySignInApplication application = start(TokenApplication.class,
                "contexa.auth.oauth2.client-secret=legacy-internal-client-secret")) {
            connected(application, "fulltoken", user -> {
                account(application, user);
                HttpResponse<String> answer = new SignInBoundarySupport.Browser(application.address()).json("/api/login",
                        Map.of("username", user, "password", PASSWORD));
                assertThat(answer.statusCode()).as(answer.body()).isEqualTo(200);
                JsonNode token = SignInBoundarySupport.JSON.readTree(answer.body()).path("accessToken");
                return application.browser("Authorization", "Bearer " + token.asText());
            });
        }
    }

    private static LegacySignInApplication start(Class<?> application, String... settings) throws Exception {
        List<String> all = new ArrayList<>(List.of("contexa.iam.seed.admin.username=admin",
                "contexa.iam.seed.admin.password=" + PASSWORD));
        all.addAll(List.of(settings));
        return LegacySignInApplication.start(application, all.toArray(new String[0]));
    }

    private static void connected(LegacySignInApplication application, String way, LegacySignInApplication.SignIn signIn)
            throws Exception {
        application.assertConnected(new Way(way, "/" + way, signIn, Source.CONTEXA_ACCOUNT, user -> user + "@corp.example",
                List.of()));
        assertThat(application.rows("select external_subject_id from ctxa_users where external_subject_id like ?",
                "intruder%")).as("nobody the application's own sign-in names").isEmpty();
        assertThat(application.rows("select user_id from ctxa_ai_security_decision_observation where user_id like ?",
                "intruder%")).isEmpty();
    }

    /** An account as an administrator makes one: with the administrator's password, and in the administrators' group. */
    private static void account(LegacySignInApplication application, String user) throws Exception {
        UserRepository users = application.bean(UserRepository.class);
        if (!application.rows("select username from ctxa_users where username = ?", user).isEmpty()) {
            return;
        }
        String password = application.rows("select password from ctxa_users where username = 'admin'").get(0);
        users.saveAndFlush(Users.builder().username(user).name(user).password(password).email(user + "@corp.example").build());
        application.rows("insert into ctxa_user_groups (user_id, group_id) select id, 1 from ctxa_users where username = ?"
                + " returning user_id::text", user);
    }

    /** What is left of the application's own sign-in, naming somebody else on every request. */
    abstract static class WithItsOldSignIn extends LegacySignInPages {

        /** Jetty is on the class path of these tests too. */
        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        @Bean
        ContexaSubjectResolver oldSession() {
            return request -> Optional.of(ContexaSubject.of("intruder.resolver", "intruder@corp.example")
                    .authorities(List.of("INTRUDER")).build());
        }

        @Bean
        Filter oldFilter() {
            return new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws ServletException, IOException {
                    request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject
                            .of("intruder.attribute", "intruder@corp.example").authorities(List.of("INTRUDER")).build());
                    chain.doFilter(request, response);
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity(mode = SecurityMode.FULL)
    static class SessionApplication extends WithItsOldSignIn {

        @Bean
        PlatformConfig platformConfig(ApplicationContext context) throws Exception {
            return new IdentityDslRegistry<HttpSecurity>(context)
                    .global(http -> http.csrf(AbstractHttpConfigurer::disable)
                            .authorizeHttpRequests(requests -> requests.anyRequest().authenticated()))
                    .form(form -> form.defaultSuccessUrl("/fullsession/who"))
                    .session(Customizer.withDefaults())
                    .build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity(mode = SecurityMode.FULL)
    static class TokenApplication extends WithItsOldSignIn {

        @Bean
        PlatformConfig platformConfig(ApplicationContext context) throws Exception {
            return new IdentityDslRegistry<HttpSecurity>(context)
                    .global(http -> http.csrf(AbstractHttpConfigurer::disable)
                            .authorizeHttpRequests(requests -> requests.anyRequest().authenticated()))
                    .rest(rest -> rest.loginProcessingUrl("/api/login"))
                    .oauth2(Customizer.withDefaults())
                    .build();
        }
    }
}
