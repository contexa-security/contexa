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
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Outcome;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Source;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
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
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * An application whose Spring Security signs in a technical account (a gateway's, one for all users) while the person is
 * known to its own code: every order of the sources an operator can set ({@code contexa.bridge.identity-sources}), and two
 * sources that name different users. The person is the one the first source that knows one names, with that source's facts.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInOfTwoSourcesIntegrationTest {

    private static final String SOURCES = "contexa.bridge.identity-sources=";
    private static final String TECHNICAL = "erp-service";
    private static final List<String> TECHNICAL_AUTHORITIES = List.of("ROLE_SYSTEM", "ERP_FULL_ACCESS");
    private static final String GATEWAY = "Basic " + Base64.getEncoder()
            .encodeToString((TECHNICAL + ":pw").getBytes(StandardCharsets.UTF_8));
    private static final String CONSOLE_PASSWORD = "Console-Two-Sources-2027!";

    /** The guide's default order: Spring Security's user is the user, and a request attribute that names another is said. */
    @Test
    void theTechnicalAccountIsTheUserUnlessTheOrderSaysOtherwise() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(BehindATechnicalAccount.class)) {
            application.mode(EnforcementMode.ENFORCE);
            Browser browser = person(application, "attribute", "kim.default");
            IdentityDiagnostics.Snapshot before = application.counted();
            String path = "/attribute/sync/" + UUID.randomUUID();

            Answer answer = browser.get(path);

            assertThat(answer.status()).as(answer.body()).isEqualTo(200);
            assertThat(answer.value("user")).isEqualTo(TECHNICAL);
            assertThat(answer.value("source")).isEqualTo(Source.SPRING_SECURITY.name());
            assertThat(answer.values("signInAuthorities")).containsAll(TECHNICAL_AUTHORITIES);
            assertThat(answer.values("problems")).contains("SOURCES_DISAGREE");
            assertThat(disagreements(application.counted()) - disagreements(before)).isPositive();
            assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty())).containsExactly(TECHNICAL);
        }
    }

    @Test
    void theResolverComesFirst() throws Exception {
        try (FakeSmtpServer mail = new FakeSmtpServer();
             LegacySignInApplication application = LegacySignInApplication.start(BehindATechnicalAccount.class,
                     SOURCES + "resolver,spring-security,request-attribute",
                     "contexa.iam.seed.admin.username=admin", "contexa.iam.seed.admin.password=" + CONSOLE_PASSWORD,
                     "contexa.iam.seed.admin.email=admin@legacy.test",
                     "spring.mail.host=127.0.0.1", "spring.mail.port=" + mail.port())) {
            connected(application, "session", Source.RESOLVER);
            nothingOfTheTechnicalAccount(application, "session");
            twoSourcesNameDifferentUsers(application);
            everyLoginIsAContextOfItsOwn(application, "session");
            everyLoginIsAContextOfItsOwn(application, "certificate");
            theConsolesRequestsAreTheAdministrators(application, mail);
        }
    }

    @Test
    void theRequestAttributeComesFirst() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(BehindATechnicalAccount.class,
                SOURCES + "request-attribute,spring-security,resolver")) {
            connected(application, "attribute", Source.REQUEST_ATTRIBUTE);
            nothingOfTheTechnicalAccount(application, "attribute");
            everyLoginIsAContextOfItsOwn(application, "attribute");
        }
    }

    @Test
    void onlyTheResolverIsAsked() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(BehindATechnicalAccount.class,
                SOURCES + "resolver")) {
            connected(application, "session", Source.RESOLVER);
            nothingOfTheTechnicalAccount(application, "session");

            Browser nobody = application.browser("Authorization", GATEWAY);
            String path = "/session/sync/" + UUID.randomUUID();
            Answer answer = nobody.get(path);
            assertThat(answer.status()).as(answer.body()).isEqualTo(200);
            assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty()))
                    .as("a user the resolver does not know keeps the name the application's Spring Security has")
                    .containsExactly("erp-service");
        }
    }

    private static void connected(LegacySignInApplication application, String way, Source source) throws Exception {
        application.assertConnected(new Way(way, "/" + way, user -> person(application, way, user), source,
                user -> user + "@corp.example", List.of("SALES_CLERK")));
    }

    private static Browser person(LegacySignInApplication application, String way, String user) throws Exception {
        Browser browser = application.browser("Authorization", GATEWAY);
        assertThat(browser.get("/" + way + "/login?user=" + user).status()).isEqualTo(204);
        return browser;
    }

    /** What the technical account may do is not what the person may do, and it is nobody to keep a copy of. */
    private static void nothingOfTheTechnicalAccount(LegacySignInApplication application, String way) throws Exception {
        Answer who = person(application, way, "kim." + way).get("/" + way + "/who");
        assertThat(who.values("signInAuthorities")).containsExactly("SALES_CLERK");
        assertThat(who.values("authorities")).containsExactly("SALES_CLERK");
        assertThat(who.values("granted")).containsAll(TECHNICAL_AUTHORITIES);
        assertThat(application.copiesOf(TECHNICAL)).isEmpty();
        assertThat(application.rows("select user_id from ctxa_ai_security_decision_observation where user_id = ?", TECHNICAL))
                .isEmpty();
    }

    /**
     * The application keeps no session and names the login of the person in {@code sessionKey}: two logins of one person
     * from one browser are two contexts, one login is one context, and what is decided in it is applied in it.
     */
    private static void everyLoginIsAContextOfItsOwn(LegacySignInApplication application, String way) throws Exception {
        application.mode(EnforcementMode.ENFORCE);
        String user = "kim.logins." + way;
        Browser first = login(application, way, user, "login-1");
        Browser second = login(application, way, user, "login-2");

        String one = contextOf(application, first, way);
        assertThat(contextOf(application, second, way)).as("%s: another login of the same person", way).isNotEqualTo(one);
        assertThat(contextOf(application, first, way)).as("%s: the same login again", way).isEqualTo(one);

        // An allowed context keeps its decision for the calls after it: the next login is decided anew.
        Browser third = login(application, way, user, "login-3");
        LegacySignInPages.action = "BLOCK";
        try {
            third.get("/" + way + "/secured/" + UUID.randomUUID());
            assertThat(settled(() -> application.actions().getCurrentAction(user), action -> action == ZeroTrustAction.BLOCK))
                    .isEqualTo(ZeroTrustAction.BLOCK);
        } finally {
            LegacySignInPages.action = "ALLOW";
        }
        assertThat(third.get("/" + way + "/open/blocked").status()).as("%s: after the BLOCK", way).isEqualTo(403);
        application.released(user);
        assertThat(third.get("/" + way + "/open/released").status()).as("%s: after the release", way).isEqualTo(200);
    }

    private static Browser login(LegacySignInApplication application, String way, String user, String login) {
        return way.equals("certificate")
                ? application.browser("X-Test-Certificate-Of", TECHNICAL, "X-Person", user, "X-Login", login)
                : application.browser("Authorization", GATEWAY, "X-Person", user, "X-Login", login);
    }

    private static String contextOf(LegacySignInApplication application, Browser browser, String way) throws Exception {
        String path = "/" + way + "/sync/" + UUID.randomUUID();
        Answer answer = browser.get(path);
        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        List<String> contexts = settled(() -> application.rows(
                "select context_binding_hash from ctxa_ai_security_decision_observation where request_path = ?", path),
                found -> !found.isEmpty());
        assertThat(contexts).hasSize(1);
        return contexts.get(0);
    }

    private static void twoSourcesNameDifferentUsers(LegacySignInApplication application) throws Exception {
        application.mode(EnforcementMode.ENFORCE);
        Browser browser = person(application, "both", "kim.both");
        IdentityDiagnostics.Snapshot before = application.counted();
        String path = "/both/sync/" + UUID.randomUUID();

        Answer answer = browser.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("user")).isEqualTo("kim.both");
        assertThat(answer.value("signInUser")).isEqualTo("kim.both");
        assertThat(answer.values("problems")).contains("SOURCES_DISAGREE");
        assertThat(disagreements(application.counted()) - disagreements(before)).isPositive();
        assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty())).containsExactly("kim.both");
        application.blocked("other.both");
        assertThat(browser.get("/both/open/other-is-blocked").status()).isEqualTo(200);
        application.released("other.both");
        application.blocked("kim.both");
        assertThat(browser.get("/both/open/blocked").status()).isEqualTo(403);
        application.released("kim.both");
    }

    /** The administrator's browser has the person's session of the application too: neither is taken for the other. */
    private static void theConsolesRequestsAreTheAdministrators(LegacySignInApplication application, FakeSmtpServer mail)
            throws Exception {
        SignInBoundarySupport.Browser browser = new SignInBoundarySupport.Browser(application.address());
        assertThat(browser.get("/session/login?user=kim.console", "application/json").statusCode()).isEqualTo(204);
        browser.page("/contexa/admin/login");
        browser.form("/contexa/admin/mfa/login", Map.of("username", "admin", "password", CONSOLE_PASSWORD));
        browser.page("/contexa/admin/mfa/select-factor");
        browser.json("/contexa/admin/mfa/select-factor", Map.of("factorType", "MFA_OTT", "username", "admin"));
        browser.form("/contexa/admin/mfa/ott/generate-code", Map.of("username", "admin"));
        browser.page("/contexa/admin/mfa/challenge/ott");
        HttpResponse<String> signedIn = browser.form("/contexa/admin/login/mfa-ott",
                Map.of("username", "admin", "token", SignInBoundarySupport.mailedCode(mail)));
        assertThat(signedIn.statusCode()).as(signedIn.body()).isEqualTo(200);
        application.blocked("kim.console");
        IdentityDiagnostics.Snapshot before = application.counted();

        HttpResponse<String> status = browser.get("/contexa/admin/zero-trust/bridge", "text/html");

        IdentityDiagnostics.Snapshot after = application.counted();
        application.released("kim.console");
        assertThat(status.statusCode()).as("the console with the application's user blocked").isEqualTo(200);
        assertThat(after.sources().get(Source.CONTEXA_ACCOUNT) - before.sources().get(Source.CONTEXA_ACCOUNT)).isPositive();
        assertThat(after.sources().get(Source.RESOLVER)).isEqualTo(before.sources().get(Source.RESOLVER));
        assertThat(after.outcomes().get(Outcome.RESOLVED)).isGreaterThan(before.outcomes().get(Outcome.RESOLVED));
        assertThat(application.copiesOf("admin")).isEmpty();
    }

    private static long disagreements(IdentityDiagnostics.Snapshot counted) {
        return counted.problems().entrySet().stream().filter(problem -> problem.getKey().name().equals("SOURCES_DISAGREE"))
                .mapToLong(Map.Entry::getValue).sum();
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class BehindATechnicalAccount extends LegacySignInPages {

        /** Jetty is on the class path of these tests too. */
        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        @Bean
        UserDetailsService gateway() {
            return new InMemoryUserDetailsManager(User.withUsername(TECHNICAL).password("{noop}pw")
                    .authorities(TECHNICAL_AUTHORITIES.toArray(new String[0])).build());
        }

        @Bean
        SecurityFilterChain applicationChain(HttpSecurity http) {
            return http.securityMatcher("/session/**", "/attribute/**", "/both/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.requestMatchers("/*/login").permitAll()
                            .anyRequest().authenticated())
                    .httpBasic(Customizer.withDefaults()).build();
        }

        /** The technical account signs in again with its certificate on every request. */
        @Bean
        SecurityFilterChain certificateChain(HttpSecurity http) {
            return http.securityMatcher("/certificate/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .addFilterBefore(new LegacySignInOfSpringSecurityIntegrationTest.CertificateOfTheConnection(),
                            SecurityContextHolderFilter.class)
                    .x509(Customizer.withDefaults()).build();
        }

        @Bean
        ContexaSubjectResolver person() {
            return request -> request.sessionAttribute("person", String.class).or(() -> request.header("X-Person"))
                    .map(user -> subject(user, request.header("X-Login").orElse(null)));
        }

        @Bean
        Filter ownSignIn() {
            return new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws ServletException, IOException {
                    String path = request.getRequestURI();
                    if (path.endsWith("/login") && request.getParameter("user") != null) {
                        request.getSession().setAttribute(path.startsWith("/attribute/") ? "named" : "person",
                                request.getParameter("user"));
                        response.setStatus(204);
                        return;
                    }
                    Object named = request.getSession(false) != null ? request.getSession().getAttribute("named") : null;
                    if (path.startsWith("/attribute/") && named == null) {
                        named = request.getHeader("X-Person");
                    }
                    if (path.startsWith("/both/")) {
                        named = "other.both";
                    }
                    if (named != null) {
                        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE,
                                subject(named.toString(), request.getHeader("X-Login")));
                    }
                    chain.doFilter(request, response);
                }
            };
        }

        private static ContexaSubject subject(String user, String login) {
            return ContexaSubject.of(user, user + "@corp.example").authorities(List.of("SALES_CLERK")).sessionKey(login)
                    .build();
        }
    }
}
