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
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The user ids legacy applications have, by every source that can name one: the user is decided on, recorded, copied and
 * stopped under that id, and a user whose id is spelled as a key of Contexa's own reaches nobody else's decision. An id that
 * breaks the rule is no identity, and its calls are never let through without a decision.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInUserIdsIntegrationTest {

    private static final List<String> SOURCES = List.of("spring", "mapper", "resolver", "attribute");
    /** The ids the application's mapper gives, by the name the user signs in with. */
    private static final Map<String, String> EMPLOYEES = new ConcurrentHashMap<>();

    /** Whether what the application's mapper asks does not answer. */
    private static volatile boolean directoryDown;

    private static LegacySignInApplication application;

    @BeforeAll
    static void start() throws Exception {
        application = LegacySignInApplication.start(EverySource.class);
        application.mode(EnforcementMode.ENFORCE);
    }

    @AfterAll
    static void stop() throws Exception {
        application.close();
    }

    static Stream<Arguments> ids() {
        Map<String, String> ids = new LinkedHashMap<>();
        ids.put("letters of another script", "\uae40\uc601\uc5c5");
        ids.put("upper and lower case", "Kim.Sales");
        ids.put("a mail address", "kim@corp.example");
        ids.put("the keys and the quoting of others", "console::kim::agent::o'br|ien%_\"<b>");
        ids.put("255 letters", "k".repeat(249));
        return SOURCES.stream().flatMap(source -> ids.entrySet().stream()
                .map(id -> Arguments.of(source, id.getKey(), id.getValue() + "-" + source.substring(0, 2) + "-77")));
    }

    @ParameterizedTest(name = "{0}, {1}")
    @MethodSource("ids")
    void theUserIsKnownByTheId(String source, String what, String id) throws Exception {
        Browser browser = signIn(source, id);
        String path = "/" + source + "/sync/" + UUID.randomUUID();

        Answer answer = browser.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("user")).isEqualTo(id);
        assertThat(answer.value("signInUser")).isEqualTo(id);
        assertThat(answer.value("userBefore")).isEqualTo(id);
        assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty())).containsExactly(id);
        String key = ZeroTrustUserKey.person(id);
        assertThat(application.actions().getCurrentAction(key)).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(settled(() -> copiesOf(id), found -> !found.isEmpty())).hasSize(1);

        application.blocked(key);
        assertThat(browser.get("/" + source + "/open/blocked").status()).as("a stored block").isEqualTo(403);
        if (!key.equals(id)) {
            assertThat(application.actions().getCurrentAction(id)).as("what the id is the key of").isNotEqualTo(ZeroTrustAction.BLOCK);
        }
        application.released(key);
        assertThat(browser.get("/" + source + "/open/released").status()).isEqualTo(200);
    }

    static Stream<Arguments> brokenIds() {
        return Stream.of(
                Arguments.of("spring", SubjectProblem.USER_ID_CONTROL_CHARACTER, "kim\u0007spring"),
                Arguments.of("spring", SubjectProblem.USER_ID_TOO_LONG, "k".repeat(256)),
                Arguments.of("mapper", SubjectProblem.USER_ID_CONTROL_CHARACTER, "kim\u0007mapper"),
                Arguments.of("mapper", SubjectProblem.USER_ID_TOO_LONG, "k".repeat(256)),
                Arguments.of("resolver", SubjectProblem.USER_ID_CONTROL_CHARACTER, "kim\u0007resolver"),
                Arguments.of("resolver", SubjectProblem.USER_ID_TOO_LONG, "k".repeat(256)),
                Arguments.of("attribute", SubjectProblem.USER_ID_CONTROL_CHARACTER, "kim\u0007attribute"),
                Arguments.of("attribute", SubjectProblem.USER_ID_TOO_LONG, "k".repeat(256)));
    }

    @ParameterizedTest(name = "{0}, {1}")
    @MethodSource("brokenIds")
    void anIdThatBreaksTheRuleIsNeverLetThroughWithoutADecision(String source, SubjectProblem problem, String id)
            throws Exception {
        Browser browser = signIn(source, id);
        for (String call : List.of("secured", "sync")) {
            String path = "/" + source + "/" + call + "/" + UUID.randomUUID();
            long reported = application.counted().problems().getOrDefault(problem, 0L);

            Answer answer = browser.get(path);

            assertThat(application.counted().problems().getOrDefault(problem, 0L)).as("the console's count").isGreaterThan(reported);
            if (id.length() > ContexaSubject.MAX_TEXT_LENGTH && source.equals("spring")) {
                // no decision on such a name can be stored, and a part of it may be another user's name
                assertThat(answer.status()).as(answer.body()).isEqualTo(403);
                assertThat(application.decidedFor(path)).isEmpty();
            } else if (source.equals("spring") || source.equals("mapper")) {
                // the application's Spring Security has a name for the user: the call is decided for that name
                assertThat(answer.status()).as(answer.body()).isEqualTo(200);
                assertThat(answer.values("problems")).contains(problem.name());
                assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty()))
                        .containsExactly(answer.value("user"));
            } else {
                assertThat(answer.status()).as(answer.body()).isEqualTo(401);
                assertThat(application.decidedFor(path)).isEmpty();
            }
        }
    }

    /**
     * While the application's mapper fails, nobody knows which user it would have named: the call is not decided for the name
     * Spring Security holds, which may have no decision or be another user's. What was stored for the user applies again as
     * soon as the mapper answers.
     */
    @Test
    void aUserTheMapperFailsOnIsNotTakenForTheNameOfTheSignIn() throws Exception {
        String id = "mapped-" + UUID.randomUUID();
        Browser browser = signIn("mapper", id);
        String name = EMPLOYEES.entrySet().stream().filter(entry -> entry.getValue().equals(id)).findFirst().orElseThrow().getKey();
        assertThat(browser.get("/mapper/sync/" + UUID.randomUUID()).value("user")).isEqualTo(id);
        application.blocked(id);
        assertThat(browser.get("/mapper/open/blocked").status()).isEqualTo(403);

        directoryDown = true;
        try {
            for (String call : List.of("secured", "sync")) {
                String path = "/mapper/" + call + "/" + UUID.randomUUID();
                Answer refused = browser.get(path);
                assertThat(refused.status()).as(refused.body()).isEqualTo(403);
                assertThat(application.decidedFor(path)).isEmpty();
            }
            Answer page = browser.get("/mapper/open/down");
            assertThat(page.status()).as("a page without a protected call is the application's own").isEqualTo(200);
            assertThat(page.value("user")).isNull();
            assertThat(page.value("signInUser")).isNull();
            assertThat(page.values("problems")).containsExactly(SubjectProblem.MAPPER_FAILED.name());

            application.mode(EnforcementMode.SHADOW);
            String path = "/mapper/secured/" + UUID.randomUUID();
            assertThat(browser.get(path).value("ran")).isEqualTo("yes");
            assertThat(application.decidedFor(path)).isEmpty();
        } finally {
            directoryDown = false;
            application.mode(EnforcementMode.ENFORCE);
        }

        assertThat(browser.get("/mapper/open/up-again").status()).as("the stored block").isEqualTo(403);
        assertThat(copiesOf(id)).hasSize(1);
        assertThat(copiesOf(name)).as("no second copy under the name of the sign-in").isEmpty();
        application.released(id);
    }

    static Stream<Arguments> longRequests() {
        return Stream.of(Arguments.of("a path", 2100), Arguments.of("a header", 161), Arguments.of("a header", 4000));
    }

    /** A caller cannot escape a BLOCK with a request whose path or header does not fit the record of the decision. */
    @ParameterizedTest(name = "{0} of {1} letters")
    @MethodSource("longRequests")
    void aBlockAppliesHoweverLongTheRequestIs(String what, int length) throws Exception {
        String id = "long-" + UUID.randomUUID();
        Browser browser = what.equals("a header") ? application.browser("X-Contexa-Test-Run-Id", "r".repeat(length))
                : application.browser();
        assertThat(browser.post("/spring/login", Map.of("username", id, "password", "pw")).status()).isEqualTo(204);
        LegacySignInPages.action = "BLOCK";
        try {
            browser.get("/spring/secured/" + (what.equals("a path") ? "a".repeat(length - "/spring/secured/".length()) : "one"));
            assertThat(settled(() -> application.actions().getCurrentAction(id), action -> action == ZeroTrustAction.BLOCK))
                    .isEqualTo(ZeroTrustAction.BLOCK);
        } finally {
            LegacySignInPages.action = "ALLOW";
        }

        assertThat(browser.get("/spring/open/next").status()).isEqualTo(403);
        assertThat(application.rows("select final_action from ctxa_ai_security_decision_observation where user_id = ?", id))
                .containsExactly("BLOCK");
        application.released(id);
    }

    private static List<String> copiesOf(String id) throws Exception {
        return application.rows("select external_subject_id from ctxa_users where bridge_managed = true"
                + " and external_subject_id in (?, ?)", id, ZeroTrustUserKey.of(id));
    }

    private static Browser signIn(String source, String id) throws Exception {
        String name = id;
        if (source.equals("mapper")) {
            name = "E-" + UUID.randomUUID();
            EMPLOYEES.put(name, id);
        }
        Browser browser = application.browser();
        Answer answer = browser.post("/" + source + "/login", Map.of("username", name, "password", "pw"));
        assertThat(answer.status()).as(answer.body()).isEqualTo(204);
        return browser;
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class EverySource extends LegacySignInPages {

        /** Jetty is on the class path of these tests too. */
        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        @Bean
        UserDetailsService staff() {
            return name -> User.withUsername(name).password("{noop}pw").authorities("ROLE_SALES").build();
        }

        @Bean
        ContexaSubjectMapper employees() {
            return user -> {
                String id = EMPLOYEES.get(user.getName());
                if (id != null && directoryDown) {
                    throw new IllegalStateException("the directory is down");
                }
                return Optional.ofNullable(id).map(known -> subject(known));
            };
        }

        @Bean
        ContexaSubjectResolver person() {
            return request -> request.sessionAttribute("resolver", String.class).map(id -> subject(id));
        }

        @Bean
        SecurityFilterChain springChain(HttpSecurity http) {
            return chain(http, "spring");
        }

        @Bean
        SecurityFilterChain mapperChain(HttpSecurity http) {
            return chain(http, "mapper");
        }

        private static SecurityFilterChain chain(HttpSecurity http, String name) {
            return http.securityMatcher("/" + name + "/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .formLogin(form -> form.loginProcessingUrl("/" + name + "/login")
                            .successHandler((request, response, user) -> response.setStatus(204))).build();
        }

        @Bean
        Filter ownSignIn() {
            return new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws ServletException, IOException {
                    String way = request.getRequestURI().split("/")[1];
                    if (request.getRequestURI().equals("/resolver/login") || request.getRequestURI().equals("/attribute/login")) {
                        request.getSession().setAttribute(way, request.getParameter("username"));
                        response.setStatus(204);
                        return;
                    }
                    if (way.equals("attribute") && request.getSession(false) != null) {
                        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE,
                                subject((String) request.getSession().getAttribute("attribute")));
                    }
                    chain.doFilter(request, response);
                }
            };
        }

        private static ContexaSubject subject(String id) {
            return ContexaSubject.of(id, null).build();
        }
    }
}
