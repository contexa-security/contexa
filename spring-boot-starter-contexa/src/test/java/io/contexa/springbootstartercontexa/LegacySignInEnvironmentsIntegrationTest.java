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
import io.contexa.contexacommon.security.bridge.sync.BridgeUserEmailProvider;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Source;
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
import org.apache.catalina.core.StandardContext;
import org.apache.catalina.startup.Tomcat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.jetty.servlet.JettyServletWebServerFactory;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.boot.web.servlet.support.SpringBootServletInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.ClassPathResource;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.session.jdbc.config.annotation.web.http.EnableJdbcHttpSession;
import org.springframework.web.SpringServletContainerInitializer;
import org.springframework.web.context.support.WebApplicationContextUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Where legacy applications run: an external Tomcat that is given a WAR, Jetty, virtual threads, a context path, two nodes
 * that share Redis and Kafka, sessions in the application's database. In each the two kinds of sign-in, Spring Security's
 * and the application's own, are connected by the seven criteria.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInEnvironmentsIntegrationTest {

    private static final int USERS = 24;
    private static final int REQUESTS_OF_A_USER = 25;

    @Test
    void jetty() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(OnJetty.class)) {
            bothSignIns(application);
        }
    }

    /** Virtual threads carry the requests where the JVM has them (-PcontexaTestJava=21); the context path is there always. */
    @Test
    void virtualThreadsAndAContextPath() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(OnTomcat.class,
                "spring.threads.virtual.enabled=true", "server.servlet.context-path=/erp")) {
            String thread = application.browser().get("/session/thread-of-the-request").body();
            assertThat(thread).isEqualTo(Runtime.version().feature() >= 21 ? "virtual=true" : "virtual=false");
            bothSignIns(application);
            manyUsersAtOnce(application);
        }
    }

    @Test
    void warInAnExternalTomcat(@TempDir Path directory) throws Exception {
        String database = LegacySignInApplication.createDatabases();
        Tomcat server = new Tomcat();
        try {
            server.setBaseDir(directory.toString());
            server.setPort(0);
            StandardContext web = (StandardContext) server.addContext("/legacy", directory.toString());
            web.setParentClassLoader(getClass().getClassLoader());
            web.addServletContainerInitializer(new SpringServletContainerInitializer(), Set.of(War.class));
            War.settings = LegacySignInApplication.settingsOf(database).toArray(new String[0]);
            server.getConnector();
            server.start();
            ConfigurableApplicationContext context = (ConfigurableApplicationContext) WebApplicationContextUtils
                    .getRequiredWebApplicationContext(web.getServletContext());
            LegacySignInApplication application = LegacySignInApplication.running(database, context,
                    "http://127.0.0.1:" + server.getConnector().getLocalPort() + "/legacy");
            bothSignIns(application);
        } finally {
            server.stop();
            server.destroy();
            LegacySignInApplication.dropDatabases(database);
        }
    }

    /** Sessions in the application's database, Contexa's state in Redis and Kafka: the user's next request goes to any node. */
    @Test
    @EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_KAFKA_PORT", matches = "[0-9]+")
    @EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_REDIS_PORT", matches = "[0-9]+")
    void twoNodesThatShareTheirSessions() throws Exception {
        String[] shared = {"contexa.infrastructure.mode=distributed",
                "spring.application.name=legacy-" + UUID.randomUUID(),
                "spring.data.redis.host=127.0.0.1", "spring.data.redis.port=" + System.getenv("CONTEXA_TEST_REDIS_PORT"),
                "spring.kafka.bootstrap-servers=127.0.0.1:" + System.getenv("CONTEXA_TEST_KAFKA_PORT")};
        try (LegacySignInApplication first = LegacySignInApplication.start(WithSharedSessions.class, shared);
             LegacySignInApplication second = first.anotherNode(WithSharedSessions.class, shared)) {
            bothSignIns(first);
            first.mode(EnforcementMode.ENFORCE);
            second.mode(EnforcementMode.ENFORCE);
            for (String way : List.of("form", "session")) {
                theOtherNodeKnowsTheUser(first, second, way);
            }
        }
    }

    private static void theOtherNodeKnowsTheUser(LegacySignInApplication first, LegacySignInApplication second, String way)
            throws Exception {
        String user = "moving." + way;
        Browser browser = signIn(first, way, user);
        Browser moved = browser.at(second.address());
        String path = "/" + way + "/secured/" + UUID.randomUUID();

        Answer answer = moved.get(path);

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("user")).isEqualTo(user);
        assertThat(answer.value("signInUser")).isEqualTo(user);
        assertThat(settled(() -> second.decidedFor(path), found -> !found.isEmpty())).containsExactly(user);
        assertThat(settled(() -> first.actions().getCurrentAction(user), action -> action == ZeroTrustAction.ALLOW))
                .as("what one node decided, read on the other").isEqualTo(ZeroTrustAction.ALLOW);
        browser.get("/" + way + "/who");
        assertThat(settled(() -> first.copiesOf(user), found -> !found.isEmpty())).as("one copy for both nodes").hasSize(1);
        second.blocked(user);
        assertThat(browser.get("/" + way + "/open/blocked").status()).as("a block the other node stored").isEqualTo(403);
        assertThat(moved.get("/" + way + "/open/blocked").status()).isEqualTo(403);
        first.released(user);
        assertThat(moved.get("/" + way + "/open/released").status()).isEqualTo(200);
    }

    static void bothSignIns(LegacySignInApplication application) throws Exception {
        application.assertConnected(new Way("form", "/form", user -> signIn(application, "form", user),
                Source.SPRING_SECURITY, user -> user + "@staff.example", List.of("ROLE_SALES")));
        application.assertConnected(new Way("session", "/session", user -> signIn(application, "session", user),
                Source.RESOLVER, user -> user + "@corp.example", List.of("SALES_CLERK")));
    }

    static Browser signIn(LegacySignInApplication application, String way, String user) throws Exception {
        Browser browser = application.browser();
        Answer answer = way.equals("form") ? browser.post("/form/login", Map.of("username", user, "password", "pw"))
                : browser.get("/session/login?user=" + user);
        assertThat(answer.status()).as(answer.body()).isEqualTo(204);
        return browser;
    }

    /** Requests of many users at once, on the same threads of the server: no user is taken for another. */
    static void manyUsersAtOnce(LegacySignInApplication application) throws Exception {
        application.mode(EnforcementMode.SHADOW);
        ExecutorService clients = Executors.newFixedThreadPool(USERS);
        try {
            List<Callable<List<String>>> work = new ArrayList<>();
            for (int number = 0; number < USERS; number++) {
                String way = number % 2 == 0 ? "form" : "session";
                String user = "crowd" + number + "." + way;
                Browser browser = signIn(application, way, user);
                work.add(() -> {
                    List<String> mixedUp = new ArrayList<>();
                    for (int request = 0; request < REQUESTS_OF_A_USER; request++) {
                        Answer answer = browser.get("/" + way + (request % 5 == 0 ? "/sync/" : "/secured/") + user + "-" + request);
                        if (answer.status() != 200 || !user.equals(answer.value("user"))
                                || !user.equals(answer.value("signInUser")) || !user.equals(answer.value("userBefore"))) {
                            mixedUp.add(user + ": " + answer.status() + " " + answer.body());
                        }
                    }
                    return mixedUp;
                });
            }
            List<String> mixedUp = new ArrayList<>();
            for (Future<List<String>> client : clients.invokeAll(work)) {
                mixedUp.addAll(client.get());
            }
            assertThat(mixedUp).isEmpty();
        } finally {
            clients.shutdownNow();
        }
        List<String> decided = settled(() -> application.rows("select distinct user_id from"
                + " ctxa_ai_security_decision_observation where request_path like ?", "%/crowd%"), found -> found.size() >= USERS);
        assertThat(decided).hasSize(USERS);
        assertThat(application.rows("select user_id || ' ' || request_path from ctxa_ai_security_decision_observation"
                + " where request_path like ? and position('/' || user_id || '-' in request_path) = 0", "%/crowd%"))
                .as("decisions recorded for another user than the request's").isEmpty();
        assertThat(application.rows("select external_subject_id from ctxa_users where external_subject_id like ?", "crowd%"))
                .hasSize(USERS).doesNotHaveDuplicates();
    }

    /** One chain of Spring Security, and a sign-in of the application's own beside it. */
    abstract static class TwoSignIns extends LegacySignInPages {

        @Bean
        UserDetailsService staff() {
            return name -> User.withUsername(name).password("{noop}pw").authorities("ROLE_SALES").build();
        }

        @Bean
        BridgeUserEmailProvider staffMail() {
            return user -> user + "@staff.example";
        }

        @Bean
        @Order(1)
        SecurityFilterChain formChain(HttpSecurity http) {
            return http.securityMatcher("/form/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .formLogin(form -> form.loginProcessingUrl("/form/login")
                            .successHandler((request, response, user) -> response.setStatus(204)))
                    .exceptionHandling(visitors -> visitors
                            .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                    .build();
        }

        @Bean
        ContexaSubjectResolver person() {
            return request -> request.sessionAttribute("person", String.class).map(user -> ContexaSubject
                    .of(user, user + "@corp.example").authorities(List.of("SALES_CLERK")).build());
        }

        @Bean
        Filter ownSignIn() {
            return new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws ServletException, IOException {
                    if (request.getRequestURI().endsWith("/session/login")) {
                        request.getSession().setAttribute("person", request.getParameter("user"));
                        response.setStatus(204);
                    } else if (request.getRequestURI().endsWith("/session/thread-of-the-request")) {
                        response.getWriter().print("virtual=" + virtual(Thread.currentThread()));
                    } else {
                        chain.doFilter(request, response);
                    }
                }
            };
        }

        /** {@code Thread.isVirtual()}, which the Java these tests are compiled for does not have. */
        private static boolean virtual(Thread thread) {
            try {
                return (boolean) Thread.class.getMethod("isVirtual").invoke(thread);
            } catch (ReflectiveOperationException olderJava) {
                return false;
            }
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class OnTomcat extends TwoSignIns {

        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class OnJetty extends TwoSignIns {

        @Bean
        ServletWebServerFactory jetty() {
            return new JettyServletWebServerFactory();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    @EnableJdbcHttpSession
    static class WithSharedSessions extends TwoSignIns {

        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        /** The table of Spring Session, in the application's own database. */
        @Bean
        static BeanPostProcessor sessionTable() {
            return new BeanPostProcessor() {
                @Override
                public Object postProcessAfterInitialization(Object bean, String name) {
                    if (bean instanceof JdbcTemplate jdbc && name.equals("jdbcTemplate") && !Boolean.TRUE.equals(
                            jdbc.queryForObject("select to_regclass('spring_session') is not null", Boolean.class))) {
                        new ResourceDatabasePopulator(
                                new ClassPathResource(
                                        "org/springframework/session/jdbc/schema-postgresql.sql"))
                                .execute(jdbc.getDataSource());
                    }
                    return bean;
                }
            };
        }
    }

    /** What an application deployed as a WAR declares. */
    @Configuration(proxyBeanMethods = false)
    public static class War extends SpringBootServletInitializer {

        static String[] settings;

        @Override
        protected SpringApplicationBuilder configure(SpringApplicationBuilder application) {
            return application.sources(OnTomcat.class).properties(settings);
        }
    }
}
