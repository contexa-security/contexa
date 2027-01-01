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
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Source;
import io.contexa.contexacommon.security.bridge.subject.ContexaBridge;
import io.contexa.contexacommon.security.bridge.subject.ContexaRequestView;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import io.contexa.springbootstartercontexa.LegacySignInApplication.SignIn;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Way;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.aopalliance.intercept.MethodInterceptor;
import org.apache.catalina.authenticator.BasicAuthenticator;
import org.apache.catalina.realm.GenericPrincipal;
import org.apache.catalina.realm.RealmBase;
import org.apache.tomcat.util.descriptor.web.LoginConfig;
import org.apache.tomcat.util.descriptor.web.SecurityCollection;
import org.apache.tomcat.util.descriptor.web.SecurityConstraint;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.aop.Advisor;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.NameMatchMethodPointcut;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Role;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.io.IOException;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.UnaryOperator;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * An application that signs its users in without Spring Security, in every way such applications do, on a real Tomcat: one
 * resolver for what its own sign-in left, or the request attribute its own code sets. Each way is connected by the seven
 * criteria of {@link LegacySignInApplication#assertConnected}; a way that names the user after the filters (an interceptor,
 * an aspect) is connected at the protected method, as the guide says.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInWithoutSpringSecurityIntegrationTest {

    private static final UnaryOperator<String> MAIL = user -> user + "@corp.example";
    private static final List<String> CLERK = List.of("SALES_CLERK");

    private static LegacySignInApplication application;

    @BeforeAll
    static void start() throws Exception {
        application = LegacySignInApplication.start(ApplicationOfItsOwnSignIn.class);
    }

    @AfterAll
    static void stop() throws Exception {
        if (application != null) {
            application.close();
            application = null;
        }
    }

    @Test
    void loginObjectInTheSession() throws Exception {
        connected("session", user -> login(application.browser(), "session", user, "SALES_CLERK", "Seoul"), Source.RESOLVER);
    }

    @Test
    void tokenOfItsOwn() throws Exception {
        connected("token", user -> application.browser("X-Auth-Token", OwnSignIn.seal(user)), Source.RESOLVER);
    }

    @Test
    void sessionInItsDatabase() throws Exception {
        connected("dbsession", user -> {
            Browser browser = application.browser();
            assertThat(browser.get("/dbsession/login?user=" + user).status()).isEqualTo(204);
            return browser;
        }, Source.RESOLVER);
    }

    @Test
    void servletContainer() throws Exception {
        connected("container", user -> application.browser("Authorization", "Basic " + Base64.getEncoder()
                .encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8))), Source.RESOLVER);
    }

    @Test
    void singleSignOnAgentThatWrapsTheRequest() throws Exception {
        connected("agent", user -> application.browser("X-Agent-Session", user), Source.RESOLVER);
    }

    @Test
    void filterOfItsOwn() throws Exception {
        connected("ownfilter", user -> login(application.browser(), "ownfilter", user, "SALES_CLERK", "Seoul"),
                Source.REQUEST_ATTRIBUTE);
    }

    @Test
    void threadLocalOfItsOwn() throws Exception {
        connected("threadlocal", user -> application.browser("X-Login", user), Source.RESOLVER);
    }

    @Test
    void springInterceptor() throws Exception {
        connectedAtTheProtectedMethod("interceptor");
    }

    @Test
    void aspect() throws Exception {
        connectedAtTheProtectedMethod("aspect");
    }

    private static void connected(String name, SignIn signIn, Source source) throws Exception {
        application.assertConnected(new Way(name, "/" + name, signIn, source, MAIL, CLERK));
    }

    /**
     * The user is named after Contexa's filters ran: the other pages are nobody's for Contexa, and the protected method is
     * the user's (the decision, its record, the copy, and a stored BLOCK and CHALLENGE), as the guide says.
     */
    private static void connectedAtTheProtectedMethod(String way) throws Exception {
        application.mode(EnforcementMode.ENFORCE);
        String user = "kim." + way;
        Browser browser = application.browser("X-Login", user);
        Browser next = application.browser("X-Login", "lee." + way);
        LegacySignInApplication.Criteria criteria = new LegacySignInApplication.Criteria(way);

        String path = "/" + way + "/secured/" + UUID.randomUUID();
        Answer secured = browser.get(path);
        criteria.check(1, "the user at the decision", () -> {
            assertThat(secured.status()).as(secured.body()).isEqualTo(200);
            assertThat(secured.value("user")).isEqualTo(user);
            assertThat(secured.value("source")).isEqualTo(Source.REQUEST_ATTRIBUTE.name());
        });
        criteria.check(2, "the facts of the sign-in", () -> {
            assertThat(secured.value("signInUser")).isEqualTo(user);
            assertThat(secured.values("authorities")).containsAll(CLERK);
        });
        criteria.check(5, "the record of the decision",
                () -> assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty())).containsExactly(user));
        criteria.check(4, "the stored decision", () -> assertThat(settled(() -> application.actions().getCurrentAction(user),
                action -> action == ZeroTrustAction.ALLOW)).isEqualTo(ZeroTrustAction.ALLOW));
        criteria.check(3, "one copy of the user", () -> {
            List<String> copies = settled(() -> application.copiesOf(user), found -> !found.isEmpty());
            assertThat(copies).hasSize(1);
            assertThat(copies.get(0)).startsWith(MAIL.apply(user) + " | ");
        });
        application.blocked(user);
        String run = UUID.randomUUID().toString();
        Answer page = browser.get("/" + way + "/open/blocked");
        Answer stopped = browser.get("/" + way + "/secured/" + run);
        Answer stoppedAtOnce = browser.get("/" + way + "/sync/" + UUID.randomUUID());
        Answer unharmed = next.get("/" + way + "/secured/" + UUID.randomUUID());
        application.released(user);
        Answer again = browser.get("/" + way + "/secured/" + UUID.randomUUID());
        criteria.check(6, "a stored BLOCK at the protected method", () -> {
            assertThat(page.status()).as("a page before the user is named").isEqualTo(200);
            assertThat(stopped.status()).as(stopped.body()).isEqualTo(403);
            assertThat(browser.get("/" + way + "/ran/" + run).value("ran")).isEqualTo("no");
            assertThat(stoppedAtOnce.status()).as(stoppedAtOnce.body()).isEqualTo(403);
            assertThat(unharmed.status()).as(unharmed.body()).isEqualTo(200);
            assertThat(again.status()).as(again.body()).isEqualTo(200);
        });
        criteria.verify();
    }

    private static Browser login(Browser browser, String way, String user, String authority, String organization) throws Exception {
        assertThat(browser.get("/" + way + "/login?user=" + user + "&authority=" + authority + "&organization=" + organization)
                .status()).isEqualTo(204);
        return browser;
    }

    /** The ten situations for the user a resolver reads from the session. */
    @Nested
    class SessionAndResolver extends OwnSession {

        @Override
        String way() {
            return "session";
        }
    }

    /** The ten situations for the user the application's own filter names in the request attribute. */
    @Nested
    class SessionAndRequestAttribute extends OwnSession {

        @Override
        String way() {
            return "ownfilter";
        }
    }

    abstract static class OwnSession extends LegacySignInCourse {

        @Override
        LegacySignInApplication application() {
            return application;
        }

        @Override
        Browser signIn(Browser browser, String user) throws Exception {
            return login(browser, way(), user, "SALES_CLERK", "Seoul");
        }

        @Override
        Browser promoted(Browser browser, String user) throws Exception {
            return login(browser, way(), user, "AUDIT_MANAGER", "Seoul");
        }

        @Override
        Browser signOut(Browser browser) throws Exception {
            assertThat(browser.get("/" + way() + "/logout").status()).isEqualTo(204);
            return browser;
        }

        @Override
        int statusOfAVisitor() {
            return 200;
        }

        @Override
        String authorityAfterThePromotion() {
            return "AUDIT_MANAGER";
        }

        /** A {@link ContexaSubject} has an organization, and no department. */
        @Override
        String departmentAfterThePromotion() {
            return "-";
        }

        @Test
        void theFirstRequest() throws Exception {
            firstRequest();
        }

        @Test
        void theSessionGetsAnotherId() throws Exception {
            anotherSessionId();
        }

        @Test
        void theUserSignsOut() throws Exception {
            signedOut();
        }

        @Test
        void anotherUserSignsInToTheSession() throws Exception {
            anotherUser();
        }

        @Test
        void theSessionEndsWhileTheRequestIsWorkedOn() throws Exception {
            sessionEndsMeanwhile();
        }

        @Test
        void theAuthoritiesChange() throws Exception {
            promoted();
        }

        /** An organization tells its users apart: a copy in each, and one decision for the user id, as the guide says. */
        @Test
        void theUserWorksForAnotherOrganization() throws Exception {
            application.mode(EnforcementMode.ENFORCE);
            String user = "moved." + way();
            Browser browser = login(application.browser(), way(), user, "SALES_CLERK", "Seoul");
            browser.get("/" + way() + "/who");
            assertThat(settled(() -> organizationsOf(user), found -> !found.isEmpty())).containsExactly("Seoul");

            login(browser, way(), user, "AUDIT_MANAGER", "Busan");

            assertThat(browser.get("/" + way() + "/who").values("signInAuthorities")).containsExactly("AUDIT_MANAGER");
            assertThat(settled(() -> organizationsOf(user), found -> found.size() == 2)).containsExactly("Busan", "Seoul");
            application.blocked(user);
            assertThat(browser.get("/" + way() + "/open/blocked").status()).isEqualTo(403);
            application.released(user);
        }

        private List<String> organizationsOf(String user) throws Exception {
            return application.rows("select organization_id from ctxa_users where bridge_managed = true"
                    + " and external_subject_id = ? order by organization_id", user);
        }

        @Test
        void theAnswerComesLater() throws Exception {
            answeredLater();
        }

        @Test
        void aForwardAnIncludeAndAFailure() throws Exception {
            forwardedIncludedAndFailed();
        }

        @Test
        void theNextRequestAfterABlock() throws Exception {
            nextRequestAfterABlock();
        }

        @Test
        void theRequestAfterTheAdministratorsRelease() throws Exception {
            requestAfterTheRelease();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class ApplicationOfItsOwnSignIn extends LegacySignInPages implements WebMvcConfigurer {

        /** Tomcat, signing in the users of /container itself. */
        @Bean
        ServletWebServerFactory tomcat() {
            TomcatServletWebServerFactory factory = new TomcatServletWebServerFactory();
            factory.addContextCustomizers(context -> {
                SecurityCollection pages = new SecurityCollection();
                pages.setName("legacy");
                pages.addPattern("/container/*");
                SecurityConstraint constraint = new SecurityConstraint();
                constraint.addAuthRole("SALES_CLERK");
                constraint.addCollection(pages);
                context.addSecurityRole("SALES_CLERK");
                context.addConstraint(constraint);
                context.setLoginConfig(new LoginConfig("BASIC", "legacy", null, null));
                context.setRealm(new Staff());
                context.getPipeline().addValve(new BasicAuthenticator());
            });
            return factory;
        }

        @Bean
        ContexaSubjectResolver whoIsSignedIn(JdbcTemplate jdbc) {
            return request -> OwnSignIn.of(request, jdbc).map(login -> ContexaSubject
                    .of(login.user(), login.user() + "@corp.example").authorities(List.of(login.authority()))
                    .organizationId(login.organization()).build());
        }

        @Bean
        Filter ownSignIn(JdbcTemplate jdbc) {
            jdbc.execute("create table if not exists login_session (id varchar(64) primary key, user_id varchar(64))");
            return new OwnSignIn(jdbc);
        }

        @Override
        public void addInterceptors(InterceptorRegistry registry) {
            registry.addInterceptor(new HandlerInterceptor() {
                @Override
                public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
                    name(request);
                    return true;
                }
            }).addPathPatterns("/interceptor/**");
        }

        /** The application's own aspect around its controllers. */
        @Bean
        @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
        static Advisor aspectOfTheApplication() {
            NameMatchMethodPointcut pages = new NameMatchMethodPointcut();
            pages.setMappedNames("secured", "sync");
            pages.setClassFilter(type -> type == Pages.class);
            MethodInterceptor names = invocation -> {
                HttpServletRequest request = ((ServletRequestAttributes) RequestContextHolder.currentRequestAttributes())
                        .getRequest();
                if (request.getRequestURI().startsWith("/aspect/")) {
                    name(request);
                }
                return invocation.proceed();
            };
            return new DefaultPointcutAdvisor(pages, names);
        }

        private static void name(HttpServletRequest request) {
            String user = request.getHeader("X-Login");
            request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of(user, user + "@corp.example")
                    .authorities(List.of("SALES_CLERK")).build());
        }
    }

    /** The users Tomcat knows. */
    static final class Staff extends RealmBase {

        @Override
        public Principal authenticate(String user, String password) {
            return "pw".equals(password) ? new GenericPrincipal(user, List.of("SALES_CLERK")) : null;
        }

        @Override
        protected String getPassword(String user) {
            return "pw";
        }

        @Override
        protected Principal getPrincipal(String user) {
            return new GenericPrincipal(user, List.of("SALES_CLERK"));
        }
    }

    record LoginVo(String user, String authority, String organization) implements Serializable {
    }

    /** The sign-ins the application wrote itself, in one filter in front of its pages. */
    static final class OwnSignIn extends OncePerRequestFilter {

        private static final ThreadLocal<String> LOGIN = new ThreadLocal<>();
        private static final String SECRET = "legacy";
        private final JdbcTemplate jdbc;

        OwnSignIn(JdbcTemplate jdbc) {
            this.jdbc = jdbc;
        }

        static String seal(String user) {
            return user + "~" + Integer.toHexString((user + SECRET).hashCode());
        }

        /** What the application's one resolver asks for the signed-in user, in every place its sign-ins leave one. */
        static Optional<LoginVo> of(ContexaRequestView request, JdbcTemplate jdbc) {
            return request.sessionAttribute("loginVO", LoginVo.class)
                    .or(() -> request.attribute("tokenUser", String.class).map(OwnSignIn::clerk))
                    .or(() -> request.cookie("LSID").flatMap(id -> jdbc.queryForList(
                            "select user_id from login_session where id = ?", String.class, id).stream().findFirst())
                            .map(OwnSignIn::clerk))
                    .or(() -> request.userPrincipal().map(Principal::getName).map(OwnSignIn::clerk))
                    .or(() -> request.remoteUser().map(OwnSignIn::clerk))
                    .or(() -> Optional.ofNullable(LOGIN.get()).map(OwnSignIn::clerk));
        }

        private static LoginVo clerk(String user) {
            return new LoginVo(user, "SALES_CLERK", "Seoul");
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            String path = request.getRequestURI();
            String way = path.split("/").length > 1 ? path.split("/")[1] : "";
            switch (way) {
                case "session", "ownfilter" -> ownSession(way, path, request, response, chain);
                case "token" -> {
                    String token = request.getHeader("X-Auth-Token");
                    String user = token != null ? token.substring(0, token.indexOf('~')) : null;
                    if (user != null && seal(user).equals(token)) {
                        request.setAttribute("tokenUser", user);
                    }
                    chain.doFilter(request, response);
                }
                case "dbsession" -> {
                    if (!path.endsWith("/login")) {
                        chain.doFilter(request, response);
                        return;
                    }
                    String id = UUID.randomUUID().toString();
                    jdbc.update("insert into login_session (id, user_id) values (?, ?)", id, request.getParameter("user"));
                    Cookie cookie = new Cookie("LSID", id);
                    cookie.setPath("/");
                    response.addCookie(cookie);
                    response.setStatus(204);
                }
                case "agent" -> chain.doFilter(new WrappedByTheAgent(request), response);
                case "threadlocal" -> {
                    LOGIN.set(request.getHeader("X-Login"));
                    try {
                        chain.doFilter(request, response);
                    } finally {
                        LOGIN.remove();
                    }
                }
                default -> chain.doFilter(request, response);
            }
        }

        private static void ownSession(String way, String path, HttpServletRequest request, HttpServletResponse response,
                                       FilterChain chain) throws IOException, ServletException {
            String attribute = way.equals("session") ? "loginVO" : "ownLogin";
            if (path.endsWith("/login")) {
                request.getSession().setAttribute(attribute, new LoginVo(request.getParameter("user"),
                        request.getParameter("authority"), request.getParameter("organization")));
                response.setStatus(204);
                return;
            }
            LoginVo login = request.getSession(false) != null
                    && request.getSession().getAttribute(attribute) instanceof LoginVo found ? found : null;
            if (path.endsWith("/logout")) {
                if (login != null) {
                    ContexaBridge.signedOut(request, login.user());
                }
                request.getSession().invalidate();
                response.setStatus(204);
                return;
            }
            if (way.equals("ownfilter") && login != null) {
                request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of(login.user(),
                                login.user() + "@corp.example").authorities(List.of(login.authority()))
                        .organizationId(login.organization()).build());
            }
            chain.doFilter(request, response);
        }
    }

    /** As a single sign-on product's agent gives the request on. */
    static final class WrappedByTheAgent extends HttpServletRequestWrapper {

        WrappedByTheAgent(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getRemoteUser() {
            return getHeader("X-Agent-Session");
        }
    }
}
