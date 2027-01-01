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

import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import io.contexa.contexacommon.annotation.EnableAISecurity;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Outcome;
import io.contexa.contexacommon.security.bridge.ContexaIdentity.Source;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectResolver;
import io.contexa.contexacommon.security.bridge.subject.SubjectProblem;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserEmailProvider;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import io.contexa.springbootstartercontexa.LegacySignInApplication.SignIn;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Way;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apereo.cas.client.authentication.AttributePrincipalImpl;
import org.apereo.cas.client.validation.AssertionImpl;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mockito;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.cas.ServiceProperties;
import org.springframework.security.cas.authentication.CasAuthenticationProvider;
import org.springframework.security.cas.web.CasAuthenticationFilter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.ldap.LdapBindAuthenticationManagerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsByNameServiceWrapper;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.ldap.DefaultSpringSecurityContextSource;
import org.springframework.security.ldap.userdetails.DefaultLdapAuthoritiesPopulator;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.saml2.provider.service.authentication.DefaultSaml2AuthenticatedPrincipal;
import org.springframework.security.saml2.provider.service.authentication.Saml2AssertionAuthentication;
import org.springframework.security.saml2.provider.service.authentication.Saml2ResponseAssertion;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationProvider;
import org.springframework.security.web.authentication.preauth.PreAuthenticatedAuthenticationToken;
import org.springframework.security.web.authentication.preauth.RequestHeaderAuthenticationFilter;
import org.springframework.security.web.authentication.switchuser.SwitchUserFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.security.auth.x500.X500Principal;
import java.io.IOException;
import java.io.Serializable;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;
import java.util.function.UnaryOperator;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every way Spring Security signs a user in, and the changes applications make to them, in one application with a chain
 * for each on a real Tomcat: each way is connected by the seven criteria of {@link LegacySignInApplication#assertConnected}.
 * The ways whose outside party is a product (a SAML identity provider, a CAS server) begin at the object Spring Security
 * keeps after that party said yes.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInOfSpringSecurityIntegrationTest {

    private static final UnaryOperator<String> STAFF_TABLE = user -> user + "@staff.example";
    private static final UnaryOperator<String> TOKEN_OR_SUBJECT = user -> user + "@corp.example";
    private static final List<String> SALES = List.of("ROLE_SALES");
    private static final List<String> SCOPE = List.of("SCOPE_sales.read");

    private static LegacySignInIdentityProvider provider;
    private static InMemoryDirectoryServer directory;
    private static LegacySignInApplication application;

    @BeforeAll
    static void start() throws Exception {
        provider = new LegacySignInIdentityProvider();
        directory = directory();
        application = LegacySignInApplication.start(EveryWayOfSpringSecurity.class);
    }

    @AfterAll
    static void stop() throws Exception {
        if (application != null) {
            application.close();
            application = null;
        }
        if (directory != null) {
            directory.shutDown(true);
        }
        if (provider != null) {
            provider.close();
        }
    }

    private static InMemoryDirectoryServer directory() throws Exception {
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig("dc=corp,dc=example");
        config.setSchema(null);
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("legacy", InetAddress.getLoopbackAddress(), 0, null));
        InMemoryDirectoryServer directory = new InMemoryDirectoryServer(config);
        directory.add("dn: dc=corp,dc=example", "objectClass: domain", "dc: corp");
        directory.add("dn: ou=people,dc=corp,dc=example", "objectClass: organizationalUnit", "ou: people");
        directory.add("dn: ou=groups,dc=corp,dc=example", "objectClass: organizationalUnit", "ou: groups");
        directory.add("dn: cn=sales,ou=groups,dc=corp,dc=example", "objectClass: groupOfNames", "cn: sales");
        directory.startListening();
        return directory;
    }

    @Test
    void form() throws Exception {
        connected("form", form("/form"), Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void basic() throws Exception {
        connected("basic", user -> application.browser("Authorization", "Basic " + Base64.getEncoder()
                .encodeToString((user + ":pw").getBytes(StandardCharsets.UTF_8))), Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    /** The browser was closed: only the cookie that remembers the user is left, and no session. */
    @Test
    void remembered() throws Exception {
        connected("remembered", user -> {
            Browser browser = application.browser();
            assertSignedIn(browser.post("/remembered/login", Map.of("username", user, "password", "pw", "remember-me", "on")));
            Browser reopened = browser.reopened("remember-me");
            assertThat(reopened.cookie("remember-me")).isNotNull();
            assertThat(reopened.cookie("JSESSIONID")).isNull();
            return reopened;
        }, Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void headerOfTheSingleSignOnAgent() throws Exception {
        connected("header", user -> application.browser("SM_USER", user), Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void clientCertificate() throws Exception {
        connected("x509", user -> application.browser("X-Test-Certificate-Of", user), Source.SPRING_SECURITY, STAFF_TABLE,
                SALES);
    }

    /** A certificate signs the user in again on every request: the copy is not written for that alone. */
    @Test
    void theCopyOfAClientCertificatesUserIsWrittenOnce() throws Exception {
        String user = "watch.x509";
        Browser browser = application.browser("X-Test-Certificate-Of", user);
        List<String> versions = new ArrayList<>();
        for (int request = 0; request < 4; request++) {
            assertThat(browser.get("/x509/open/" + request).value("user")).isEqualTo(user);
            versions.addAll(settled(() -> application.rows("select xmin::text from ctxa_users where external_subject_id = ?"
                    + " and last_login_at is not null", user), found -> !found.isEmpty()));
        }

        assertThat(versions).hasSize(4).as("the version of the row after each request").containsOnly(versions.get(0));
    }

    @Test
    void ldap() throws Exception {
        connected("ldap", user -> {
            directory.add("dn: uid=" + user + ",ou=people,dc=corp,dc=example", "objectClass: inetOrgPerson", "uid: " + user,
                    "cn: " + user, "sn: " + user, "userPassword: pw");
            directory.modify("dn: cn=sales,ou=groups,dc=corp,dc=example", "changetype: modify", "add: member",
                    "member: uid=" + user + ",ou=people,dc=corp,dc=example");
            return form("/ldap").as(user);
        }, Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void cas() throws Exception {
        connected("cas", user -> {
            Browser browser = application.browser();
            assertSignedIn(browser.get("/cas/login/cas?ticket=ST-" + user));
            return browser;
        }, Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void saml() throws Exception {
        connected("saml", handed("/saml"), Source.SPRING_SECURITY, TOKEN_OR_SUBJECT, SALES);
    }

    @Test
    void oauth2() throws Exception {
        connected("oauth2", authorizationServer("/oauth2", "corp"), Source.SPRING_SECURITY, TOKEN_OR_SUBJECT, SCOPE);
    }

    @Test
    void openIdConnect() throws Exception {
        connected("oidc", authorizationServer("/oidc", "sso"), Source.SPRING_SECURITY, TOKEN_OR_SUBJECT, SCOPE);
    }

    @Test
    void signedToken() throws Exception {
        connected("jwt", user -> application.browser("Authorization", "Bearer " + provider.token(user, "orders", null)),
                Source.SPRING_SECURITY, TOKEN_OR_SUBJECT, SCOPE);
    }

    @Test
    void opaqueToken() throws Exception {
        connected("opaque", user -> application.browser("Authorization", "Bearer " + user), Source.SPRING_SECURITY,
                TOKEN_OR_SUBJECT, SCOPE);
    }

    @Test
    void passkey() throws Exception {
        connected("passkey", handed("/passkey"), Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    /** The help desk works as the user: the request's user is the one switched to. */
    @Test
    void switchedTo() throws Exception {
        connected("switched", user -> {
            Browser browser = form("/switched").as("helpdesk");
            assertSignedIn(browser.post("/switched/to", Map.of("username", user)));
            return browser;
        }, Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    void userAsText() throws Exception {
        connected("text", handed("/text"), Source.SPRING_SECURITY, STAFF_TABLE, SALES);
    }

    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void ownPrincipalWithAMapper(CapturedOutput output) throws Exception {
        connected("mapped", handed("/mapped"), Source.SPRING_SECURITY, TOKEN_OR_SUBJECT, SALES);
        assertThat(output.getAll()).as("the user is connected, and the application is not told to declare its mapper")
                .doesNotContain("The signed-in principal of type " + Employee.class.getName());
    }

    @Test
    void ownPrincipalWithAResolver() throws Exception {
        connected("ownresolver", handed("/ownresolver"), Source.RESOLVER, TOKEN_OR_SUBJECT, List.of("SALES_CLERK"));
    }

    @Test
    void ownPrincipalWithTheRequestAttribute() throws Exception {
        connected("ownattribute", handed("/ownattribute"), Source.REQUEST_ATTRIBUTE, TOKEN_OR_SUBJECT, List.of("SALES_CLERK"));
    }

    /**
     * Nobody tells Contexa who the application's own object is. Nothing of the application changes, and it is not silent:
     * the console counts it, ENFORCE refuses the protected method, and SHADOW runs it and records that it was not decided.
     */
    @Test
    @ExtendWith(OutputCaptureExtension.class)
    void ownPrincipalNobodyNames(CapturedOutput output) throws Exception {
        application.mode(EnforcementMode.ENFORCE);
        Browser browser = handed("/unnamed").as("kim.unnamed");
        IdentityDiagnostics.Snapshot before = application.counted();

        Answer page = browser.get("/unnamed/open/page");
        String run = UUID.randomUUID().toString();
        Answer refused = browser.get("/unnamed/secured/" + run);
        Answer ran = browser.get("/unnamed/ran/" + run);
        String waited = UUID.randomUUID().toString();
        Answer refusedAtOnce = browser.get("/unnamed/sync/" + waited);

        assertThat(page.status()).isEqualTo(200);
        assertThat(page.value("user")).isNull();
        assertThat(page.value("outcome")).isEqualTo("INVALID");
        assertThat(page.values("problems")).contains("UNSUPPORTED_PRINCIPAL");
        assertThat(refused.status()).as(refused.body()).isEqualTo(403);
        assertThat(ran.value("ran")).as("the application's method did not run").isEqualTo("no");
        assertThat(refusedAtOnce.status()).as(refusedAtOnce.body()).isEqualTo(403);
        // One row a minute for a method says it, as for the calls that ran with no user at all.
        assertThat(settled(() -> application.undecided("/unnamed/secured/" + run), found -> !found.isEmpty()))
                .containsExactly("(nobody) UNIDENTIFIED_USER");
        // Four requests, and the two protected methods looked once more.
        IdentityDiagnostics.Snapshot after = application.counted();
        assertThat(after.outcomes().get(Outcome.INVALID) - before.outcomes().get(Outcome.INVALID)).isEqualTo(6);
        assertThat(after.problems().get(SubjectProblem.UNSUPPORTED_PRINCIPAL)
                - before.problems().get(SubjectProblem.UNSUPPORTED_PRINCIPAL)).isEqualTo(6);

        application.mode(EnforcementMode.SHADOW);
        String path = "/unnamed/secured/" + UUID.randomUUID();
        Answer shadow = browser.get(path);
        assertThat(shadow.status()).as(shadow.body()).isEqualTo(200);
        assertThat(shadow.value("ran")).isEqualTo("yes");
        assertThat(application.decidedFor(path)).isEmpty();
        assertThat(application.rows("select external_subject_id from ctxa_users where external_subject_id like ?",
                "%unnamed%")).as("no copy of somebody Contexa does not know").isEmpty();
        assertThat(output.getAll()).as("the application is told which principal to name")
                .contains("The signed-in principal of type " + Member.class.getName());
    }

    /**
     * The application's own authentication says its name ({@code getName()}), over a principal only the application knows.
     * Without a mapper the name keys the decisions, and the console says that the principal is of no kind Contexa reads.
     */
    @Test
    void ownAuthenticationThatSaysItsName() throws Exception {
        application.mode(EnforcementMode.ENFORCE);
        Browser browser = handed("/selfnamed").as("kim.selfnamed");
        Browser next = handed("/selfnamed").as("lee.selfnamed");

        String path = "/selfnamed/secured/" + UUID.randomUUID();
        Answer secured = browser.get(path);

        assertThat(secured.status()).as(secured.body()).isEqualTo(200);
        assertThat(secured.value("user")).isEqualTo("kim.selfnamed");
        assertThat(secured.values("problems")).contains("UNSUPPORTED_PRINCIPAL");
        assertThat(settled(() -> application.decidedFor(path), found -> !found.isEmpty())).containsExactly("kim.selfnamed");
        application.blocked("kim.selfnamed");
        assertThat(browser.get("/selfnamed/open/blocked").status()).isEqualTo(403);
        assertThat(next.get("/selfnamed/open/bystander").status()).isEqualTo(200);
        application.released("kim.selfnamed");
    }

    /** The ten situations for the user a session of Spring Security keeps. */
    @Nested
    class SessionOfSpringSecurity extends LegacySignInCourse {

        @Override
        LegacySignInApplication application() {
            return application;
        }

        @Override
        String way() {
            return "form";
        }

        @Override
        int statusOfAVisitor() {
            return 401;
        }

        @Override
        Browser signIn(Browser browser, String user) throws Exception {
            assertSignedIn(browser.post("/form/login", Map.of("username", user, "password", "pw")));
            return browser;
        }

        @Override
        Browser promoted(Browser browser, String user) throws Exception {
            EveryWayOfSpringSecurity.AUDITORS.add(user);
            return signIn(browser, user);
        }

        @Override
        Browser signOut(Browser browser) throws Exception {
            assertThat(browser.post("/form/logout", Map.of()).status()).isEqualTo(204);
            return browser;
        }

        @Override
        String authorityAfterThePromotion() {
            return "ROLE_AUDITOR";
        }

        @Override
        String departmentAfterThePromotion() {
            return "Audit";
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
        void theAuthoritiesAndTheDepartmentChange() throws Exception {
            promoted();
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

    /** The situations for the user a token names; a token has no session that could get another id or end. */
    @Nested
    class Token extends LegacySignInCourse {

        @Override
        LegacySignInApplication application() {
            return application;
        }

        @Override
        String way() {
            return "jwt";
        }

        @Override
        int statusOfAVisitor() {
            return 401;
        }

        @Override
        Browser signIn(Browser browser, String user) {
            return application.browser("Authorization", "Bearer " + provider.token(user, "orders", null));
        }

        @Override
        Browser promoted(Browser browser, String user) {
            return application.browser("Authorization", "Bearer " + provider.token(user, "sales.audit", "Audit", "orders", null));
        }

        @Override
        Browser signOut(Browser browser) {
            return application.browser();
        }

        @Override
        String authorityAfterThePromotion() {
            return "SCOPE_sales.audit";
        }

        @Override
        String departmentAfterThePromotion() {
            return "Audit";
        }

        @Test
        void theFirstRequest() throws Exception {
            firstRequest();
        }

        @Test
        void theUserSignsOut() throws Exception {
            signedOut();
        }

        @Test
        void anotherUsersTokenComesNext() throws Exception {
            anotherUser();
        }

        @Test
        void theAuthoritiesAndTheDepartmentChange() throws Exception {
            promoted();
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

    private static void connected(String name, SignIn signIn, Source source, UnaryOperator<String> mail,
                                  List<String> authorities) throws Exception {
        application.assertConnected(new Way(name, "/" + name, signIn, source, mail, authorities));
    }

    private static SignIn form(String chain) {
        return user -> {
            Browser browser = application.browser();
            assertSignedIn(browser.post(chain + "/login", Map.of("username", user, "password", "pw")));
            return browser;
        };
    }

    /** The outside party said yes: the application's filter keeps what Spring Security keeps then. */
    private static SignIn handed(String chain) {
        return user -> {
            Browser browser = application.browser();
            assertSignedIn(browser.get(chain + "/login?user=" + user));
            return browser;
        };
    }

    private static SignIn authorizationServer(String chain, String registration) {
        return user -> {
            Browser browser = application.browser(LegacySignInIdentityProvider.PERSON, user);
            assertSignedIn(browser.get(chain + "/start/" + registration));
            return browser;
        };
    }

    private static void assertSignedIn(Answer answer) {
        assertThat(answer.status()).as("the sign-in: " + answer.body()).isEqualTo(204);
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class EveryWayOfSpringSecurity extends LegacySignInPages {

        /** The staff that moved to the audit department. */
        static final Set<String> AUDITORS = ConcurrentHashMap.newKeySet();

        private static final AuthenticationSuccessHandler SIGNED_IN = (request, response, user) -> response.setStatus(204);

        /** Jetty is on the class path of these tests too. */
        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        @Bean
        UserDetailsService staff() {
            return Clerk::new;
        }

        @Bean
        BridgeUserEmailProvider staffMail() {
            return user -> user + "@staff.example";
        }

        @Bean
        ContexaSubjectMapper employees() {
            return authentication -> authentication.getPrincipal() instanceof Employee employee
                    ? Optional.of(ContexaSubject.of(employee.number(), employee.number() + "@corp.example").build())
                    : Optional.empty();
        }

        @Bean
        ContexaSubjectResolver loginVo() {
            return request -> request.sessionAttribute("loginVO", String.class).map(user -> ContexaSubject
                    .of(user, user + "@corp.example").authorities(List.of("SALES_CLERK")).build());
        }

        private static HttpSecurity chain(HttpSecurity http, String name) {
            return http.securityMatcher("/" + name + "/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated());
        }

        private static HttpSecurity handing(HttpSecurity http, String name, Function<String, Authentication> after) {
            return chain(http, name).addFilterBefore(new HandedOver("/" + name + "/login", after),
                    UsernamePasswordAuthenticationFilter.class);
        }

        @Bean
        SecurityFilterChain formChain(HttpSecurity http) {
            return chain(http, "form").formLogin(form -> form.loginProcessingUrl("/form/login").successHandler(SIGNED_IN))
                    .exceptionHandling(visitors -> visitors.authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)))
                    .logout(logout -> logout.logoutUrl("/form/logout").logoutSuccessHandler((request, response, user) ->
                            response.setStatus(204))).build();
        }

        @Bean
        SecurityFilterChain basicChain(HttpSecurity http) {
            return chain(http, "basic").httpBasic(basic -> {
            }).build();
        }

        @Bean
        SecurityFilterChain rememberedChain(HttpSecurity http) {
            return chain(http, "remembered")
                    .formLogin(form -> form.loginProcessingUrl("/remembered/login").successHandler(SIGNED_IN))
                    .rememberMe(remember -> remember.key("legacy")).build();
        }

        @Bean
        SecurityFilterChain headerChain(HttpSecurity http, UserDetailsService staff) {
            PreAuthenticatedAuthenticationProvider known = new PreAuthenticatedAuthenticationProvider();
            known.setPreAuthenticatedUserDetailsService(
                    new UserDetailsByNameServiceWrapper<PreAuthenticatedAuthenticationToken>(staff));
            RequestHeaderAuthenticationFilter header = new RequestHeaderAuthenticationFilter();
            header.setPrincipalRequestHeader("SM_USER");
            header.setExceptionIfHeaderMissing(false);
            header.setAuthenticationManager(new ProviderManager(known));
            return chain(http, "header").addFilter(header).build();
        }

        @Bean
        SecurityFilterChain certificateChain(HttpSecurity http, UserDetailsService staff) {
            return chain(http, "x509").addFilterBefore(new CertificateOfTheConnection(),
                            SecurityContextHolderFilter.class)
                    .x509(x509 -> x509.userDetailsService(staff)).build();
        }

        @Bean
        SecurityFilterChain ldapChain(HttpSecurity http) {
            DefaultSpringSecurityContextSource source = new DefaultSpringSecurityContextSource(
                    "ldap://127.0.0.1:" + directory.getListenPort() + "/dc=corp,dc=example");
            source.afterPropertiesSet();
            LdapBindAuthenticationManagerFactory managers = new LdapBindAuthenticationManagerFactory(source);
            managers.setUserDnPatterns("uid={0},ou=people");
            managers.setLdapAuthoritiesPopulator(new DefaultLdapAuthoritiesPopulator(source, "ou=groups"));
            return chain(http, "ldap").authenticationManager(managers.createAuthenticationManager())
                    .formLogin(form -> form.loginProcessingUrl("/ldap/login").successHandler(SIGNED_IN)).build();
        }

        @Bean
        SecurityFilterChain casChain(HttpSecurity http, UserDetailsService staff) {
            ServiceProperties service = new ServiceProperties();
            service.setService("http://127.0.0.1/cas/login/cas");
            CasAuthenticationProvider tickets = new CasAuthenticationProvider();
            tickets.setServiceProperties(service);
            tickets.setKey("legacy");
            tickets.setTicketValidator((ticket, asked) -> new AssertionImpl(
                    new AttributePrincipalImpl(ticket.substring("ST-".length()), Map.of("department", "Sales"))));
            tickets.setAuthenticationUserDetailsService(new UserDetailsByNameServiceWrapper<>(staff));
            CasAuthenticationFilter filter = new CasAuthenticationFilter();
            filter.setServiceProperties(service);
            filter.setFilterProcessesUrl("/cas/login/cas");
            filter.setAuthenticationManager(new ProviderManager(tickets));
            filter.setAuthenticationSuccessHandler(SIGNED_IN);
            filter.setSecurityContextRepository(new HttpSessionSecurityContextRepository());
            return chain(http, "cas").addFilter(filter).build();
        }

        /** As OpenSaml5AuthenticationProvider makes it of an assertion: a list under every attribute's name. */
        @Bean
        SecurityFilterChain samlChain(HttpSecurity http) {
            return handing(http, "saml", user -> {
                Saml2ResponseAssertion assertion = Saml2ResponseAssertion.withResponseValue("<saml2p:Response/>").nameId(user)
                        .sessionIndexes(List.of("_index")).attributes(Map.of("email", List.of(user + "@corp.example"),
                                "department", List.of("Sales"))).build();
                return new Saml2AssertionAuthentication(new DefaultSaml2AuthenticatedPrincipal(user, assertion), assertion,
                        AuthorityUtils.createAuthorityList("ROLE_SALES"), "corp");
            }).build();
        }

        @Bean
        ClientRegistrationRepository companyLogin() {
            return new InMemoryClientRegistrationRepository(
                    registration("corp", "/oauth2").userInfoUri(provider.issuer() + "/userinfo").userNameAttributeName("login")
                            .scope("sales.read").build(),
                    registration("sso", "/oidc").scope("openid", "sales.read").jwkSetUri(provider.issuer() + "/jwks")
                            .issuerUri(provider.issuer()).build());
        }

        private static ClientRegistration.Builder registration(String id, String chain) {
            return ClientRegistration.withRegistrationId(id).clientId("legacy-client").clientSecret("legacy-secret")
                    .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                    .redirectUri("{baseUrl}" + chain + "/back/" + id)
                    .authorizationUri(provider.issuer() + "/authorize").tokenUri(provider.issuer() + "/token");
        }

        @Bean
        SecurityFilterChain oauth2Chain(HttpSecurity http) {
            return authorizationServer(chain(http, "oauth2"), "/oauth2");
        }

        @Bean
        SecurityFilterChain oidcChain(HttpSecurity http) {
            return authorizationServer(chain(http, "oidc"), "/oidc");
        }

        private static SecurityFilterChain authorizationServer(HttpSecurity http, String chain) {
            return http.oauth2Login(login -> login.successHandler(SIGNED_IN)
                    .authorizationEndpoint(start -> start.baseUri(chain + "/start"))
                    .redirectionEndpoint(back -> back.baseUri(chain + "/back/*"))).build();
        }

        @Bean
        SecurityFilterChain jwtChain(HttpSecurity http) {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withJwkSetUri(provider.issuer() + "/jwks").build();
            return chain(http, "jwt").oauth2ResourceServer(server -> server.jwt(jwt -> jwt.decoder(decoder))).build();
        }

        @Bean
        SecurityFilterChain opaqueChain(HttpSecurity http) {
            return chain(http, "opaque").oauth2ResourceServer(server -> server.opaqueToken(token -> token
                    .introspectionUri(provider.issuer() + "/introspect")
                    .introspectionClientCredentials("legacy-client", "legacy-secret"))).build();
        }

        @Bean
        SecurityFilterChain passkeyChain(HttpSecurity http) {
            return handing(http, "passkey", user -> new WebAuthnAuthentication(ImmutablePublicKeyCredentialUserEntity.builder()
                    .name(user).id(new Bytes(user.getBytes(StandardCharsets.UTF_8))).displayName("Kim of sales").build(),
                    AuthorityUtils.createAuthorityList("ROLE_SALES"))).build();
        }

        @Bean
        SecurityFilterChain switchedChain(HttpSecurity http, UserDetailsService staff) {
            SwitchUserFilter switching = new SwitchUserFilter();
            switching.setUserDetailsService(staff);
            switching.setSwitchUserUrl("/switched/to");
            switching.setExitUserUrl("/switched/back");
            switching.setSuccessHandler(SIGNED_IN);
            switching.setSecurityContextRepository(new HttpSessionSecurityContextRepository());
            switching.afterPropertiesSet();
            return chain(http, "switched").formLogin(form -> form.loginProcessingUrl("/switched/login")
                    .successHandler(SIGNED_IN)).addFilter(switching).build();
        }

        @Bean
        SecurityFilterChain textChain(HttpSecurity http) {
            return handing(http, "text", user -> token(user)).build();
        }

        @Bean
        SecurityFilterChain mappedChain(HttpSecurity http) {
            return handing(http, "mapped", user -> token(new Employee(user))).build();
        }

        @Bean
        SecurityFilterChain ownResolverChain(HttpSecurity http) {
            return handing(http, "ownresolver", user -> token(new Member(user)))
                    .addFilterAfter(new KeepsItsLoginVo(), HandedOver.class).build();
        }

        @Bean
        SecurityFilterChain ownAttributeChain(HttpSecurity http) {
            return handing(http, "ownattribute", user -> token(new Member(user))).build();
        }

        @Bean
        SecurityFilterChain unnamedChain(HttpSecurity http) {
            return handing(http, "unnamed", user -> token(new Member(user))).build();
        }

        @Bean
        SecurityFilterChain selfNamedChain(HttpSecurity http) {
            return handing(http, "selfnamed", user -> new SelfNamed(new Member(user))).build();
        }

        /** The application's own filter behind Spring Security, telling Contexa whom it works for. */
        @Bean
        @Order(Ordered.LOWEST_PRECEDENCE)
        Filter ownFilter() {
            return new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws IOException, ServletException {
                    Authentication signedIn = SecurityContextHolder.getContext().getAuthentication();
                    if (request.getRequestURI().startsWith("/ownattribute/") && signedIn != null
                            && signedIn.getPrincipal() instanceof Member member) {
                        request.setAttribute(ContexaSubject.REQUEST_ATTRIBUTE, ContexaSubject.of(member.id(),
                                member.id() + "@corp.example").authorities(List.of("SALES_CLERK")).build());
                    }
                    chain.doFilter(request, response);
                }
            };
        }

        private static Authentication token(Object principal) {
            return UsernamePasswordAuthenticationToken.authenticated(principal, null,
                    AuthorityUtils.createAuthorityList("ROLE_SALES"));
        }
    }

    /** Signs in the user an outside party vouched for, and keeps the sign-in in the session as Spring Security does. */
    static final class HandedOver extends OncePerRequestFilter {

        private final HttpSessionSecurityContextRepository session = new HttpSessionSecurityContextRepository();
        private final String path;
        private final Function<String, Authentication> after;

        HandedOver(String path, Function<String, Authentication> after) {
            this.path = path;
            this.after = after;
        }

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            if (!request.getRequestURI().equals(path)) {
                chain.doFilter(request, response);
                return;
            }
            SecurityContext context = new SecurityContextImpl(after.apply(request.getParameter("user")));
            SecurityContextHolder.setContext(context);
            session.saveContext(context, request, response);
            response.setStatus(204);
        }
    }

    /** The application's session keeps its own login object next to Spring Security's. */
    static final class KeepsItsLoginVo extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            Authentication signedIn = SecurityContextHolder.getContext().getAuthentication();
            if (signedIn != null && signedIn.getPrincipal() instanceof Member member) {
                request.getSession().setAttribute("loginVO", member.id());
            }
            chain.doFilter(request, response);
        }
    }

    /** What the container puts into a request that came with a client certificate. */
    static final class CertificateOfTheConnection extends OncePerRequestFilter {

        @Override
        protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                throws IOException, ServletException {
            X509Certificate certificate = Mockito.mock(X509Certificate.class);
            X500Principal subject = new X500Principal("CN=" + request.getHeader("X-Test-Certificate-Of") + ", O=Corp");
            Mockito.when(certificate.getSubjectX500Principal()).thenReturn(subject);
            request.setAttribute("jakarta.servlet.request.X509Certificate", new X509Certificate[]{certificate});
            chain.doFilter(request, response);
        }
    }

    /** A user of the staff table, as applications extend Spring Security's. */
    static final class Clerk extends User {

        private final String department;

        Clerk(String name) {
            super(name, "{noop}pw", AuthorityUtils.createAuthorityList(
                    EveryWayOfSpringSecurity.AUDITORS.contains(name) ? "ROLE_AUDITOR" : "ROLE_SALES"));
            this.department = EveryWayOfSpringSecurity.AUDITORS.contains(name) ? "Audit" : "Sales";
        }

        public String getDepartment() {
            return department;
        }
    }

    record Employee(String number) implements Serializable {
    }

    record Member(String id) implements Serializable {
    }

    static final class SelfNamed extends AbstractAuthenticationToken {

        private final Member member;

        SelfNamed(Member member) {
            super(AuthorityUtils.createAuthorityList("ROLE_SALES"));
            this.member = member;
            setAuthenticated(true);
        }

        @Override
        public String getName() {
            return member.id();
        }

        @Override
        public Object getPrincipal() {
            return member;
        }

        @Override
        public Object getCredentials() {
            return null;
        }
    }
}
