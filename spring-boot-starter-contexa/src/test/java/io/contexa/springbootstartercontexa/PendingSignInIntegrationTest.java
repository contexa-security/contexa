package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;

import static io.contexa.springbootstartercontexa.SignInBoundarySupport.JSON;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Mode FULL beside an application chain narrowed to its own paths, on a PostgreSQL server of the test's own: a sign-in
 * that waits for its second step is no sign-in on the application's paths either, and the passkey step of a sign-in takes
 * the passkey of its own person only. The accounts are the sample accounts of an empty database.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
@Timeout(600)
class PendingSignInIntegrationTest {

    private static String database;
    private static FakeSmtpServer mail;
    private static ConfigurableApplicationContext application;
    private static String base;

    @BeforeAll
    static void start() throws Exception {
        database = "contexa_pending_" + UUID.randomUUID().toString().replace("-", "");
        SignInBoundarySupport.administer("create database " + database);
        mail = new FakeSmtpServer();
        int port = SignInBoundarySupport.freePort();
        base = "http://localhost:" + port;
        application = new SpringApplicationBuilder(ContexaOwnedPasskeyLibraryScenario.ContexaOwnedApplication.class,
                ApplicationsOwnChain.class)
                .web(WebApplicationType.SERVLET)
                .properties("spring.main.banner-mode=off", "server.port=" + port,
                        "contexa.infrastructure.mode=standalone", "contexa.saas.enabled=false",
                        "contexa.llm.selection.chat.mode=spring-primary",
                        "contexa.llm.selection.embedding.mode=spring-primary",
                        "contexa.auth.urls.factors.passkey.allowed-origins=" + base,
                        "contexa.datasource.url=" + SignInBoundarySupport.databaseUrl(database),
                        "contexa.datasource.username=" + System.getenv("CONTEXA_TEST_DB_USERNAME"),
                        "contexa.datasource.password=" + System.getenv("CONTEXA_TEST_DB_PASSWORD"),
                        "spring.mail.host=127.0.0.1", "spring.mail.port=" + mail.port())
                .run();
    }

    @AfterAll
    static void stop() throws Exception {
        if (application != null) {
            application.close();
        }
        if (mail != null) {
            mail.close();
        }
        if (database != null) {
            SignInBoundarySupport.administer("drop database if exists " + database + " with (force)");
        }
    }

    @Test
    @DisplayName("After the password alone the application's own chain lets no page be read; after the code it does")
    void aPendingSignInDoesNotPassTheApplicationsOwnChain() throws Exception {
        SignInBoundarySupport.Browser browser = new SignInBoundarySupport.Browser(base);
        password(browser, "developer");

        HttpResponse<String> api = browser.get("/h/me", "application/json");
        assertThat(api.statusCode()).as(api.body()).isEqualTo(401);
        assertThat(JSON.readTree(api.body()).path("error").asText()).isEqualTo("MFA_REQUIRED");
        HttpResponse<String> page = browser.get("/h/me", "text/html");
        assertThat(page.statusCode()).isEqualTo(302);
        assertThat(page.headers().firstValue("Location").orElse("")).endsWith("/mfa/select-factor");

        code(browser, "developer");

        HttpResponse<String> signedIn = browser.get("/h/me", "application/json");
        assertThat(signedIn.statusCode()).as(signedIn.body()).isEqualTo(200);
        assertThat(JSON.readTree(signedIn.body()).path("name").asText()).isEqualTo("developer");
    }

    @Test
    @DisplayName("A CHALLENGE takes no passkey of another account, the session keeps its person, and their own passkey answers it")
    void thePasskeyStepTakesThePasskeyOfItsOwnPersonOnly() throws Exception {
        SignInBoundarySupport.SoftPasskey others = new SignInBoundarySupport.SoftPasskey();
        SignInBoundarySupport.SoftPasskey own = new SignInBoundarySupport.SoftPasskey();
        SignInBoundarySupport.register(application, "manager", others);

        SignInBoundarySupport.Browser browser = new SignInBoundarySupport.Browser(base);
        password(browser, "finance");
        code(browser, "finance");
        application.getBean(ZeroTrustActionRepository.class)
                .saveAction("finance", ZeroTrustAction.CHALLENGE, Map.of());
        HttpResponse<String> challenged = browser.get("/contexa/admin/dashboard", "application/json");
        assertThat(challenged.statusCode()).as(challenged.body()).isEqualTo(401);
        browser.page("/mfa/select-factor");
        browser.json("/mfa/select-factor", Map.of("factorType", "MFA_PASSKEY", "username", "finance"));
        browser.page("/mfa/challenge/passkey");

        HttpResponse<String> refused = browser.json("/login/mfa-webauthn", others.assertion(challenge(browser), base));

        assertThat(refused.statusCode()).as(refused.body()).isEqualTo(401);
        assertThat(JSON.readTree(browser.get("/h/me", "application/json").body()).path("name").asText())
                .isEqualTo("finance");

        SignInBoundarySupport.register(application, "finance", own);
        HttpResponse<String> answered = browser.json("/login/mfa-webauthn", own.assertion(challenge(browser), base));
        assertThat(answered.statusCode()).as(answered.body()).isEqualTo(200);
        assertThat(JSON.readTree(browser.get("/h/me", "application/json").body()).path("name").asText())
                .isEqualTo("finance");
    }

    private static void password(SignInBoundarySupport.Browser browser, String username) throws Exception {
        browser.page("/mfa/login");
        HttpResponse<String> answer = browser.form("/mfa/login", Map.of("username", username, "password", "1111"));
        assertThat(answer.statusCode()).as(answer.body()).isEqualTo(200);
    }

    private static void code(SignInBoundarySupport.Browser browser, String username) throws Exception {
        browser.page("/mfa/select-factor");
        browser.json("/mfa/select-factor", Map.of("factorType", "MFA_OTT", "username", username));
        browser.form("/mfa/ott/generate-code", Map.of("username", username));
        browser.page("/mfa/challenge/ott");
        HttpResponse<String> answer = browser.form("/login/mfa-ott",
                Map.of("username", username, "token", SignInBoundarySupport.mailedCode(mail)));
        assertThat(answer.statusCode()).as(answer.body()).isEqualTo(200);
    }

    private static String challenge(SignInBoundarySupport.Browser browser) throws Exception {
        HttpResponse<String> options = browser.json("/webauthn/authenticate/options", "");
        assertThat(options.statusCode()).as(options.body()).isEqualTo(200);
        return JSON.readTree(options.body()).path("challenge").asText();
    }

    /** The application's own chain, narrowed to its paths, that relies on the sign-in of the session. */
    @Configuration(proxyBeanMethods = false)
    static class ApplicationsOwnChain {

        @Bean
        SecurityFilterChain applicationChain(HttpSecurity http) {
            return http.securityMatcher("/h/**")
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .build();
        }

        @Bean
        SignInBoundarySupport.Me me() {
            return new SignInBoundarySupport.Me();
        }
    }
}
