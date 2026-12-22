package io.contexa.springbootstartercontexa;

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

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static io.contexa.springbootstartercontexa.SignInBoundarySupport.JSON;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Mode SANDBOX, where the application keeps its own sign-in and Contexa's administrators sign in on a flow of their own:
 * a passkey sign-in to the console signs the browser in to the console only, on a PostgreSQL server of the test's own.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
@Timeout(600)
class ConsolePasskeyRealmIntegrationTest {

    private static final String PASSWORD = "Console-Passkey-Check-2026!";
    private static final Pattern OPTIONS_PATH = Pattern.compile("[\"']([^\"' ]*webauthn/authenticate/options)[\"']");

    private static String database;
    private static FakeSmtpServer mail;
    private static ConfigurableApplicationContext application;
    private static String base;

    @BeforeAll
    static void start() throws Exception {
        database = "contexa_console_pk_" + UUID.randomUUID().toString().replace("-", "");
        SignInBoundarySupport.administer("create database " + database);
        SignInBoundarySupport.administer("create database " + database + "_host");
        mail = new FakeSmtpServer();
        int port = SignInBoundarySupport.freePort();
        base = "http://localhost:" + port;
        application = new SpringApplicationBuilder(HostOwnedPasskeyLibraryScenario.Host.class, ApplicationsPage.class)
                .web(WebApplicationType.SERVLET)
                .properties("spring.main.banner-mode=off", "server.port=" + port,
                        "contexa.infrastructure.mode=standalone", "contexa.saas.enabled=false",
                        "contexa.security.zerotrust.mode=DISABLED",
                        "contexa.auth.urls.factors.passkey.allowed-origins=" + base,
                        "contexa.iam.seed.admin.username=admin",
                        "contexa.iam.seed.admin.password=" + PASSWORD,
                        "contexa.iam.seed.admin.email=admin@console-passkey.test",
                        "spring.datasource.url=" + SignInBoundarySupport.databaseUrl(database + "_host"),
                        "spring.datasource.username=" + System.getenv("CONTEXA_TEST_DB_USERNAME"),
                        "spring.datasource.password=" + System.getenv("CONTEXA_TEST_DB_PASSWORD"),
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
            SignInBoundarySupport.administer("drop database if exists " + database + "_host with (force)");
        }
    }

    @Test
    @DisplayName("A passkey sign-in to the console is no sign-in to the application")
    void aConsolePasskeySignInLeavesTheApplicationSignedOut() throws Exception {
        SignInBoundarySupport.SoftPasskey passkey = new SignInBoundarySupport.SoftPasskey();
        SignInBoundarySupport.register(application, "admin", passkey);
        SignInBoundarySupport.Browser browser = new SignInBoundarySupport.Browser(base);
        browser.page("/contexa/admin/login");
        browser.form("/contexa/admin/mfa/login", Map.of("username", "admin", "password", PASSWORD));
        browser.page("/contexa/admin/mfa/select-factor");
        browser.json("/contexa/admin/mfa/select-factor", Map.of("factorType", "MFA_PASSKEY", "username", "admin"));
        HttpResponse<String> challengePage = browser.page("/contexa/admin/mfa/challenge/passkey");
        Matcher optionsPath = OPTIONS_PATH.matcher(challengePage.body());
        assertThat(optionsPath.find()).as(challengePage.body()).isTrue();
        HttpResponse<String> options = browser.json(optionsPath.group(1), "");
        assertThat(options.statusCode()).as(options.body()).isEqualTo(200);

        HttpResponse<String> signedIn = browser.json("/contexa/admin/login/mfa-webauthn",
                passkey.assertion(JSON.readTree(options.body()).path("challenge").asText(), base));

        assertThat(signedIn.statusCode()).as(signedIn.body()).isEqualTo(200);
        assertThat(browser.get("/contexa/admin/dashboard", "text/html").statusCode()).isEqualTo(200);
        HttpResponse<String> applicationPage = browser.get("/h/me", "application/json");
        assertThat(applicationPage.statusCode()).as(applicationPage.body()).isEqualTo(401);
    }

    /** A page of the application that tells who is signed in to it. */
    @Configuration(proxyBeanMethods = false)
    static class ApplicationsPage {

        @Bean
        SignInBoundarySupport.Me me() {
            return new SignInBoundarySupport.Me();
        }
    }
}
