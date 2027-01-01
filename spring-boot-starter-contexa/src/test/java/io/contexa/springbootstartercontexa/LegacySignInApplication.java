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

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.identity.IdentityDiagnostics;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.contexacore.testsupport.TestStores;
import io.contexa.contexaiam.admin.web.auth.service.SystemSettingsRuntimeApplier;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.ConfigurableApplicationContext;

import java.io.IOException;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A legacy application with Contexa on a real port, with a Contexa database and a database of its own on a real
 * PostgreSQL, and the one definition of "connected" every way of signing in is measured by ({@link #assertConnected}):
 * the seven things Contexa does for a user it knows, all of them for the user the application means and for nobody else.
 */
final class LegacySignInApplication implements AutoCloseable {

    private static final Duration SETTLED = Duration.ofSeconds(30);

    private final String server;
    private final String database;
    private final boolean ownsTheDatabase;
    private final ConfigurableApplicationContext context;
    private final String address;

    private LegacySignInApplication(String server, String database, boolean ownsTheDatabase,
                                    ConfigurableApplicationContext context, String address) {
        this.server = server;
        this.database = database;
        this.ownsTheDatabase = ownsTheDatabase;
        this.context = context;
        this.address = address;
    }

    static LegacySignInApplication start(Class<?> application, String... settings) throws Exception {
        return start(createDatabases(), true, application, settings);
    }

    /** Another node of the same installation: the same databases, another server. */
    LegacySignInApplication anotherNode(Class<?> application, String... settings) throws Exception {
        return start(database, false, application, settings);
    }

    private static LegacySignInApplication start(String database, boolean owner, Class<?> application, String... settings)
            throws Exception {
        try {
            List<String> properties = new ArrayList<>(settingsOf(database));
            properties.add("server.port=0");
            properties.addAll(Arrays.asList(settings));
            ConfigurableApplicationContext context = new SpringApplicationBuilder(application)
                    .web(WebApplicationType.SERVLET).properties(properties.toArray(new String[0])).run();
            String path = context.getEnvironment().getProperty("server.servlet.context-path", "");
            return new LegacySignInApplication(server(), database, owner, context, "http://127.0.0.1:"
                    + ((ServletWebServerApplicationContext) context).getWebServer().getPort() + path);
        } catch (Exception | Error failed) {
            if (owner) {
                dropDatabases(database);
            }
            throw failed;
        }
    }

    /** An application another server started ({@code WAR}), reached at an address. */
    static LegacySignInApplication running(String database, ConfigurableApplicationContext context, String address) {
        return new LegacySignInApplication(server(), database, true, context, address);
    }

    static String createDatabases() throws SQLException {
        String name = "contexa_legacy_" + UUID.randomUUID().toString().replace("-", "");
        try (Connection admin = connect(server() + "postgres"); Statement statement = admin.createStatement()) {
            statement.execute("create database " + name);
            statement.execute("create database " + name + "_host");
        }
        return name;
    }

    static void dropDatabases(String name) throws SQLException {
        try (Connection admin = connect(server() + "postgres"); Statement statement = admin.createStatement()) {
            statement.execute("drop database if exists " + name + " with (force)");
            statement.execute("drop database if exists " + name + "_host with (force)");
        }
    }

    static List<String> settingsOf(String database) {
        TestStores.Database store = TestStores.database();
        return List.of("spring.main.banner-mode=off",
                "contexa.datasource.url=" + server() + database,
                "contexa.datasource.username=" + store.username(), "contexa.datasource.password=" + store.password(),
                "spring.datasource.url=" + server() + database + "_host",
                "spring.datasource.username=" + store.username(), "spring.datasource.password=" + store.password(),
                "contexa.security.zerotrust.mode=ENFORCE");
    }

    private static String server() {
        String url = TestStores.database().url();
        return url.substring(0, url.lastIndexOf('/') + 1);
    }

    private static Connection connect(String url) throws SQLException {
        return DriverManager.getConnection(url, TestStores.database().username(), TestStores.database().password());
    }

    @Override
    public void close() throws SQLException {
        try {
            context.close();
        } finally {
            if (ownsTheDatabase) {
                dropDatabases(database);
            }
        }
    }

    <T> T bean(Class<T> type) {
        return context.getBean(type);
    }

    String address() {
        return address;
    }

    /** As the system settings screen applies a saved mode. */
    void mode(EnforcementMode mode) {
        SystemSettingsRuntimeApplier.applyZeroTrustSettings(bean(SecurityZeroTrustProperties.class), mode);
    }

    ZeroTrustActionRepository actions() {
        return bean(ZeroTrustActionRepository.class);
    }

    /** What the console's bridge status screen counts. */
    IdentityDiagnostics.Snapshot counted() {
        return bean(IdentityDiagnostics.class).snapshot();
    }

    List<String> rows(String sql, Object... parameters) throws SQLException {
        List<String> found = new ArrayList<>();
        try (Connection connection = connect(server + database);
             PreparedStatement statement = connection.prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                statement.setObject(i + 1, parameters[i]);
            }
            try (ResultSet rows = statement.executeQuery()) {
                while (rows.next()) {
                    found.add(rows.getString(1));
                }
            }
        }
        return found;
    }

    /** The users the decisions on a request's path were made for. */
    List<String> decidedFor(String path) throws SQLException {
        return rows("select coalesce(user_id, '(nobody)') from ctxa_ai_security_decision_observation where request_path = ?",
                URI.create(address).getPath() + path);
    }

    /** What was recorded of a protected call on a request's path that was not decided: the user and the reason. */
    List<String> undecided(String path) throws SQLException {
        return rows("select coalesce(user_id, '(nobody)') || ' ' || suppression_reason"
                + " from ctxa_ai_security_llm_trigger_suppression where request_path = ?",
                URI.create(address).getPath() + path);
    }

    /** The copies kept of a user: the mail address, the department and the authorities of each. */
    List<String> copiesOf(String userId) throws SQLException {
        return rows("select coalesce(u.email, '-') || ' | ' || coalesce(u.department, '-') || ' | '"
                + " || coalesce(p.last_authorities_json, '-') from ctxa_users u"
                + " left join ctxa_bridge_user_profile p on p.user_id = u.id"
                + " where u.bridge_managed = true and u.external_subject_id = ?", userId);
    }

    /** Waits until what is written after the answer is there, and returns the last reading when it never is. */
    static <T> T settled(Callable<T> reading, Predicate<T> done) throws Exception {
        long deadline = System.nanoTime() + SETTLED.toNanos();
        T value = reading.call();
        while (!done.test(value) && System.nanoTime() < deadline) {
            Thread.sleep(100);
            value = reading.call();
        }
        return value;
    }

    Browser browser(String... headers) {
        return new Browser(address, headers);
    }

    /**
     * Connected: for a user who signed in this way, and another who signed in the same way next to it,
     * <ol>
     *   <li>every reader of the request knows the user the application means,</li>
     *   <li>the facts of the sign-in and the authorities are that user's,</li>
     *   <li>one copy of the user is kept, with the user's mail address,</li>
     *   <li>the decision is stored for the user,</li>
     *   <li>the record of the decision names the user,</li>
     *   <li>a stored BLOCK and a stored CHALLENGE stop the user's next request, a release lets it on, and the other user
     *       is never stopped,</li>
     *   <li>the console's status counts every one of the requests as a known user's (once more where a sign-in or a
     *       decision resolved the request again, as the console says), and none as anything else.</li>
     * </ol>
     */
    void assertConnected(Way way) throws Exception {
        String user = "kim." + way.name();
        String other = "lee." + way.name();
        mode(EnforcementMode.ENFORCE);
        Browser browser = way.signIn().as(user);
        Browser next = way.signIn().as(other);
        Criteria criteria = new Criteria(way.name());
        IdentityDiagnostics.Snapshot before = counted();
        int requests = 0;

        Answer who = browser.get(way.path() + "/who");
        requests++;
        criteria.check(1, "the request's user", () -> {
            assertThat(who.status()).as(who.body()).isEqualTo(200);
            assertThat(who.value("user")).isEqualTo(user);
            assertThat(who.value("source")).isEqualTo(way.source().name());
        });
        criteria.check(2, "the facts of the sign-in", () -> {
            assertThat(who.value("signInUser")).isEqualTo(user);
            assertThat(who.values("signInAuthorities")).containsAll(way.authorities());
            assertThat(who.values("authorities")).containsAll(way.authorities());
            if (way.source() == ContexaIdentity.Source.SPRING_SECURITY || way.source() == ContexaIdentity.Source.CONTEXA_ACCOUNT) {
                assertThat(ofTheApplication(who.values("signInAuthorities"))).as("every authority the application granted")
                        .containsExactlyInAnyOrderElementsOf(ofTheApplication(who.values("granted")));
            }
        });

        String path = way.path() + "/secured/" + UUID.randomUUID();
        Answer secured = browser.get(path);
        requests++;
        criteria.check(1, "the user at the decision", () -> {
            assertThat(secured.status()).as(secured.body()).isEqualTo(200);
            assertThat(secured.value("ran")).isEqualTo("yes");
            assertThat(secured.value("userBefore")).isEqualTo(user);
            assertThat(secured.value("user")).isEqualTo(user);
            assertThat(secured.value("signInUser")).isEqualTo(user);
        });
        criteria.check(5, "the record of the decision",
                () -> assertThat(settled(() -> decidedFor(path), found -> !found.isEmpty())).containsExactly(user));
        criteria.check(4, "the stored decision", () -> assertThat(settled(() -> actions().getCurrentAction(user),
                action -> action == ZeroTrustAction.ALLOW)).isEqualTo(ZeroTrustAction.ALLOW));
        Answer at = browser.get(way.path() + "/sync/" + UUID.randomUUID());
        requests++;
        criteria.check(4, "a decision the call waits for", () -> {
            assertThat(at.status()).as(at.body()).isEqualTo(200);
            assertThat(at.value("ran")).isEqualTo("yes");
            assertThat(at.value("user")).isEqualTo(user);
        });
        criteria.check(3, "one copy of the user", () -> {
            if (way.source() == ContexaIdentity.Source.CONTEXA_ACCOUNT) {
                assertThat(rows("select username from ctxa_users where username = ? or external_subject_id = ?", user, user))
                        .as("one of Contexa's own accounts is the account itself").containsExactly(user);
                return;
            }
            List<String> copies = settled(() -> copiesOf(user), found -> !found.isEmpty());
            assertThat(copies).hasSize(1);
            assertThat(copies.get(0)).startsWith(way.mail().apply(user) + " | ");
            way.authorities().forEach(authority -> assertThat(copies.get(0)).contains(authority));
        });

        // A decision the calls above asked for may still be on its way: what is stored now must not be overtaken by it.
        settled(() -> rows("select user_id from ctxa_ai_security_decision_observation where user_id = ?", user),
                found -> found.size() >= 2);
        blocked(user);
        Answer stopped = browser.get(way.path() + "/open/blocked");
        Answer stoppedCall = browser.get(way.path() + "/secured/" + UUID.randomUUID());
        Answer unharmed = next.get(way.path() + "/open/bystander");
        requests += 3;
        criteria.check(6, "a stored BLOCK", () -> {
            assertThat(stopped.status()).as(stopped.body()).isEqualTo(403);
            assertThat(stoppedCall.status()).as(stoppedCall.body()).isEqualTo(403);
            assertThat(unharmed.status()).as("the other user: " + unharmed.body()).isEqualTo(200);
            assertThat(unharmed.value("user")).isEqualTo(other);
        });
        released(user);
        Answer again = browser.get(way.path() + "/open/released");
        requests++;
        criteria.check(6, "the release", () -> assertThat(again.status()).as(again.body()).isEqualTo(200));
        actions().saveAction(user, ZeroTrustAction.CHALLENGE, Map.of());
        Answer challenged = browser.get(way.path() + "/open/challenged");
        Answer unasked = next.get(way.path() + "/open/bystander");
        requests += 2;
        criteria.check(6, "a stored CHALLENGE", () -> {
            assertThat(challenged.status()).as(challenged.body()).isEqualTo(401);
            assertThat(unasked.status()).as("the other user: " + unasked.body()).isEqualTo(200);
        });
        released(user);

        IdentityDiagnostics.Snapshot after = counted();
        int expected = requests;
        criteria.check(7, "the console's count", () -> {
            for (ContexaIdentity.Outcome outcome : ContexaIdentity.Outcome.values()) {
                long counted = after.outcomes().get(outcome) - before.outcomes().get(outcome);
                if (outcome == ContexaIdentity.Outcome.RESOLVED) {
                    assertThat(counted).as(outcome.name()).isBetween((long) expected, 2L * expected);
                    assertThat(after.sources().get(way.source()) - before.sources().get(way.source())).isEqualTo(counted);
                } else {
                    assertThat(counted).as(outcome.name()).isZero();
                }
            }
        });
        criteria.verify();
    }

    /** Without what Contexa itself adds to a user while a decision is pending: what goes to the decision leaves it out. */
    private static List<String> ofTheApplication(List<String> authorities) {
        List<String> granted = new ArrayList<>(authorities);
        granted.removeAll(Arrays.stream(ZeroTrustAction.values()).map(ZeroTrustAction::getGrantedAuthority).toList());
        return granted;
    }

    void blocked(String user) {
        actions().saveAction(user, ZeroTrustAction.BLOCK, Map.of());
        actions().setBlockedFlag(user);
    }

    void released(String user) {
        actions().removeAllUserData(user);
    }

    /** How the users of an application sign in, and what the application then knows of them. */
    record Way(String name, String path, SignIn signIn, ContexaIdentity.Source source, UnaryOperator<String> mail,
               List<String> authorities) {
    }

    @FunctionalInterface
    interface SignIn {
        Browser as(String user) throws Exception;
    }

    /** One line for each way, and every criterion it does not meet instead of the first. */
    static final class Criteria {

        private final String way;
        private final Map<Integer, Boolean> met = new LinkedHashMap<>();
        private final List<String> failures = new ArrayList<>();

        Criteria(String way) {
            this.way = way;
        }

        void check(int criterion, String what, Check check) throws Exception {
            try {
                check.run();
                met.merge(criterion, true, Boolean::logicalAnd);
            } catch (AssertionError failed) {
                met.put(criterion, false);
                failures.add(criterion + " " + what + ": " + failed.getMessage());
            }
        }

        void verify() {
            StringBuilder line = new StringBuilder("[connected] ").append(way);
            met.keySet().stream().sorted().forEach(criterion -> line.append(" | ").append(criterion).append(' ')
                    .append(met.get(criterion) ? "met" : "NOT MET"));
            System.out.println(line);
            assertThat(failures).as(way).isEmpty();
        }

        @FunctionalInterface
        interface Check {
            void run() throws Exception;
        }
    }

    /** A browser or a client of the application: its cookies, and the headers it sends with every request. */
    static final class Browser {

        private final String address;
        private final String[] headers;
        private final CookieManager cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        private final HttpClient http;

        Browser(String address, String... headers) {
            this.address = address;
            this.headers = headers;
            this.http = HttpClient.newBuilder().cookieHandler(cookies).followRedirects(HttpClient.Redirect.NORMAL)
                    .connectTimeout(Duration.ofSeconds(5)).build();
        }

        Answer get(String path) throws Exception {
            return send(request(path).GET());
        }

        Answer post(String path, Map<String, String> form) throws Exception {
            StringBuilder body = new StringBuilder();
            form.forEach((name, value) -> body.append(body.isEmpty() ? "" : "&").append(name).append('=')
                    .append(URLEncoder.encode(value, StandardCharsets.UTF_8)));
            return send(request(path).header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(body.toString())));
        }

        private HttpRequest.Builder request(String path) {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(address + path))
                    .header("Accept", "application/json").header("User-Agent", "Mozilla/5.0 legacy")
                    .timeout(Duration.ofSeconds(60));
            if (headers.length > 0) {
                request.headers(headers);
            }
            return request;
        }

        private Answer send(HttpRequest.Builder request) throws IOException, InterruptedException {
            HttpResponse<String> response = http.send(request.build(), HttpResponse.BodyHandlers.ofString());
            return new Answer(response.statusCode(), response.body());
        }

        /** The same browser, sent to another node by a load balancer: the cookies go along. */
        Browser at(String node) {
            Browser moved = new Browser(node, headers);
            cookies.getCookieStore().getCookies().forEach(cookie -> moved.cookies.getCookieStore().add(URI.create(node), cookie));
            return moved;
        }

        /** The same browser opened again: only the cookies the application asked to keep are left. */
        Browser reopened(String... kept) {
            Browser reopened = new Browser(address, headers);
            for (HttpCookie cookie : cookies.getCookieStore().getCookies()) {
                if (Arrays.asList(kept).contains(cookie.getName())) {
                    reopened.cookies.getCookieStore().add(URI.create(address), cookie);
                }
            }
            return reopened;
        }

        String cookie(String name) {
            return cookies.getCookieStore().getCookies().stream().filter(cookie -> cookie.getName().equals(name))
                    .map(HttpCookie::getValue).findFirst().orElse(null);
        }
    }

    /** An answer of the pages of {@link LegacySignInPages}: one {@code name=value} on a line. */
    record Answer(int status, String body) {

        String value(String name) {
            return body.lines().filter(line -> line.startsWith(name + "=")).map(line -> line.substring(name.length() + 1))
                    .findFirst().orElse(null);
        }

        List<String> values(String name) {
            String value = value(name);
            return value == null || value.isEmpty() ? List.of() : List.of(value.split(","));
        }
    }
}
