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
package io.contexa.autoconfigure.identity;

import io.contexa.contexaiam.testsupport.PostgresTestDatabase;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.datasource.DelegatingDataSource;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.mock.env.MockEnvironment;

import javax.sql.DataSource;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * D-34 of the Seumstone rehearsal: the nodes of one application that start together against one empty Contexa database.
 * Each node runs the IAM schema initializer as a start does ({@code contexaIamSeedDataInitializer}), on a thread of its
 * own and with a data source of its own, so each holds database sessions of its own as a separate process does. Nothing
 * else of the application or of the rehearsal takes part: no harness, no gateway, no container restart.
 * <p>
 * The first test is the baseline: one node alone on an empty database. The two others are the same start with a second
 * node that comes while the first one installs, and with several nodes that start at once; Contexa's own upgrade step
 * promises that nodes starting together are safe ({@link ContexaSchemaPrefixMigration}, CHANGELOG 0.2.0).
 * <p>
 * Runs on the PostgreSQL with pgvector that {@code CONTEXA_TEST_DB_URL} names, in empty databases of its own
 * ({@link PostgresTestDatabase}); the pgvector extension is created before any node starts, so no node meets another on
 * the extension. The sample accounts are left out, as in the rehearsal.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class IamSchemaInstallAcrossNodesPostgresTest {

    private static final int NODES = 6;
    private static final long START_WAIT_SECONDS = 300;
    private static final long PAUSE_SECONDS = 10;
    private static final Pattern FIRST_MARKER_CREATION =
            Pattern.compile("(?is)\\bcreate\\s+table\\s+if\\s+not\\s+exists\\s+ctxa_users\\s*\\(");
    private static final List<String> SEED_TABLES = List.of("ctxa_app_group", "ctxa_role", "ctxa_permission",
            "ctxa_group_roles", "ctxa_role_hierarchy_config", "ctxa_policy", "ctxa_policy_target", "ctxa_policy_rule",
            "ctxa_policy_condition", "ctxa_condition_template", "ctxa_security_spel", "ctxa_admin_menu",
            "ctxa_admin_menu_role", "ctxa_system_settings");

    private final List<PostgresTestDatabase> databases = new ArrayList<>();
    private ExecutorService nodes;

    @BeforeEach
    void startNodes() {
        nodes = Executors.newCachedThreadPool();
    }

    @AfterEach
    void close() throws InterruptedException {
        nodes.shutdownNow();
        nodes.awaitTermination(60, TimeUnit.SECONDS);
        for (PostgresTestDatabase database : databases) {
            database.close();
        }
    }

    @Test
    @DisplayName("Baseline: a single node installs the schema and its seed data on an empty database")
    void aSingleNodeStartsOnAnEmptyDatabase() throws Exception {
        PostgresTestDatabase database = emptyDatabase();

        Throwable failure = failureOf(startOn(nodeDataSource(database)));

        assertThat(failure).as("how the start of the single node ended").isNull();
        assertThat(markersOf(database)).containsExactlyInAnyOrder(IamSeedDataAutoConfiguration.SCHEMA_MARKER_TABLES);
        assertThat(ossProvenanceRows(database)).isOne();
    }

    @Test
    @DisplayName("A node that starts while another node is part way through installing the schema starts once the installation is done")
    void aNodeThatStartsWhileAnotherInstallsStartsAfterTheInstallation() throws Exception {
        PostgresTestDatabase database = emptyDatabase();
        CountDownLatch firstMarkerCreated = new CountDownLatch(1);
        CountDownLatch secondNodeDone = new CountDownLatch(1);
        DataSource installing = new PausingDataSource(nodeDataSource(database), FIRST_MARKER_CREATION,
                firstMarkerCreated, secondNodeDone);

        Future<?> firstNode = startOn(installing);
        assertThat(reachedBeforeTheEnd(firstMarkerCreated, firstNode))
                .as("the installing node created the first marker table").isTrue();
        Future<?> secondNode = nodes.submit(() -> {
            try {
                start(nodeDataSource(database));
                return null;
            } finally {
                secondNodeDone.countDown();
            }
        });
        Throwable onSecond = failureOf(secondNode);
        Throwable onFirst = failureOf(firstNode);

        assertThat(onSecond).as("how the start of the node that came during the installation ended").isNull();
        assertThat(onFirst).as("how the start of the installing node ended").isNull();
        assertThat(markersOf(database)).containsExactlyInAnyOrder(IamSeedDataAutoConfiguration.SCHEMA_MARKER_TABLES);
        assertThat(ossProvenanceRows(database)).isOne();
    }

    @Test
    @DisplayName("Nodes that start together on an empty database all start and leave the schema and its seed data as a single node does")
    void nodesThatStartTogetherOnAnEmptyDatabaseAllStart() throws Exception {
        PostgresTestDatabase alone = emptyDatabase();
        assertThat(failureOf(startOn(nodeDataSource(alone)))).as("how the start of the single node ended").isNull();
        Map<String, Integer> seededByOneNode = seedRows(alone);

        PostgresTestDatabase shared = emptyDatabase();
        CyclicBarrier together = new CyclicBarrier(NODES);
        List<Future<?>> starts = new ArrayList<>();
        for (int node = 0; node < NODES; node++) {
            DataSource dataSource = nodeDataSource(shared);
            starts.add(nodes.submit(() -> {
                together.await(START_WAIT_SECONDS, TimeUnit.SECONDS);
                start(dataSource);
                return null;
            }));
        }
        List<Throwable> failures = new ArrayList<>();
        for (Future<?> start : starts) {
            Throwable failure = failureOf(start);
            if (failure != null) {
                failures.add(failure);
            }
        }

        assertThat(failures).as("the starts that failed, of %d nodes", NODES).isEmpty();
        assertThat(markersOf(shared)).containsExactlyInAnyOrder(IamSeedDataAutoConfiguration.SCHEMA_MARKER_TABLES);
        assertThat(ossProvenanceRows(shared)).isOne();
        assertThat(seedRows(shared)).as("the seed rows, against those a single node leaves").isEqualTo(seededByOneNode);
    }

    private PostgresTestDatabase emptyDatabase() {
        PostgresTestDatabase database = PostgresTestDatabase.empty();
        databases.add(database);
        database.jdbcTemplate().execute("create extension if not exists vector");
        return database;
    }

    /** A data source of a node of its own: every connection is a session of its own on the test database. */
    private static DataSource nodeDataSource(PostgresTestDatabase database) {
        return new DriverManagerDataSource(database.dataSource().getJdbcUrl(), database.dataSource().getUsername(),
                database.dataSource().getPassword());
    }

    private Future<?> startOn(DataSource dataSource) {
        return nodes.submit(() -> {
            start(dataSource);
            return null;
        });
    }

    /** What a node's start does with Contexa's database: the IAM schema initializer, as its bean runs it. */
    private static void start(DataSource dataSource) throws Exception {
        MockEnvironment environment = new MockEnvironment()
                .withProperty(IamSeedDataAutoConfiguration.ACCOUNT_SEED_PROPERTY, "false");
        new IamSeedDataAutoConfiguration()
                .iamSeedDataInitializer(dataSource, new OssSchemaGovernance(dataSource),
                        new OssSchemaMaintenanceBacklog(dataSource), environment)
                .afterPropertiesSet();
    }

    private static Throwable failureOf(Future<?> start) throws InterruptedException {
        try {
            start.get(START_WAIT_SECONDS, TimeUnit.SECONDS);
            return null;
        } catch (ExecutionException failed) {
            return failed.getCause();
        } catch (TimeoutException late) {
            return late;
        }
    }

    /** Whether the latch was reached before the start ended or the wait ran out. */
    private static boolean reachedBeforeTheEnd(CountDownLatch reached, Future<?> start) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(START_WAIT_SECONDS);
        while (System.nanoTime() < deadline) {
            if (reached.await(1, TimeUnit.SECONDS)) {
                return true;
            }
            if (start.isDone()) {
                return false;
            }
        }
        return false;
    }

    private static List<String> markersOf(PostgresTestDatabase database) {
        List<String> present = new ArrayList<>();
        for (String marker : IamSeedDataAutoConfiguration.SCHEMA_MARKER_TABLES) {
            if (Boolean.TRUE.equals(database.jdbcTemplate().queryForObject(
                    "select to_regclass(?) is not null", Boolean.class, marker))) {
                present.add(marker);
            }
        }
        return present;
    }

    private static int ossProvenanceRows(PostgresTestDatabase database) {
        Integer rows = database.jdbcTemplate().queryForObject(
                "select count(*) from ctxa_schema_provenance where product_owner = 'OSS'", Integer.class);
        return rows == null ? 0 : rows;
    }

    private static Map<String, Integer> seedRows(PostgresTestDatabase database) {
        Map<String, Integer> rows = new LinkedHashMap<>();
        for (String table : SEED_TABLES) {
            rows.put(table, database.jdbcTemplate().queryForObject("select count(*) from " + table, Integer.class));
        }
        return rows;
    }

    private static Object invoke(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException failed) {
            throw failed.getCause();
        }
    }

    /**
     * The data source of a node whose installation stops for a while right after the statement that matches has run:
     * it says so through {@code reached}, waits until {@code released} or the pause is over, and goes on. The pause
     * holds the installing node between two statements of the schema, where a second node meets the database half
     * installed.
     */
    private static final class PausingDataSource extends DelegatingDataSource {

        private final Pattern pauseAfter;
        private final CountDownLatch reached;
        private final CountDownLatch released;

        PausingDataSource(DataSource target, Pattern pauseAfter, CountDownLatch reached, CountDownLatch released) {
            super(target);
            this.pauseAfter = pauseAfter;
            this.reached = reached;
            this.released = released;
        }

        @Override
        public Connection getConnection() throws SQLException {
            return pausing(super.getConnection());
        }

        @Override
        public Connection getConnection(String username, String password) throws SQLException {
            return pausing(super.getConnection(username, password));
        }

        private Connection pausing(Connection connection) {
            return (Connection) Proxy.newProxyInstance(PausingDataSource.class.getClassLoader(),
                    new Class<?>[]{Connection.class}, (proxy, method, args) -> {
                        Object result = invoke(connection, method, args);
                        if ("createStatement".equals(method.getName()) && result instanceof Statement statement) {
                            return pausing(statement);
                        }
                        return result;
                    });
        }

        private Statement pausing(Statement statement) {
            return (Statement) Proxy.newProxyInstance(PausingDataSource.class.getClassLoader(),
                    new Class<?>[]{Statement.class}, (proxy, method, args) -> {
                        Object result = invoke(statement, method, args);
                        if ("execute".equals(method.getName()) && args != null && args.length == 1
                                && args[0] instanceof String sql && pauseAfter.matcher(sql).find()
                                && reached.getCount() > 0) {
                            reached.countDown();
                            released.await(PAUSE_SECONDS, TimeUnit.SECONDS);
                        }
                        return result;
                    });
        }
    }
}
