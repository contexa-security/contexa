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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import org.junit.jupiter.api.DisplayName;

/**
 * An existing Contexa database (the schema as it was before the ctxa_ prefix) is moved to the new names with its data,
 * its sequences and its recorded ownership, and then looks like a fresh installation; a database of an application that
 * only happens to have tables with the old names is never touched.
 * <p>
 * Runs on a PostgreSQL with pgvector whose URL is in CONTEXA_TEST_UPGRADE_DB_URL (user and password in
 * CONTEXA_TEST_DB_USERNAME and CONTEXA_TEST_DB_PASSWORD); every test works in schemas of its own that it drops again.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_UPGRADE_DB_URL", matches = ".+")
class ContexaSchemaPrefixMigrationTest {

    private static final String LEGACY = "ctxa_t_legacy";
    private static final String FRESH = "ctxa_t_fresh";
    private static final String HOST = "ctxa_t_host";

    /**
     * The tables of the retired official verification. The schema no longer creates them and a moved database keeps
     * them under their ctxa_ names on purpose, so the comparison leaves them and what hangs on them out.
     */
    private static final Set<String> RETIRED_TABLES = Set.of(
            "ctxa_verification_execution_request_ledger", "ctxa_verification_execution_preflight_ledger",
            "ctxa_verification_case_ledger", "ctxa_evaluation_case_ledger", "ctxa_unified_truth_audit_ledger",
            "ctxa_published_benchmark_release", "ctxa_verification_run_round_ledger",
            "ctxa_verification_run_check_ledger", "ctxa_verification_run_fact_ledger",
            "ctxa_verification_run_event_ledger", "ctxa_verification_raw_evidence_artifact_ledger",
            "ctxa_official_verification_run_batch", "ctxa_official_verification_metric_snapshot",
            "ctxa_official_verification_operator_finding", "ctxa_official_verification_operator_remediation_group",
            "ctxa_official_verification_reverify_result", "ctxa_official_verification_audit_snapshot",
            "ctxa_official_verification_prompt_comparison", "ctxa_official_actual_prompt_problem_ledger",
            "ctxa_official_verification_execution_lock", "ctxa_official_verification_execution_state_history",
            "ctxa_official_verification_metric_execution_ledger", "ctxa_official_verification_metric_definition",
            "ctxa_official_verification_metric_check_definition",
            "ctxa_official_verification_metric_regression_package",
            "ctxa_official_verification_metric_regression_expectation", "ctxa_official_prompt_field_definition",
            "ctxa_official_prompt_field_state_ledger", "ctxa_official_prompt_projection_ledger",
            "ctxa_official_prompt_generation_lineage", "ctxa_official_prompt_field_value_ledger",
            "ctxa_official_prompt_field_diff_ledger", "ctxa_official_prompt_signal_ledger",
            "ctxa_official_metric_contract_version", "ctxa_official_metric_purpose_contract",
            "ctxa_official_metric_signal_contract", "ctxa_official_metric_input_contract",
            "ctxa_official_metric_evaluation_contract", "ctxa_official_prompt_signal_contract",
            "ctxa_official_metric_customer_message_contract", "ctxa_official_metric_customer_display_contract",
            "ctxa_official_metric_customer_display_binding", "ctxa_official_metric_check_display_evidence_contract",
            "ctxa_official_metric_input_readiness_ledger", "ctxa_official_metric_purpose_evaluation_ledger",
            "ctxa_official_metric_purpose_evidence_ledger", "ctxa_official_metric_customer_display_payload",
            "ctxa_prompt_runtime_metric_check_slot_contract", "ctxa_pqa_sealed_evidence_resource_status",
            "ctxa_pqa_sealed_evidence_issuance_audit", "ctxa_pqa_sealed_evidence_baseline_seed_ledger",
            "ctxa_pqa_sealed_evidence_baseline_readiness_ledger", "ctxa_pqa_sealed_evidence_rag_readiness_ledger",
            "ctxa_pqa_sealed_evidence_issuance_batch_item", "ctxa_verification_run_ledger",
            "ctxa_prompt_runtime_slot_contract", "ctxa_pqa_sealed_evidence_baseline_requirement_contract",
            "ctxa_pqa_sealed_evidence_issuance_batch");

    private JdbcTemplate admin;

    @BeforeEach
    void schemas() {
        admin = new JdbcTemplate(inSchema("public"));
        admin.execute("create extension if not exists vector");
        for (String schema : List.of(LEGACY, FRESH, HOST)) {
            admin.execute("drop schema if exists " + schema + " cascade");
            admin.execute("create schema " + schema);
        }
    }

    @AfterEach
    void dropSchemas() {
        for (String schema : List.of(LEGACY, FRESH, HOST)) {
            admin.execute("drop schema if exists " + schema + " cascade");
        }
    }

    private static DataSource inSchema(String schema) {
        String url = System.getenv("CONTEXA_TEST_UPGRADE_DB_URL");
        url += (url.contains("?") ? "&" : "?") + "currentSchema=" + schema + ",public";
        return new DriverManagerDataSource(url, System.getenv("CONTEXA_TEST_DB_USERNAME"), System.getenv("CONTEXA_TEST_DB_PASSWORD"));
    }

    private static void install(DataSource dataSource, String resource) throws Exception {
        String sql = new ClassPathResource(resource).getContentAsString(StandardCharsets.UTF_8);
        IamSeedDataAutoConfiguration.executeSchemaSql(dataSource, resource,
                IamSeedDataAutoConfiguration.sanitizeSchemaSqlForInstalledDatabase(sql));
    }

    private static void legacyInstallation(DataSource dataSource) throws Exception {
        install(dataSource, "db/schema-before-ctxa-prefix.sql");
    }

    @Test
    @DisplayName("A legacy installation moves to the new names and looks like a fresh one")
    void aLegacyInstallationMovesToTheNewNamesAndLooksLikeAFreshOne() throws Exception {
        DataSource legacy = inSchema(LEGACY);
        legacyInstallation(legacy);
        JdbcTemplate jdbc = new JdbcTemplate(legacy);
        jdbc.update("insert into users (username, email, password, name) values ('alice', 'alice@x.test', 'p', 'Alice')");
        jdbc.update("insert into users (username, email, password, name) values ('bob', 'bob@x.test', 'p', 'Bob')");
        jdbc.update("insert into contexa_schema_provenance (product_owner, schema_version, inventory_checksum) "
                + "values ('OSS', 'v-old', 'c'), ('HOST', 'v-old', 'c')");
        jdbc.update("insert into contexa_schema_inventory_object (product_owner, inventory_version, object_type, object_name) "
                + "values ('OSS', 'v-old', 'TABLE', 'users'), ('HOST', 'v-old', 'TABLE', 'orders')");

        ContexaSchemaPrefixMigration.Outcome outcome = new ContexaSchemaPrefixMigration(legacy).migrate();

        assertThat(outcome).isEqualTo(ContexaSchemaPrefixMigration.Outcome.MIGRATED);
        assertThat(jdbc.queryForObject("select count(*) from ctxa_users", Integer.class)).isEqualTo(2);
        assertThat(jdbc.queryForObject("select nextval('ctxa_users_id_seq')", Long.class))
                .as("the sequence continues where it was").isEqualTo(3L);
        assertThat(jdbc.queryForList("select object_name from ctxa_schema_inventory_object where product_owner = 'OSS'", String.class))
                .as("the recorded ownership names the new table").containsExactly("ctxa_users");
        assertThat(jdbc.queryForList("select object_name from ctxa_schema_inventory_object where product_owner = 'HOST'", String.class))
                .as("a table of the application is not renamed in the record").containsExactly("orders");
        assertThat(new ContexaSchemaPrefixMigration(legacy).migrate()).isEqualTo(ContexaSchemaPrefixMigration.Outcome.NOT_NEEDED);
        // The start goes on with the schema maintenance, which adds the columns that came after the move.
        IamSeedDataAutoConfiguration.applyCanonicalSchemaMaintenance(legacy, new OssSchemaMaintenanceBacklog(legacy), false);

        DataSource fresh = inSchema(FRESH);
        install(fresh, "META-INF/contexa/db/schema.sql");
        Map<String, List<String>> migrated = shape(legacy, LEGACY, RETIRED_TABLES);
        Map<String, List<String>> installed = shape(fresh, FRESH, RETIRED_TABLES);
        for (String kind : installed.keySet()) {
            List<String> missing = new ArrayList<>(installed.get(kind));
            missing.removeAll(migrated.get(kind));
            List<String> extra = new ArrayList<>(migrated.get(kind));
            extra.removeAll(installed.get(kind));
            assertThat(missing).as("the %s a fresh installation has and the migrated database lacks", kind).isEmpty();
            assertThat(extra).as("the %s the migrated database has and a fresh installation lacks", kind).isEmpty();
        }
    }

    /**
     * Tables, columns, sequences, indexes and constraints by name, for the comparison of two installations, without the
     * given tables and the columns, sequences, indexes and constraints that belong to them.
     */
    private static Map<String, List<String>> shape(DataSource dataSource, String schema, Set<String> leftOut) {
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);
        Map<String, List<String>> shape = new LinkedHashMap<>();
        shape.put("tables", kept(jdbc.query("select tablename, tablename from pg_tables where schemaname = ? order by 1",
                (row, number) -> new String[]{row.getString(1), row.getString(2)}, schema), leftOut));
        shape.put("columns", kept(jdbc.query("select table_name || '.' || column_name || ':' || data_type, table_name "
                + "from information_schema.columns where table_schema = ? order by 1",
                (row, number) -> new String[]{row.getString(1), row.getString(2)}, schema), leftOut));
        shape.put("sequences", kept(jdbc.query("select s.relname, t.relname from pg_class s "
                + "join pg_namespace n on n.oid = s.relnamespace "
                + "left join pg_depend d on d.objid = s.oid and d.classid = 'pg_class'::regclass "
                + "and d.refclassid = 'pg_class'::regclass and d.deptype in ('a', 'i') "
                + "left join pg_class t on t.oid = d.refobjid "
                + "where s.relkind = 'S' and n.nspname = ? order by 1",
                (row, number) -> new String[]{row.getString(1), row.getString(2)}, schema), leftOut));
        shape.put("indexes", cutNamesAlike(kept(jdbc.query("select indexname, tablename from pg_indexes where schemaname = ? order by 1",
                (row, number) -> new String[]{row.getString(1), row.getString(2)}, schema), leftOut)));
        shape.put("constraints", cutNamesAlike(kept(jdbc.query("select c.conname, t.relname from pg_constraint c "
                + "join pg_namespace n on n.oid = c.connamespace left join pg_class t on t.oid = c.conrelid "
                + "where n.nspname = ? order by 1",
                (row, number) -> new String[]{row.getString(1), row.getString(2)}, schema), leftOut)));
        return shape;
    }

    /** The names of the rows (name, owning table) whose table is not left out. */
    private static List<String> kept(List<String[]> rows, Set<String> leftOut) {
        return rows.stream().filter(row -> row[1] == null || !leftOut.contains(row[1])).map(row -> row[0]).toList();
    }

    /**
     * PostgreSQL cuts the names it makes itself (a unique key over several columns of a long table name) at 63
     * characters its own way, the migration keeps the cut name it found and shortens it by its own rule: such a name
     * is compared by the beginning of the table name in it, and every name still counts.
     */
    private static List<String> cutNamesAlike(List<String> names) {
        return names.stream().map(name -> name.length() > 55 ? name.substring(0, 25) : name).sorted().toList();
    }

    @Test
    @DisplayName("Tables of an application with the old names are never touched")
    void tablesOfAnApplicationWithTheOldNamesAreNeverTouched() throws Exception {
        DataSource host = inSchema(HOST);
        JdbcTemplate jdbc = new JdbcTemplate(host);
        jdbc.execute("create table users (id bigint primary key, username text)");
        jdbc.execute("create table role (id bigint primary key, name text)");
        jdbc.execute("create table audit_log (id bigint primary key, message text)");
        jdbc.update("insert into users values (1, 'host-user')");

        assertThat(new ContexaSchemaPrefixMigration(host).migrate()).isEqualTo(ContexaSchemaPrefixMigration.Outcome.NOT_CONTEXA);

        assertThat(jdbc.queryForList("select tablename from pg_tables where schemaname = ? order by 1", String.class, HOST))
                .containsExactly("audit_log", "role", "users");
        assertThat(jdbc.queryForObject("select username from users where id = 1", String.class)).isEqualTo("host-user");
    }

    @Test
    @DisplayName("A complete legacy installation beside tables with the new names stops without changing anything")
    void aCompleteLegacyInstallationBesideTablesWithTheNewNamesStopsWithoutChangingAnything() throws Exception {
        DataSource legacy = inSchema(LEGACY);
        legacyInstallation(legacy);
        JdbcTemplate jdbc = new JdbcTemplate(legacy);
        jdbc.execute("create table ctxa_users (id bigint primary key)");

        assertThatThrownBy(() -> new ContexaSchemaPrefixMigration(legacy).migrate())
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("both the former names and the ctxa_ names");

        assertThat(jdbc.queryForObject("select count(*) from pg_tables where schemaname = ? and tablename = 'users'", Integer.class, LEGACY))
                .as("nothing was renamed").isEqualTo(1);
        assertThat(jdbc.queryForObject("select count(*) from pg_tables where schemaname = ? and tablename = 'ctxa_admin_menu'", Integer.class, LEGACY))
                .isZero();
    }

    @Test
    @DisplayName("An empty database is left alone")
    void anEmptyDatabaseIsLeftAlone() throws Exception {
        DataSource empty = inSchema(FRESH);

        assertThat(new ContexaSchemaPrefixMigration(empty).migrate()).isEqualTo(ContexaSchemaPrefixMigration.Outcome.NOT_NEEDED);
        assertThat(new JdbcTemplate(empty).queryForObject("select count(*) from pg_tables where schemaname = ?", Integer.class, FRESH)).isZero();
    }

    @Test
    @DisplayName("A node waits while another holds the migration lock")
    void aNodeWaitsWhileAnotherHoldsTheMigrationLock() throws Exception {
        DataSource legacy = inSchema(LEGACY);
        legacyInstallation(legacy);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try (Connection holder = legacy.getConnection()) {
            holder.setAutoCommit(false);
            try (Statement lock = holder.createStatement()) {
                lock.execute("select pg_advisory_xact_lock(" + ContexaSchemaPrefixMigration.ADVISORY_LOCK + ")");
            }
            Future<ContexaSchemaPrefixMigration.Outcome> node = executor.submit(() -> new ContexaSchemaPrefixMigration(legacy).migrate());

            assertThatThrownBy(() -> node.get(1500, TimeUnit.MILLISECONDS))
                    .as("the node does not look at the database while another holds the lock").isInstanceOf(TimeoutException.class);
            assertThat(new JdbcTemplate(legacy).queryForObject(
                    "select count(*) from pg_tables where schemaname = ? and tablename = 'users'", Integer.class, LEGACY))
                    .as("nothing was moved while it waited").isEqualTo(1);

            holder.rollback();                                      // the other node is done: the lock goes with its transaction
            assertThat(node.get(60, TimeUnit.SECONDS)).isEqualTo(ContexaSchemaPrefixMigration.Outcome.MIGRATED);
        } finally {
            executor.shutdownNow();
        }
        assertThat(new JdbcTemplate(legacy).queryForObject(
                "select count(*) from pg_tables where schemaname = ? and tablename = 'ctxa_users'", Integer.class, LEGACY)).isEqualTo(1);
    }

    @Test
    @DisplayName("Nodes that start together move the database once and none fails")
    void nodesThatStartTogetherMoveTheDatabaseOnceAndNoneFails() throws Exception {
        DataSource legacy = inSchema(LEGACY);
        legacyInstallation(legacy);
        int nodes = 4;
        ExecutorService executor = Executors.newFixedThreadPool(nodes);
        CyclicBarrier together = new CyclicBarrier(nodes);
        try {
            List<Future<ContexaSchemaPrefixMigration.Outcome>> starts = new ArrayList<>();
            for (int node = 0; node < nodes; node++) {
                starts.add(executor.submit(() -> {
                    together.await();
                    return new ContexaSchemaPrefixMigration(legacy).migrate();
                }));
            }
            List<ContexaSchemaPrefixMigration.Outcome> outcomes = new ArrayList<>();
            for (Future<ContexaSchemaPrefixMigration.Outcome> start : starts) {
                outcomes.add(start.get(120, TimeUnit.SECONDS));              // a node that failed would throw here
            }
            assertThat(outcomes).containsExactlyInAnyOrder(ContexaSchemaPrefixMigration.Outcome.MIGRATED,
                    ContexaSchemaPrefixMigration.Outcome.NOT_NEEDED, ContexaSchemaPrefixMigration.Outcome.NOT_NEEDED,
                    ContexaSchemaPrefixMigration.Outcome.NOT_NEEDED);
        } finally {
            executor.shutdownNow();
        }
        assertThat(new JdbcTemplate(legacy).queryForObject(
                "select count(*) from pg_tables where schemaname = ? and tablename = 'ctxa_users'", Integer.class, LEGACY)).isEqualTo(1);
    }

    @Test
    @DisplayName("A cut name stays an identifier, and two cut names stay two")
    void aCutNameStaysAnIdentifierAndTwoCutNamesStayTwo() {
        String first = ContexaSchemaPrefixMigration.fit("ctxa_" + "a".repeat(80) + "_one");
        String second = ContexaSchemaPrefixMigration.fit("ctxa_" + "a".repeat(80) + "_two");

        assertThat(first).hasSizeLessThanOrEqualTo(63);
        assertThat(second).hasSizeLessThanOrEqualTo(63);
        assertThat(first).isNotEqualTo(second);
        assertThat(ContexaSchemaPrefixMigration.fit("ctxa_users")).isEqualTo("ctxa_users");
    }
}
