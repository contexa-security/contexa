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
package io.contexa.autoconfigure.core;

import com.zaxxer.hikari.HikariDataSource;
import io.contexa.autoconfigure.core.autonomous.CoreAutonomousAutoConfiguration;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.store.ContexaStores;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRedisRepository;
import io.contexa.contexacore.properties.SecurityKafkaProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.mock.env.MockEnvironment;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Phase 2 regression suite for contexa-autoconfigure covering B-11 (distributed Hikari defaults + Kafka 12 partitions)
 * and B-03 real PostgreSQL fallback query preventing cross-replica CHALLENGE Fail-Open during Redis outage.
 */
class Phase2DistributedDefaultsWiringTest {

    @Test
    @DisplayName("B-11: Distributed mode sizes unset Hikari pool to 16/4 while standalone keeps 48 and explicit overrides win")
    void b11DistributedPoolDefaultsAndKafkaPartitions() throws Exception {
        // Standalone default stays 48
        CoreDataAutoConfiguration standaloneCfg = new CoreDataAutoConfiguration();
        standaloneCfg.setEnvironment(new MockEnvironment().withProperty("contexa.infrastructure.mode", "standalone"));
        ContexaDataSourceProperties standaloneProps = postgresProps();
        try (AutoCloseable ds = (AutoCloseable) standaloneCfg.contexaDataSource(standaloneProps, new ContexaStores())) {
            HikariDataSource hikari = ((DataSource) ds).unwrap(HikariDataSource.class);
            assertThat(hikari.getMaximumPoolSize()).isEqualTo(48);
        }

        // Distributed unset defaults to 16 / 4 (both CoreData and ContexaOwnedDataSource)
        CoreDataAutoConfiguration distCfg = new CoreDataAutoConfiguration();
        distCfg.setEnvironment(new MockEnvironment().withProperty("contexa.infrastructure.mode", "distributed"));
        ContexaDataSourceProperties distProps = postgresProps();
        try (AutoCloseable ds = (AutoCloseable) distCfg.contexaDataSource(distProps, new ContexaStores())) {
            HikariDataSource hikari = ((DataSource) ds).unwrap(HikariDataSource.class);
            assertThat(hikari.getMaximumPoolSize()).isEqualTo(16);
            assertThat(hikari.getMinimumIdle()).isEqualTo(4);
        }

        ContexaOwnedDataSourceAutoConfiguration ownedDistCfg = new ContexaOwnedDataSourceAutoConfiguration();
        ownedDistCfg.setEnvironment(new MockEnvironment()
                .withProperty("contexa.infrastructure.mode", "distributed")
                .withProperty("contexa.datasource.hikari.minimum-idle", "20"));
        ContexaDataSourceProperties ownedProps = postgresProps();
        ownedProps.getHikari().setMinimumIdle(20);
        try (AutoCloseable ds = (AutoCloseable) ownedDistCfg.contexaOwnedDataSource(ownedProps)) {
            HikariDataSource hikari = ((DataSource) ds).unwrap(HikariDataSource.class);
            assertThat(hikari.getMaximumPoolSize()).isEqualTo(16);
            assertThat(hikari.getMinimumIdle()).isEqualTo(16);
        }

        // Distributed explicit property respected
        CoreDataAutoConfiguration customCfg = new CoreDataAutoConfiguration();
        customCfg.setEnvironment(new MockEnvironment()
                .withProperty("contexa.infrastructure.mode", "distributed")
                .withProperty("contexa.datasource.hikari.maximum-pool-size", "24"));
        ContexaDataSourceProperties customProps = postgresProps();
        customProps.getHikari().setMaximumPoolSize(24);
        try (AutoCloseable ds = (AutoCloseable) customCfg.contexaDataSource(customProps, new ContexaStores())) {
            HikariDataSource hikari = ((DataSource) ds).unwrap(HikariDataSource.class);
            assertThat(hikari.getMaximumPoolSize()).isEqualTo(24);
        }

        // Kafka default event partitions raised to 12 for multi-node consumer balance
        SecurityKafkaProperties kafkaProps = new SecurityKafkaProperties();
        assertThat(kafkaProps.getTopic().getEventPartitions()).isEqualTo(12);

        // Verify canonical schema DDL extraction works on test classpath
        assertThat(canonicalFallbackDdl()).hasSizeGreaterThanOrEqualTo(20);
    }

    private static final String B03_TEST_SCHEMA = "phase2_b03_fallback_test";

    @Test
    @DisplayName("B-03 (Real PostgreSQL): Cold replica resolves active CHALLENGE from PostgreSQL during Redis outage")
    void b03RealPostgresActiveRestrictionFallbackDuringRedisOutage() throws Exception {
        String dbUrl = System.getenv("CONTEXA_TEST_DB_URL");
        String dbUser = System.getenv("CONTEXA_TEST_DB_USERNAME");
        String dbPass = System.getenv("CONTEXA_TEST_DB_PASSWORD");
        assumeTrue(dbUrl != null && !dbUrl.isBlank() && dbUser != null && !dbUser.isBlank() && dbPass != null,
                "CONTEXA_TEST_DB_* not configured");
        SingleConnectionDataSource ds;
        JdbcTemplate jdbc;
        try {
            Connection connection = DriverManager.getConnection(dbUrl, dbUser, dbPass);
            ds = new SingleConnectionDataSource(connection, true);
            jdbc = new JdbcTemplate(ds);
            Integer one = jdbc.queryForObject("SELECT 1", Integer.class);
            assumeTrue(Integer.valueOf(1).equals(one), "PostgreSQL unreachable");
        } catch (Exception unavailable) {
            assumeTrue(false, "PostgreSQL unavailable: " + unavailable.getMessage());
            return;
        }

        String obsId = "p2-b03-" + UUID.randomUUID();
        String obsResolvedBlockId = "p2-b03-blk-" + UUID.randomUUID();
        String obsAgentEscalateId = "p2-b03-agt-" + UUID.randomUUID();
        String outcomeId = "p2-b03-out-" + UUID.randomUUID();
        String userId = "p2b03-user-" + UUID.randomUUID().toString().substring(0, 8);
        String resolvedBlockUser = "p2b03-rel-" + UUID.randomUUID().toString().substring(0, 8);
        String confId = "p2-b03-conf-" + UUID.randomUUID().toString().substring(0, 8);
        String agentId = "svc_agt_b03_" + UUID.randomUUID().toString().substring(0, 6);
        String agentEscId = "svc_agt_esc_" + UUID.randomUUID().toString().substring(0, 6);
        String agentSubjectKey = userId + "::agent::" + agentId;
        String agentEscSubjectKey = userId + "::agent::" + agentEscId;
        try {
            jdbc.execute("DROP SCHEMA IF EXISTS " + B03_TEST_SCHEMA + " CASCADE");
            jdbc.execute("CREATE SCHEMA " + B03_TEST_SCHEMA);
            jdbc.execute("SET search_path TO " + B03_TEST_SCHEMA);
            for (String ddl : canonicalFallbackDdl()) {
                jdbc.execute(ddl);
            }
            jdbc.update("INSERT INTO ctxa_ai_security_decision_observation "
                            + "(observation_id, user_id, actor_kind, final_action, decision_boundary_mode, created_at, decided_at) "
                            + "VALUES (?, ?, 'HUMAN', 'CHALLENGE', 'ENFORCE', ?, ?)",
                    obsId, userId, Timestamp.from(Instant.now()), Timestamp.from(Instant.now()));
            jdbc.update("INSERT INTO ctxa_ai_security_decision_observation "
                            + "(observation_id, user_id, actor_kind, final_action, decision_boundary_mode, created_at, decided_at) "
                            + "VALUES (?, ?, 'HUMAN', 'BLOCK', 'ENFORCE', ?, ?)",
                    obsResolvedBlockId, resolvedBlockUser, Timestamp.from(Instant.now()), Timestamp.from(Instant.now()));
            jdbc.update("INSERT INTO ctxa_ai_security_decision_observation "
                            + "(observation_id, user_id, actor_kind, final_action, decision_boundary_mode, metadata_json, created_at, decided_at) "
                            + "VALUES (?, ?, 'AGENT', 'ESCALATE', 'ENFORCE', ?, ?, ?)",
                    obsAgentEscalateId, userId, "{\"agentId\":\"" + agentEscId + "\"}",
                    Timestamp.from(Instant.now()), Timestamp.from(Instant.now()));
            jdbc.update("INSERT INTO ctxa_agent_confirmation "
                            + "(confirmation_id, tenant_key, subject_kind, user_id, agent_id, subject_key, recipient_id, "
                            + "request_hash, request_method, request_target, trigger_kind, status, created_at, expires_at) "
                            + "VALUES (?, '', 'DELEGATED_AGENT', ?, ?, ?, ?, 'hash-b03', 'GET', '/api/test', "
                            + "'DECISION_CHALLENGE', 'PENDING', ?, ?)",
                    confId, userId, agentId, agentSubjectKey, userId,
                    Timestamp.from(Instant.now()), Timestamp.from(Instant.now().plusSeconds(600)));

            @SuppressWarnings("unchecked")
            RedisTemplate<String, Object> failingObj = mock(RedisTemplate.class);
            StringRedisTemplate failingStr = mock(StringRedisTemplate.class);
            when(failingStr.execute(any(), any(), any(), any(), any(Object[].class)))
                    .thenThrow(new RedisConnectionFailureException("simulated Redis outage"));
            when(failingStr.opsForValue()).thenThrow(new RedisConnectionFailureException("simulated Redis outage"));

            ZeroTrustActionRedisRepository repo = new ZeroTrustActionRedisRepository(failingObj, failingStr);
            repo.setBlockRecord(uid -> false);
            repo.setActiveRestrictionRecord(uid -> CoreAutonomousAutoConfiguration.lookupActiveRestrictionInDatabase(
                    jdbc, uid, repo.challengeValidity(), repo.escalateValidity()));

            // 1) Cold replica resolves active human CHALLENGE, agent PENDING CHALLENGE, and agent ESCALATE
            assertThat(repo.getCurrentAction(userId, "ctx-cold")).isEqualTo(ZeroTrustAction.CHALLENGE);
            assertThat(repo.getCurrentAction(agentSubjectKey, "ctx-cold")).isEqualTo(ZeroTrustAction.CHALLENGE);
            assertThat(repo.getCurrentAction(agentEscSubjectKey, "ctx-cold")).isEqualTo(ZeroTrustAction.ESCALATE);

            // 1b) Prefix substring agentId (e.g., svc_agt_esc_xxx without trailing char) and blank agentId must NOT cross-match
            String prefixAgentSubjectKey = userId + "::agent::" + agentEscId.substring(0, agentEscId.length() - 1);
            assertThat(repo.getCurrentAction(prefixAgentSubjectKey, "ctx-cold"))
                    .isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
            assertThat(repo.getCurrentAction(userId + "::agent::", "ctx-cold"))
                    .isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);

            // 1c) Uppercase stored row is still resolved when caller passes lowercase normalized key
            String upperUserId = "P2B03UPPER_" + UUID.randomUUID().toString().substring(0, 6).toUpperCase();
            String obsUpperId = "p2-b03-up-" + UUID.randomUUID();
            try {
                jdbc.update("INSERT INTO ctxa_ai_security_decision_observation "
                                + "(observation_id, user_id, actor_kind, final_action, decision_boundary_mode, created_at, decided_at) "
                                + "VALUES (?, ?, 'HUMAN', 'CHALLENGE', 'ENFORCE', ?, ?)",
                        obsUpperId, upperUserId, Timestamp.from(Instant.now()), Timestamp.from(Instant.now()));
                assertThat(repo.getCurrentAction(upperUserId.toLowerCase(), "ctx-cold"))
                        .isEqualTo(ZeroTrustAction.CHALLENGE);
            } finally {
                jdbc.update("DELETE FROM ctxa_ai_security_decision_observation WHERE observation_id = ?", obsUpperId);
            }

            // 2) Historical BLOCK observation whose ctxa_blocked_user record was resolved must NOT resurrect BLOCK
            assertThat(repo.getCurrentAction(resolvedBlockUser, "ctx-cold")).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);

            // 3) CHALLENGE that already passed step-up (CHALLENGE_PASSED in ctxa_zt_decision_outcome) must NOT resurrect
            jdbc.update("INSERT INTO ctxa_zt_decision_outcome "
                            + "(outcome_id, observation_id, user_id, outcome_kind, occurred_at, created_at) "
                            + "VALUES (?, ?, ?, 'CHALLENGE_PASSED', ?, ?)",
                    outcomeId, obsId, userId, Timestamp.from(Instant.now()), Timestamp.from(Instant.now()));
            ZeroTrustAction afterPass = CoreAutonomousAutoConfiguration.lookupActiveRestrictionInDatabase(
                    jdbc, userId, repo.challengeValidity(), repo.escalateValidity());
            assertThat(afterPass).isNull();
        } finally {
            try {
                jdbc.execute("DROP SCHEMA IF EXISTS " + B03_TEST_SCHEMA + " CASCADE");
            } finally {
                ds.destroy();
            }
        }
    }

    private static List<String> canonicalFallbackDdl() throws Exception {
        String schema = new ClassPathResource("META-INF/contexa/db/schema.sql")
                .getContentAsString(StandardCharsets.UTF_8);
        List<String> statements = new ArrayList<>();
        for (String table : List.of(
                "ctxa_agent_registration",
                "ctxa_agent_confirmation",
                "ctxa_ai_security_decision_observation",
                "ctxa_zt_decision_outcome")) {
            Matcher create = Pattern.compile("(?is)create\\s+table\\s+if\\s+not\\s+exists\\s+" + table + "\\b.*?\\r?\\n\\);")
                    .matcher(schema);
            assertThat(create.find()).as("CREATE TABLE for " + table).isTrue();
            statements.add(create.group().replace(";", ""));

            Matcher alters = Pattern.compile("(?is)alter\\s+table\\s+" + table + "\\b[^;]*;")
                    .matcher(schema);
            while (alters.find()) {
                statements.add(alters.group().replace(";", ""));
            }

            Matcher indexes = Pattern.compile("(?is)create\\s+(?:unique\\s+)?index\\s+if\\s+not\\s+exists\\s+\\S+\\s+on\\s+" + table + "\\b[^;]*;")
                    .matcher(schema);
            while (indexes.find()) {
                statements.add(indexes.group().replace(";", ""));
            }
        }
        return statements;
    }

    private static ContexaDataSourceProperties postgresProps() {
        ContexaDataSourceProperties props = new ContexaDataSourceProperties();
        props.setUrl("jdbc:postgresql://127.0.0.1:1/contexa");
        props.setDriverClassName("org.postgresql.Driver");
        return props;
    }
}
