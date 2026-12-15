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

import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.audit.DecisionRecordSeal;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity.Status;
import io.contexa.contexaiam.admin.web.dashboard.DashboardHourlyStats;
import io.contexa.contexaiam.admin.web.dashboard.DashboardQueries;
import io.contexa.contexaiam.admin.web.monitoring.service.DecisionRecordSealCheck;
import io.contexa.contexaiam.testsupport.PostgresTestDatabase;
import jakarta.persistence.EntityManager;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.jpa.repository.support.JpaRepositoryFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.orm.jpa.JpaTransactionManager;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.SharedEntityManagerCreator;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A decision record the audit facade seals and the store writes through JPA reads as sealed. The record's time is
 * the one its hash covers: the store keeps it as the record states it (to the microsecond) and does not set it to the
 * time of the write. Previously the auditing listener set it again on persist and every record read as a mismatch.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class DecisionRecordSealPersistPostgresTest {

    private static PostgresTestDatabase database;
    private static JdbcTemplate jdbc;
    private static LocalContainerEntityManagerFactoryBean entityManagers;
    private static TransactionTemplate transactions;
    private static AuditLogRepository auditLog;

    @BeforeAll
    static void theCanonicalSchemaWithJpa() throws Exception {
        database = PostgresTestDatabase.empty();
        jdbc = database.jdbcTemplate();
        IamSeedDataAutoConfiguration.executeSchemaSql(database.dataSource(), "META-INF/contexa/db/schema.sql",
                IamSeedDataAutoConfiguration.sanitizeSchemaSqlForInstalledDatabase(
                        new ClassPathResource("META-INF/contexa/db/schema.sql").getContentAsString(StandardCharsets.UTF_8)));
        entityManagers = new LocalContainerEntityManagerFactoryBean();
        entityManagers.setDataSource(database.dataSource());
        entityManagers.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        entityManagers.setPersistenceUnitName("contexa-decision-seal");
        entityManagers.setPackagesToScan("io.contexa.contexacommon.entity", "io.contexa.contexaiam.domain.entity");
        entityManagers.setJpaPropertyMap(Map.of(
                "hibernate.physical_naming_strategy",
                "org.hibernate.boot.model.naming.CamelCaseToUnderscoresNamingStrategy",
                "hibernate.implicit_naming_strategy",
                "org.springframework.boot.hibernate.SpringImplicitNamingStrategy"));
        entityManagers.afterPropertiesSet();
        transactions = new TransactionTemplate(new JpaTransactionManager(entityManagers.getObject()));
        EntityManager entityManager = SharedEntityManagerCreator.createSharedEntityManager(entityManagers.getObject());
        auditLog = new JpaRepositoryFactory(entityManager).getRepository(AuditLogRepository.class);
    }

    @AfterAll
    static void close() {
        if (entityManagers != null) {
            entityManagers.destroy();
        }
        if (database != null) {
            database.close();
        }
    }

    @Test
    void decisionRecordsSavedThroughTheFacadeReadAsSealedAndTheDashboardCountsNoBrokenSeal() throws Exception {
        jdbc.update("truncate table ctxa_audit_log, ctxa_dashboard_seal_hourly restart identity cascade");
        HmacEvidenceSigner signer = new HmacEvidenceSigner(Map.of("k1", "0123456789abcdef0123456789abcdef"
                .getBytes(StandardCharsets.UTF_8)), "k1");
        CentralAuditFacade facade = new CentralAuditFacade(auditLog, event -> {
        }, ContexaJsonMappers.mapper());
        facade.setEvidenceSigner(signer);
        LocalDateTime decided = LocalDateTime.now().minusSeconds(3);

        for (int i = 0; i < 3; i++) {
            AuditRecord record = AuditRecord.builder()
                    .timestamp(decided.plusNanos(123_456_789L * (i + 1)))
                    .principalName("alice")
                    .resourceIdentifier("/api/orders/" + i)
                    .eventCategory(AuditEventCategory.SECURITY_DECISION)
                    .action("DECIDE")
                    .decision("ALLOW")
                    .reason("as decided")
                    .build();
            // the decision is written a moment after it was made, as the pipeline writes it
            Thread.sleep(20L);
            transactions.executeWithoutResult(status -> facade.recordSync(record));
        }

        List<AuditLog> stored = transactions.execute(status -> auditLog.findAll().stream()
                .sorted(Comparator.comparing(AuditLog::getId)).toList());
        assertThat(stored).hasSize(3);
        assertThat(stored).extracting(AuditLog::getTimestamp).containsExactly(
                decided.plusNanos(123_456_789L).truncatedTo(ChronoUnit.MICROS),
                decided.plusNanos(246_913_578L).truncatedTo(ChronoUnit.MICROS),
                decided.plusNanos(370_370_367L).truncatedTo(ChronoUnit.MICROS));
        assertThat(stored.get(0).getPreviousRecordHash()).isNull();
        assertThat(stored.get(1).getPreviousRecordHash()).isEqualTo(stored.get(0).getRecordHash());
        assertThat(stored.get(2).getPreviousRecordHash()).isEqualTo(stored.get(1).getRecordHash());
        List<String> hashes = stored.stream().map(AuditLog::getRecordHash).toList();
        assertThat(stored).extracting(record -> DecisionRecordSeal.evaluate(record, signer, hashes::contains))
                .containsExactly(Status.VERIFIED, Status.VERIFIED, Status.VERIFIED);

        // The dashboard's hourly pass over the records' hour, once the hour is over.
        Instant afterTheHour = decided.atZone(ZoneId.systemDefault()).toInstant()
                .truncatedTo(ChronoUnit.HOURS).plus(Duration.ofHours(2));
        Clock clock = Clock.fixed(afterTheHour, ZoneOffset.UTC);
        new DashboardHourlyStats(() -> jdbc, auditLog, new DecisionRecordSealCheck(auditLog, () -> signer), null, clock)
                .rebuildOnce();
        assertThat(jdbc.queryForObject("select coalesce(sum(checked), 0) from ctxa_dashboard_seal_hourly", Long.class))
                .isEqualTo(3L);
        assertThat(new DashboardQueries(() -> jdbc).sealMismatches(afterTheHour.minus(Duration.ofDays(1)),
                afterTheHour)).isZero();
    }

    /** A record that states no time is given the time it is stored at, as before. */
    @Test
    void aRecordWithoutATimeIsGivenTheTimeOfTheWrite() {
        LocalDateTime before = LocalDateTime.now().minusSeconds(1);
        AuditLog saved = transactions.execute(status -> auditLog.save(AuditLog.builder()
                .principalName("bob").resourceIdentifier("/api/none").decision("ALLOW").eventCategory("ADMIN_CHANGE")
                .build()));

        assertThat(saved.getTimestamp()).isAfter(before);
    }

    @Test
    void v2RoundTripCoversNetworkFieldsAcrossOversizedInputsAndDetectsSqlTampering() {
        jdbc.update("truncate table ctxa_audit_log, ctxa_dashboard_seal_hourly, ctxa_dashboard_seal_mismatch restart identity cascade");
        HmacEvidenceSigner signer = new HmacEvidenceSigner(Map.of("k1", "0123456789abcdef0123456789abcdef"
                .getBytes(StandardCharsets.UTF_8)), "k1");
        CentralAuditFacade facade = new CentralAuditFacade(auditLog, event -> {
        }, ContexaJsonMappers.mapper());
        facade.setEvidenceSigner(signer);
        LocalDateTime decided = LocalDateTime.now().minusSeconds(5).truncatedTo(ChronoUnit.MICROS);

        AuditRecord record = AuditRecord.builder()
                .timestamp(decided)
                .tenantId("tenant-a")
                .principalName("alice")
                .resourceIdentifier("/api/orders/42")
                .eventCategory(AuditEventCategory.SECURITY_DECISION)
                .eventSource("CORE-" + "x".repeat(60))
                .action("SECURITY_DECISION")
                .decision("ALLOW")
                .reason("fits baseline")
                .clientIp("2001:0db8:85a3:0000:0000:8a2e:0370:7334, 198.51.100.1")
                .sessionId("RAW-SESSION-ID-999")
                .userAgent("Mozilla/5.0 " + "a".repeat(600))
                .httpMethod("POST")
                .requestUri("/api/orders/42")
                .build();
        transactions.executeWithoutResult(status -> facade.recordSync(record));

        AuditLog stored = transactions.execute(status -> auditLog.findAll()).get(0);
        assertThat(stored.getClientIp()).hasSize(45);
        assertThat(stored.getUserAgent()).hasSize(512);
        assertThat(stored.getEventSource()).hasSize(50);
        assertThat(stored.getSessionId()).startsWith("sid-");
        assertThat(DecisionRecordSeal.evaluate(stored, signer, hash -> hash.equals(stored.getRecordHash())))
                .isEqualTo(Status.VERIFIED);

        jdbc.update("update ctxa_audit_log set client_ip = '198.51.100.99' where id = ?", stored.getId());
        AuditLog tamperedIp = transactions.execute(status -> auditLog.findById(stored.getId()).orElseThrow());
        assertThat(DecisionRecordSeal.evaluate(tamperedIp, signer, hash -> hash.equals(stored.getRecordHash())))
                .isEqualTo(Status.MISMATCH);

        Instant afterTheHour = decided.atZone(ZoneId.systemDefault()).toInstant()
                .truncatedTo(ChronoUnit.HOURS).plus(Duration.ofHours(2));
        new DashboardHourlyStats(() -> jdbc, auditLog, new DecisionRecordSealCheck(auditLog, () -> signer), null,
                Clock.fixed(afterTheHour, ZoneOffset.UTC)).rebuildOnce();
        assertThat(new DashboardQueries(() -> jdbc).sealMismatches(afterTheHour.minus(Duration.ofDays(1)),
                afterTheHour)).isEqualTo(1L);
    }

    @Test
    void legacyV1RowPersistedInPostgresVerifiesAlongsideSubsequentV2Row() throws Exception {
        jdbc.update("truncate table ctxa_audit_log, ctxa_dashboard_seal_hourly, ctxa_dashboard_seal_mismatch restart identity cascade");
        HmacEvidenceSigner signer = new HmacEvidenceSigner(Map.of("k1", "0123456789abcdef0123456789abcdef"
                .getBytes(StandardCharsets.UTF_8)), "k1");
        LocalDateTime v1Time = LocalDateTime.now().minusSeconds(10).truncatedTo(ChronoUnit.MICROS);
        String[] v1Fields = {
                "ctxa.decision-record.v1",
                "tenant-a", "alice", v1Time.toString(), "SECURITY_DECISION",
                "DECIDE", "ALLOW", "legacy", null, null,
                "/api/legacy", null, null, null,
                null, null, null, null,
                null, null, null, null,
                null, null
        };
        String v1Hash = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                .digest(ContexaJsonMappers.mapper().writeValueAsString(Arrays.asList(v1Fields))
                        .getBytes(StandardCharsets.UTF_8)));
        String v1Sig = signer.sign(v1Hash);
        jdbc.update("insert into ctxa_audit_log (timestamp, tenant_id, principal_name, resource_identifier, "
                        + "event_category, action, decision, reason, client_ip, session_id, user_agent, "
                        + "record_hash, previous_record_hash, signature_key_id, record_signature) "
                        + "values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                Timestamp.valueOf(v1Time), "tenant-a", "alice", "/api/legacy",
                "SECURITY_DECISION", "DECIDE", "ALLOW", "legacy", "192.0.2.1", "sid-0123456789abcdef01234567", "LegacyUA",
                v1Hash, null, "k1", v1Sig);

        CentralAuditFacade facade = new CentralAuditFacade(auditLog, event -> {
        }, ContexaJsonMappers.mapper());
        facade.setEvidenceSigner(signer);
        transactions.executeWithoutResult(status -> facade.recordSync(AuditRecord.builder()
                .timestamp(v1Time.plusSeconds(1))
                .tenantId("tenant-a")
                .principalName("alice")
                .resourceIdentifier("/api/new")
                .eventCategory(AuditEventCategory.SECURITY_DECISION)
                .action("DECIDE")
                .decision("BLOCK")
                .reason("v2")
                .clientIp("192.0.2.2")
                .sessionId("RAW-SESSION-2")
                .userAgent("ModernUA")
                .build()));

        List<AuditLog> stored = transactions.execute(status -> auditLog.findAll().stream()
                .sorted(Comparator.comparing(AuditLog::getId)).toList());
        assertThat(stored).hasSize(2);
        assertThat(stored.get(0).getRecordHash()).isEqualTo(v1Hash);
        assertThat(stored.get(1).getPreviousRecordHash()).isEqualTo(v1Hash);
        List<String> hashes = stored.stream().map(AuditLog::getRecordHash).toList();
        DecisionRecordSealCheck check = new DecisionRecordSealCheck(auditLog, () -> signer);
        List<Status> checked = transactions.execute(status -> stored.stream().map(check::check).toList());
        assertThat(checked).containsExactly(Status.VERIFIED, Status.VERIFIED);
        assertThat(DecisionRecordSeal.evaluate(stored.get(0), signer, hashes::contains)).isEqualTo(Status.VERIFIED);
        assertThat(DecisionRecordSeal.evaluate(stored.get(1), signer, hashes::contains)).isEqualTo(Status.VERIFIED);
    }
}
