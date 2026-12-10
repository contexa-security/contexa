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
package io.contexa.contexacore.autonomous.audit;

import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.repository.AuditLogRepository;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.jdbc.core.ConnectionCallback;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;
import io.contexa.contexacore.verification.evidence.EvidenceSigner;

/**
 * Central audit facade - single entry point for all audit log recording.
 * Supports both async (default) and sync modes.
 */
@Slf4j
public class CentralAuditFacade {

    private final AuditLogRepository auditLogRepository;
    private final ApplicationEventPublisher eventPublisher;
    /** The category whose records are sealed (the decision records). */
    static final String SEALED_CATEGORY = "SECURITY_DECISION";
    /** PostgreSQL transaction-scoped advisory lock key serializing multi-node decision hash-chain sealing. */
    private static final long PG_AUDIT_SEAL_LOCK_KEY = 7281946201834129L;

    private final ReentrantLock sealLock = new ReentrantLock();
    private EvidenceSigner evidenceSigner;
    private volatile TransactionTemplate sealTransactionTemplate;
    private volatile JdbcOperations sealJdbcOperations;
    private volatile Boolean postgresAdvisoryLockSupported;
    private final ObjectMapper objectMapper;

    public CentralAuditFacade(AuditLogRepository auditLogRepository,
                              ApplicationEventPublisher eventPublisher,
                              ObjectMapper objectMapper) {
        this.auditLogRepository = auditLogRepository;
        this.eventPublisher = eventPublisher;
        this.objectMapper = objectMapper;
    }

    /**
     * Record audit log asynchronously via Spring event.
     * Use this for non-critical paths (authentication, authorization) to avoid latency impact.
     */
    public void recordAsync(AuditRecord record) {
        try {
            eventPublisher.publishEvent(new AuditRecordEvent(this, record));
        } catch (Exception e) {
            log.error("Failed to publish audit event: category={}, principal={}",
                    record.getEventCategory(), record.getPrincipalName(), e);
            recordSyncFallback(record);
        }
    }

    /**
     * Record audit log synchronously.
     * Use this for critical paths (AI security decisions) where immediate persistence is required.
     */
    public void recordSync(AuditRecord record) {
        try {
            String detailsJson = toJsonString(record.getDetails());
            AuditLog auditLog = record.toAuditLog(detailsJson);
            save(auditLog);
        } catch (Exception e) {
            log.error("Failed to persist audit log synchronously: category={}, principal={}",
                    record.getEventCategory(), record.getPrincipalName(), e);
        }
    }

    /**
     * Persist an AuditRecord directly (used by AuditPersistenceListener).
     */
    void persist(AuditRecord record) {
        String detailsJson = toJsonString(record.getDetails());
        AuditLog auditLog = record.toAuditLog(detailsJson);
        save(auditLog);
    }

    /**
     * The signer decision records are sealed with; without one they are saved as before and read as
     * not verifiable.
     */
    public void setEvidenceSigner(EvidenceSigner evidenceSigner) {
        this.evidenceSigner = evidenceSigner;
    }

    /**
     * Enables cross-node hash-chain serialization on PostgreSQL via a transaction-scoped advisory lock
     * ({@code pg_advisory_xact_lock}) while keeping JVM-local locking on non-PostgreSQL stores (e.g. H2).
     */
    public void setDistributedSealSupport(PlatformTransactionManager transactionManager,
                                          JdbcOperations jdbcOperations) {
        if (transactionManager == null || jdbcOperations == null) {
            this.sealTransactionTemplate = null;
            this.sealJdbcOperations = null;
            this.postgresAdvisoryLockSupported = null;
            return;
        }
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
        template.setReadOnly(false);
        this.sealTransactionTemplate = template;
        this.sealJdbcOperations = jdbcOperations;
        this.postgresAdvisoryLockSupported = null;
    }

    /**
     * Saves the record; a decision record is sealed after the decision record saved before it. The
     * records this facade saves are linked in the order it saves them.
     */
    private void save(AuditLog auditLog) {
        if (evidenceSigner == null || !SEALED_CATEGORY.equals(auditLog.getEventCategory())) {
            auditLogRepository.save(auditLog);
            return;
        }
        sealLock.lock();
        try {
            TransactionTemplate txTemplate = sealTransactionTemplate;
            JdbcOperations jdbc = sealJdbcOperations;
            if (txTemplate != null && jdbc != null && supportsPostgresAdvisoryLock(jdbc)) {
                txTemplate.executeWithoutResult(status -> {
                    jdbc.execute("SELECT pg_advisory_xact_lock(" + PG_AUDIT_SEAL_LOCK_KEY + ")");
                    sealAndPersist(auditLog);
                });
                return;
            }
            sealAndPersist(auditLog);
        } finally {
            sealLock.unlock();
        }
    }

    private void sealAndPersist(AuditLog auditLog) {
        String previous = auditLogRepository
                .findTopByEventCategoryAndRecordHashIsNotNullOrderByIdDesc(SEALED_CATEGORY)
                .map(AuditLog::getRecordHash)
                .orElse(null);
        // The time the hash covers is the one stored; a record without one gets it here, before the seal.
        if (auditLog.getTimestamp() == null) {
            auditLog.setTimestamp(LocalDateTime.now());
        }
        DecisionRecordSeal.seal(auditLog, previous, evidenceSigner);
        auditLogRepository.save(auditLog);
    }

    private boolean supportsPostgresAdvisoryLock(JdbcOperations jdbc) {
        Boolean cached = postgresAdvisoryLockSupported;
        if (cached != null) {
            return cached;
        }
        try {
            String product = jdbc.execute((ConnectionCallback<String>) connection ->
                    connection.getMetaData().getDatabaseProductName());
            if (product != null && !product.isBlank()) {
                boolean supported = product.toLowerCase(Locale.ROOT).contains("postgresql");
                postgresAdvisoryLockSupported = supported;
                return supported;
            }
            return false;
        } catch (RuntimeException e) {
            // Do not permanently cache false on a transient DB outage; retry detection on the next seal.
            log.debug("Could not detect database product for audit seal advisory lock; using local lock for this write", e);
            return false;
        }
    }

    private void recordSyncFallback(AuditRecord record) {
        try {
            String detailsJson = toJsonString(record.getDetails());
            AuditLog auditLog = record.toAuditLog(detailsJson);
            save(auditLog);
        } catch (Exception e) {
            log.error("Sync fallback also failed for audit: category={}, principal={}",
                    record.getEventCategory(), record.getPrincipalName(), e);
        }
    }

    private String toJsonString(Map<String, Object> details) {
        if (details == null || details.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(details);
        } catch (Exception e) {
            log.error("Failed to serialize audit details to JSON", e);
            return details.toString();
        }
    }
}
