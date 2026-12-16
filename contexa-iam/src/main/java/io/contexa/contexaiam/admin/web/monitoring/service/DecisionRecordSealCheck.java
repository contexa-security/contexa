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
package io.contexa.contexaiam.admin.web.monitoring.service;

import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.audit.DecisionRecordSeal;
import io.contexa.contexacore.verification.evidence.EvidenceSigner;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity.Status;
import lombok.extern.slf4j.Slf4j;
import org.springframework.lang.Nullable;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Whether a decision record is as it was sealed (VERIFIED, MISMATCH or UNVERIFIABLE), checked one way
 * for the security event log and for the dashboard's count of broken seals. The oldest kept record names a previous
 * record the audit retention deleted, which is no mismatch; a record that lost its seal, or names a key the signer never
 * held, while older records are sealed is one. A check that fails reads as not verifiable.
 */
@Slf4j
public class DecisionRecordSealCheck {

    /** The category of the records that are sealed. */
    public static final String SEALED_CATEGORY = "SECURITY_DECISION";

    private final AuditLogRepository auditLogRepository;
    private final Supplier<EvidenceSigner> signer;

    /**
     * @param auditLogRepository the store the records are in; without one no record can be verified
     * @param signer             the signer the records were signed with, read at each check; null when there is none
     */
    public DecisionRecordSealCheck(@Nullable AuditLogRepository auditLogRepository,
                                   @Nullable Supplier<EvidenceSigner> signer) {
        this.auditLogRepository = auditLogRepository;
        this.signer = signer != null ? signer : () -> null;
    }

    /** Whether the record is sealed: a decision record; any other record has no seal to check. */
    public static boolean sealed(@Nullable AuditLog record) {
        return record != null && record.getId() != null && SEALED_CATEGORY.equals(record.getEventCategory());
    }

    /** What the seal of the decision record says; at most three reads of the store. */
    public Status check(AuditLog record) {
        return checkSequential(record, null, false, false);
    }

    /**
     * Sequential id-ascending variant used by hourly batch verification: uses {@code seenRecordHashes} to verify
     * contiguous chain links in O(1) memory before falling back to DB lookups, avoiding O(N) queries per batch.
     */
    public Status checkSequential(AuditLog record, @Nullable Set<String> seenRecordHashes,
                                  boolean olderSealedKnown, boolean olderActiveKeyKnown) {
        if (auditLogRepository == null) {
            return Status.UNVERIFIABLE;
        }
        EvidenceSigner evidenceSigner = signer.get();
        try {
            return DecisionRecordSeal.evaluate(record, evidenceSigner,
                    hash -> (seenRecordHashes != null && seenRecordHashes.contains(hash))
                            || auditLogRepository.existsByRecordHash(hash),
                    kept -> olderSealedKnown
                            || auditLogRepository.existsByEventCategoryAndRecordHashIsNotNullAndIdLessThan(
                                    SEALED_CATEGORY, kept.getId()),
                    kept -> evidenceSigner != null && (olderActiveKeyKnown
                            || auditLogRepository.existsByEventCategoryAndSignatureKeyIdAndIdLessThan(
                                    SEALED_CATEGORY, evidenceSigner.activeKeyId(), kept.getId())));
        } catch (RuntimeException e) {
            log.error("Integrity check failed for audit log {}", record.getId(), e);
            return Status.UNVERIFIABLE;
        }
    }

    /**
     * Checks an ascending batch of sealed decision records for structural chain anomalies that per-row hash existence
     * cannot detect alone: non-monotonic IDs, mixed non-sealed categories, missing hashes after a sealed ancestor, and
     * chain forks (two records claiming the same non-blank {@code previousRecordHash}).
     */
    public Status checkChain(@Nullable List<AuditLog> records) {
        if (records == null || records.isEmpty()) {
            return Status.VERIFIED;
        }
        Set<String> seenHashes = new HashSet<>();
        Set<String> claimedPrevious = new HashSet<>();
        Long lastId = null;
        boolean sawSealed = false;
        boolean olderActiveKey = false;
        EvidenceSigner evidenceSigner = signer.get();
        String activeKeyId = evidenceSigner != null ? evidenceSigner.activeKeyId() : null;
        for (AuditLog record : records) {
            if (record == null || !sealed(record)) {
                return Status.MISMATCH;
            }
            if (lastId != null && record.getId() <= lastId) {
                return Status.MISMATCH;
            }
            lastId = record.getId();
            String hash = record.getRecordHash();
            String prev = record.getPreviousRecordHash();
            if (sawSealed && (hash == null || hash.isBlank())) {
                return Status.MISMATCH;
            }
            if (prev != null && !prev.isBlank() && !claimedPrevious.add(prev)) {
                return Status.MISMATCH;
            }
            if (sawSealed && prev != null && !prev.isBlank() && !seenHashes.contains(prev)) {
                if (auditLogRepository == null || !auditLogRepository.existsByRecordHash(prev)) {
                    return Status.MISMATCH;
                }
            }
            Status rowStatus = checkSequential(record, seenHashes, sawSealed, olderActiveKey);
            if (rowStatus != Status.VERIFIED) {
                return rowStatus;
            }
            if (hash != null && !hash.isBlank()) {
                seenHashes.add(hash);
                sawSealed = true;
            }
            if (activeKeyId != null && activeKeyId.equals(record.getSignatureKeyId())) {
                olderActiveKey = true;
            }
        }
        return Status.VERIFIED;
    }
}
