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

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/** Verifies v2 decision-record sealing coverage, legacy v1 compatibility, and downgrade-attack resistance. */
class DecisionRecordSealTest {

    private static final String K1 = Base64.getEncoder()
            .encodeToString("k1-0123456789abcdef0123456789abcd".getBytes(StandardCharsets.UTF_8));
    private static final String K2 = Base64.getEncoder()
            .encodeToString("k2-fedcba9876543210fedcba98765432".getBytes(StandardCharsets.UTF_8));
    private static final LocalDateTime AT = LocalDateTime.of(2026, 12, 15, 10, 0, 0, 123_456_789);

    @Test
    @DisplayName("v2 seal detects tampering on every network and request metadata field")
    void v2SealDetectsTamperingOnEveryNetworkAndRequestMetadataField() {
        HmacEvidenceSigner signer = HmacEvidenceSigner.of(Map.of("k1", K1), "k1");
        List<Consumer<AuditLog>> mutations = List.of(
                record -> record.setClientIp("10.0.0.99"),
                record -> record.setClientIp(null),
                record -> record.setSessionId("sid-ffffffffffffffffffffffff"),
                record -> record.setSessionId(null),
                record -> record.setUserAgent("Mozilla/5.0 Tampered"),
                record -> record.setUserAgent(""),
                record -> record.setHttpMethod("GET"),
                record -> record.setRequestUri("/api/orders/other"),
                record -> record.setEventSource("FORGED"));

        for (Consumer<AuditLog> mutation : mutations) {
            AuditLog record = sampleRecord();
            DecisionRecordSeal.seal(record, null, signer);
            assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true)).isEqualTo(Status.VERIFIED);

            mutation.accept(record);
            assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true)).isEqualTo(Status.MISMATCH);
        }
    }

    @Test
    @DisplayName("v2 seal distinguishes null from empty string on nullable network fields")
    void v2SealDistinguishesNullFromEmptyString() {
        HmacEvidenceSigner signer = HmacEvidenceSigner.of(Map.of("k1", K1), "k1");
        AuditLog record = sampleRecord();
        record.setClientIp(null);
        record.setUserAgent(null);
        record.setSessionId(null);
        DecisionRecordSeal.seal(record, null, signer);
        assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true)).isEqualTo(Status.VERIFIED);

        record.setClientIp("");
        assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true)).isEqualTo(Status.MISMATCH);
    }

    @Test
    @DisplayName("Legacy v1 signed records stay verifiable and chain seamlessly into v2 records")
    void legacyV1SignedRecordsStayVerifiableAndChainIntoV2() {
        HmacEvidenceSigner signer = HmacEvidenceSigner.of(Map.of("k1", K1), "k1");
        AuditLog legacyV1 = sampleRecord();
        sealAsV1(legacyV1, null, signer);

        AuditLog nextV2 = sampleRecord();
        nextV2.setDecision("BLOCK");
        DecisionRecordSeal.seal(nextV2, legacyV1.getRecordHash(), signer);

        Set<String> kept = Set.of(legacyV1.getRecordHash(), nextV2.getRecordHash());
        assertThat(legacyV1.getRecordHash()).isNotEqualTo(DecisionRecordSeal.recordHash(legacyV1));
        assertThat(DecisionRecordSeal.evaluate(legacyV1, signer, kept::contains)).isEqualTo(Status.VERIFIED);
        assertThat(DecisionRecordSeal.evaluate(nextV2, signer, kept::contains)).isEqualTo(Status.VERIFIED);

        // Removing the v1 predecessor while an older sealed record exists breaks the v2 link.
        assertThat(DecisionRecordSeal.evaluate(nextV2, signer, hash -> hash.equals(nextV2.getRecordHash()),
                olderKept -> true)).isEqualTo(Status.MISMATCH);

        // Tampering with a v1-covered field on a legacy record still fails verification.
        legacyV1.setDecision("BLOCK");
        assertThat(DecisionRecordSeal.evaluate(legacyV1, signer, kept::contains)).isEqualTo(Status.MISMATCH);
    }

    @Test
    @DisplayName("Downgrading a tampered v2 record to a v1 or recomputed v2 hash fails signature verification")
    void downgradingTamperedV2RecordFailsSignatureVerification() {
        HmacEvidenceSigner signer = HmacEvidenceSigner.of(Map.of("k1", K1), "k1");
        AuditLog record = sampleRecord();
        DecisionRecordSeal.seal(record, null, signer);

        record.setClientIp("198.51.100.77");
        record.setRecordHash(DecisionRecordSeal.recordHashV1(record));
        assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true, older -> true, older -> true))
                .as("recomputing v1 hash without signing key must fail")
                .isEqualTo(Status.MISMATCH);

        record.setRecordHash(DecisionRecordSeal.recordHash(record));
        assertThat(DecisionRecordSeal.evaluate(record, signer, hash -> true, older -> true, older -> true))
                .as("recomputing v2 hash without signing key must fail")
                .isEqualTo(Status.MISMATCH);
    }

    @Test
    @DisplayName("Key rotation preserves verification of both v1 and v2 records signed under retained keys")
    void keyRotationPreservesV1AndV2Verification() {
        HmacEvidenceSigner initial = HmacEvidenceSigner.of(Map.of("k1", K1), "k1");
        AuditLog v1 = sampleRecord();
        sealAsV1(v1, null, initial);
        AuditLog v2Old = sampleRecord();
        DecisionRecordSeal.seal(v2Old, v1.getRecordHash(), initial);

        Map<String, String> rotatedKeys = new LinkedHashMap<>();
        rotatedKeys.put("k1", K1);
        rotatedKeys.put("k2", K2);
        HmacEvidenceSigner rotated = HmacEvidenceSigner.of(rotatedKeys, "k2");
        AuditLog v2New = sampleRecord();
        DecisionRecordSeal.seal(v2New, v2Old.getRecordHash(), rotated);

        Set<String> kept = Set.of(v1.getRecordHash(), v2Old.getRecordHash(), v2New.getRecordHash());
        assertThat(DecisionRecordSeal.evaluate(v1, rotated, kept::contains)).isEqualTo(Status.VERIFIED);
        assertThat(DecisionRecordSeal.evaluate(v2Old, rotated, kept::contains)).isEqualTo(Status.VERIFIED);
        assertThat(DecisionRecordSeal.evaluate(v2New, rotated, kept::contains)).isEqualTo(Status.VERIFIED);
    }

    @Test
    @DisplayName("AuditRecord.toAuditLog truncates newly sealed fields to schema column bounds and redacts sessionId")
    void auditRecordTruncatesSealedFieldsToColumnBounds() {
        AuditLog log = AuditRecord.builder()
                .timestamp(AT)
                .principalName("alice")
                .resourceIdentifier("/api/orders/1")
                .decision("ALLOW")
                .eventCategory(AuditEventCategory.SECURITY_DECISION)
                .clientIp("2001:0db8:85a3:0000:0000:8a2e:0370:7334, 10.0.0.1, 10.0.0.2")
                .sessionId("RAW-SESSION-TOKEN-1234567890")
                .userAgent("u".repeat(700))
                .httpMethod("CUSTOMMETHOD123")
                .requestUri("/" + "p".repeat(2500))
                .eventSource("s".repeat(80))
                .build()
                .toAuditLog(null);

        assertThat(log.getClientIp()).hasSize(45);
        assertThat(log.getSessionId()).startsWith("sid-").hasSize(28);
        assertThat(log.getUserAgent()).hasSize(512);
        assertThat(log.getHttpMethod()).hasSize(10);
        assertThat(log.getRequestUri()).hasSize(2048);
        assertThat(log.getEventSource()).hasSize(50);
    }

    @Test
    @DisplayName("AgentDecisionRecord.requestContentHash remains independent of IP, User-Agent, and sessionId")
    void requestContentHashRemainsIndependentOfNetworkContext() {
        SecurityEvent first = new SecurityEvent();
        first.setUserId("alice");
        first.setTimestamp(Instant.parse("2026-12-15T01:00:00Z"));
        first.setSourceIp("192.0.2.10");
        first.setUserAgent("AgentA/1.0");
        first.setSessionId("session-1");
        first.setMetadata(new HashMap<>(Map.of("httpMethod", "POST", "requestPath", "/api/export")));

        SecurityEvent retried = new SecurityEvent();
        retried.setUserId("alice");
        retried.setTimestamp(Instant.parse("2026-12-15T01:05:00Z"));
        retried.setSourceIp("198.51.100.20");
        retried.setUserAgent("AgentB/2.0");
        retried.setSessionId("session-2");
        retried.setMetadata(new HashMap<>(Map.of("httpMethod", "POST", "requestPath", "/api/export")));

        assertThat(AgentDecisionRecord.requestContentHash(retried))
                .isEqualTo(AgentDecisionRecord.requestContentHash(first));
    }

    private static void sealAsV1(AuditLog record, String previousHash, HmacEvidenceSigner signer) {
        record.setTimestamp(record.getTimestamp().truncatedTo(ChronoUnit.MICROS));
        record.setPreviousRecordHash(previousHash);
        String hash = DecisionRecordSeal.recordHashV1(record);
        record.setRecordHash(hash);
        record.setSignatureKeyId(signer.activeKeyId());
        record.setRecordSignature(signer.sign(hash));
    }

    private static AuditLog sampleRecord() {
        return AuditLog.builder()
                .tenantId("tenant-a")
                .principalName("alice")
                .timestamp(AT)
                .eventCategory("SECURITY_DECISION")
                .eventSource("CORE")
                .action("SECURITY_DECISION")
                .decision("ALLOW")
                .reason("fits baseline")
                .outcome("COMPLETED")
                .riskScore(0.12)
                .clientIp("192.0.2.10")
                .sessionId("sid-0123456789abcdef01234567")
                .userAgent("Mozilla/5.0 Test")
                .httpMethod("POST")
                .requestUri("/api/orders/1")
                .resourceIdentifier("/api/orders/1")
                .resourceUri("/api/orders/1")
                .details("{\"decision\":\"ALLOW\"}")
                .correlationId("corr-1")
                .subjectKind("HUMAN_USER")
                .targetAction("READ")
                .riskState("NONE")
                .enforcementAction("ALLOW")
                .enforcementCause("MODEL_DECISION")
                .requestContextHash("a".repeat(64))
                .build();
    }
}
