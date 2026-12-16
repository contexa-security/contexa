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
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackageIntegrity.Status;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class DecisionRecordSealCheckChainTest {

    @Test
    void detectsValidChainForkReverseOrderAndMixedCategory() {
        AuditLogRepository repo = mock(AuditLogRepository.class);
        HmacEvidenceSigner signer = HmacEvidenceSigner.of(null, null);
        DecisionRecordSealCheck check = new DecisionRecordSealCheck(repo, () -> signer);

        AuditLog first = sealedRow(1L, null, signer);
        AuditLog second = sealedRow(2L, first.getRecordHash(), signer);
        assertThat(check.checkChain(List.of(first, second))).isEqualTo(Status.VERIFIED);

        // Fork: two rows claiming the same previousRecordHash.
        AuditLog fork = sealedRow(3L, first.getRecordHash(), signer);
        assertThat(check.checkChain(List.of(first, second, fork))).isEqualTo(Status.MISMATCH);

        // Non-monotonic ID order.
        assertThat(check.checkChain(List.of(second, first))).isEqualTo(Status.MISMATCH);

        // Mixed non-sealed category.
        AuditLog other = AuditLog.builder()
                .id(4L)
                .eventCategory("AUTH_EVENT")
                .principalName("alice")
                .resourceIdentifier("/r")
                .decision("ALLOW")
                .timestamp(LocalDateTime.of(2026, 12, 17, 0, 0))
                .build();
        assertThat(check.checkChain(List.of(first, other))).isEqualTo(Status.MISMATCH);
    }

    private static AuditLog sealedRow(Long id, String prevHash, HmacEvidenceSigner signer) {
        AuditLog row = AuditLog.builder()
                .id(id)
                .eventCategory(DecisionRecordSealCheck.SEALED_CATEGORY)
                .principalName("alice")
                .resourceIdentifier("/api/item/" + id)
                .action("GET")
                .decision("ALLOW")
                .timestamp(LocalDateTime.of(2026, 12, 17, 0, id.intValue()))
                .previousRecordHash(prevHash)
                .build();
        DecisionRecordSeal.seal(row, prevHash, signer);
        return row;
    }
}
