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
package io.contexa.contexaiam.admin.web.auth.service;

import io.contexa.contexacommon.repository.AuditLogRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.LocalDateTime;

/**
 * Scheduled task to clean up audit logs based on retention policy in bounded per-batch transactions.
 */
@Slf4j
@RequiredArgsConstructor
public class AuditLogRetentionScheduler {

    static final int DELETE_BATCH_SIZE = 5_000;
    static final int MAX_BATCHES_PER_RUN = 500;

    private final AuditLogRepository auditLogRepository;
    private final SystemRuntimeSettingsService systemRuntimeSettingsService;

    @Scheduled(scheduler = "contexaTaskScheduler", cron = "0 0 2 * * *")
    @SchedulerLock(name = "auditLogRetentionCleanup", lockAtMostFor = "PT30M", lockAtLeastFor = "PT1M")
    public void cleanupExpiredAuditLogs() {
        int retentionDays = systemRuntimeSettingsService.getSettings().getAuditLogRetentionDays();
        if (retentionDays <= 0) {
            return;
        }

        LocalDateTime cutoff = LocalDateTime.now().minusDays(retentionDays);
        long totalDeleted = 0L;
        int batches = 0;
        while (batches < MAX_BATCHES_PER_RUN) {
            int deleted = auditLogRepository.deleteBatchByTimestampBefore(cutoff, DELETE_BATCH_SIZE);
            if (deleted <= 0) {
                break;
            }
            totalDeleted += deleted;
            batches++;
            if (deleted < DELETE_BATCH_SIZE) {
                break;
            }
        }
        if (totalDeleted > 0) {
            log.info("Audit log retention: deleted {} records in {} batch(es) older than {} days (before {})",
                    totalDeleted, batches, retentionDays, cutoff);
        }
    }
}
