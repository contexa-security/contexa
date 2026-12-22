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
package io.contexa.contexaiam.security.xacml.pap.dto;

import java.util.List;

public record FullValidationReport(
        long totalPolicies,
        String healthStatus,
        List<PolicyConflictDto> conflicts,
        List<DuplicatePolicyDto> duplicates,
        List<PolicyNoteDto> notes) {

    public FullValidationReport(long totalPolicies, String healthStatus, List<PolicyConflictDto> conflicts,
                                List<DuplicatePolicyDto> duplicates) {
        this(totalPolicies, healthStatus, conflicts, duplicates, List.of());
    }

    /** @param notes the policies in force that decide nothing: they are no conflict, and the system is not healthy */
    public static String computeHealthStatus(List<PolicyConflictDto> conflicts, List<PolicyNoteDto> notes) {
        String status = computeHealthStatus(conflicts);
        return "HEALTHY".equals(status) && !notes.isEmpty() ? "WARNING" : status;
    }

    public static String computeHealthStatus(List<PolicyConflictDto> conflicts) {
        if (conflicts.stream().anyMatch(c -> c.severity() == PolicyConflictDto.Severity.CRITICAL)) {
            return "CRITICAL";
        }
        if (!conflicts.isEmpty()) {
            return "WARNING";
        }
        return "HEALTHY";
    }
}
