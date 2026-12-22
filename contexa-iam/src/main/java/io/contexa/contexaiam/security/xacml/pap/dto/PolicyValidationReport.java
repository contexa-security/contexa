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

public record PolicyValidationReport(
        List<PolicyConflictDto> conflicts,
        List<DuplicatePolicyDto> duplicates,
        boolean canCreate,
        String blockedReason,
        List<PolicyNoteDto> notes) {

    public PolicyValidationReport(List<PolicyConflictDto> conflicts, List<DuplicatePolicyDto> duplicates,
                                  boolean canCreate, String blockedReason) {
        this(conflicts, duplicates, canCreate, blockedReason, List.of());
    }

    public boolean hasWarnings() {
        return !conflicts.isEmpty() || !duplicates.isEmpty() || !notes.isEmpty();
    }
}
