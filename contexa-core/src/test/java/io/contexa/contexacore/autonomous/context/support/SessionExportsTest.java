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
package io.contexa.contexacore.autonomous.context.support;

import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** What an agent exported in its session, counted in one place for the prompt's line and the delegation's limits. */
class SessionExportsTest {

    private static SessionDecisionRecord record(String action, String outcome, Integer items) {
        return new SessionDecisionRecord(null, "POST", "/api/x", null, action, outcome, "T", items);
    }

    @Test
    @DisplayName("Only the exports that ran are counted by their items")
    void onlyTheExportsThatRanAreCountedByTheirItems() {
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .sessionNarrativeProfile(CanonicalSecurityContext.SessionNarrativeProfile.builder()
                        .sessionDecisions(List.of(
                                record("EXPORT", "ALLOW", 100),
                                record("export", "CHALLENGE", 50),
                                record("EXPORT", SessionDecisionRecord.AUTHORIZATION_DENIED, 900),
                                record("EXPORT", "BLOCK", 900),
                                record("EXPORT", "ALLOW", null),
                                record("READ", "ALLOW", 7)))
                        .build())
                .build();

        assertThat(SessionExports.exportedItems(context)).isEqualTo(150);
        assertThat(SessionExports.ran(record("EXPORT", "BLOCK", 1))).isFalse();
        assertThat(SessionExports.ran(record("EXPORT", SessionDecisionRecord.AUTHORIZATION_DENIED, 1))).isFalse();
        assertThat(SessionExports.ran(record("EXPORT", "ALLOW", 1))).isTrue();
        assertThat(SessionExports.ran(null)).isFalse();
    }

    /** A decision made before the method runs stops it: what was asked for and not given is no exported item. */
    @Test
    @DisplayName("An export stopped before it ran moved nothing, and one the accountable person confirmed did")
    void anExportStoppedBeforeItRanMovedNothing() {
        SessionDecisionRecord stopped = new SessionDecisionRecord(null, "POST", "/api/x", null, "EXPORT", "CHALLENGE",
                "T", 51, SessionDecisionRecord.STOPPED);
        SessionDecisionRecord confirmed = new SessionDecisionRecord(null, "POST", "/api/x", null, "EXPORT", "CHALLENGE",
                "T", 20, SessionDecisionRecord.CONFIRMED);
        CanonicalSecurityContext context = CanonicalSecurityContext.builder()
                .sessionNarrativeProfile(CanonicalSecurityContext.SessionNarrativeProfile.builder()
                        .sessionDecisions(List.of(record("EXPORT", "ALLOW", 24), stopped, confirmed)).build())
                .build();

        assertThat(SessionExports.exportedItems(context)).isEqualTo(44);
        assertThat(SessionExports.ran(stopped)).isFalse();
        assertThat(SessionExports.refused(stopped)).as("asked to be confirmed, not refused").isFalse();
        assertThat(SessionExports.refused(record("EXPORT", "BLOCK", 1))).isTrue();
    }

    @Test
    @DisplayName("A context without a session exported nothing")
    void aContextWithoutASessionExportedNothing() {
        assertThat(SessionExports.exportedItems(null)).isZero();
        assertThat(SessionExports.exportedItems(CanonicalSecurityContext.builder().build())).isZero();
    }
}
