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
package io.contexa.contexacommon.bridge;

import io.contexa.contexacommon.security.bridge.BridgeInstants;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class BridgeInstantsTest {

    private static final Instant AT = Instant.parse("2026-03-20T09:53:20Z");

    @Test
    @DisplayName("An instant, a date, epoch seconds and milliseconds (as numbers and as digits) and ISO-8601 text read as the same instant")
    void everyFormOfTheSameTimeReadsAsTheSameInstant() {
        assertThat(BridgeInstants.parse(AT)).isEqualTo(AT);
        assertThat(BridgeInstants.parse(Date.from(AT))).isEqualTo(AT);
        assertThat(BridgeInstants.parse(AT.getEpochSecond())).isEqualTo(AT);
        assertThat(BridgeInstants.parse((int) AT.getEpochSecond())).isEqualTo(AT);
        assertThat(BridgeInstants.parse(AT.toEpochMilli())).isEqualTo(AT);
        assertThat(BridgeInstants.parse(String.valueOf(AT.getEpochSecond()))).isEqualTo(AT);
        assertThat(BridgeInstants.parse(" " + AT.toEpochMilli() + " ")).isEqualTo(AT);
        assertThat(BridgeInstants.parse("2026-03-20T09:53:20Z")).isEqualTo(AT);
        assertThat(BridgeInstants.parse("2026-03-20T18:53:20+09:00")).isEqualTo(AT);
    }

    @Test
    @DisplayName("A value that states no time has none")
    void aValueThatStatesNoTimeHasNone() {
        assertThat(BridgeInstants.parse(null)).isNull();
        assertThat(BridgeInstants.parse(" ")).isNull();
        assertThat(BridgeInstants.parse("yesterday")).isNull();
        assertThat(BridgeInstants.parse("2026-03-20 09:53:20")).isNull();
        assertThat(BridgeInstants.parse("99999999999999999999999")).isNull();
        assertThat(BridgeInstants.parse(Boolean.TRUE)).isNull();
    }

    @Test
    @DisplayName("Legacy date digits read as milliseconds lie in the future and are caught by the future check")
    void legacyDateDigitsReadAsMillisecondsLieInTheFuture() {
        Instant read = BridgeInstants.parse("20261125103000");

        assertThat(read).isAfter(Instant.parse("2600-01-01T00:00:00Z"));
        assertThat(BridgeInstants.isFuture(read)).isTrue();
    }

    @Test
    @DisplayName("A past time is accepted even when clock skew puts it up to 60 seconds ahead")
    void aTimeWithinTheClockSkewIsNoFuture() {
        Instant now = Instant.parse("2026-11-25T10:00:00Z");

        assertThat(BridgeInstants.isFuture(now.plusSeconds(60), now)).isFalse();
        assertThat(BridgeInstants.isFuture(now.plusSeconds(61), now)).isTrue();
        assertThat(BridgeInstants.isFuture(now.minusSeconds(3_600), now)).isFalse();
        assertThat(BridgeInstants.isFuture(null, now)).isFalse();
    }

    @Test
    @DisplayName("A future authentication time is left out of the stamp and the ignored value is kept apart")
    void aFutureAuthenticationTimeLeavesTheStampAndIsKeptApart() {
        Instant future = Instant.now().plusSeconds(3_600);
        Map<String, Object> attributes = new LinkedHashMap<>(Map.of("authenticationTime", future, "department", "sales"));

        assertThat(BridgeInstants.authenticationTime(future, attributes)).isNull();

        assertThat(attributes).doesNotContainKey("authenticationTime")
                .containsEntry(BridgeInstants.IGNORED_FUTURE_AUTHENTICATION_TIME, future.toString())
                .containsEntry("department", "sales");
    }

    @Test
    @DisplayName("A past authentication time is used as it is and the attributes are not changed")
    void aPastAuthenticationTimeIsUsedAsItIs() {
        Map<String, Object> attributes = new LinkedHashMap<>(Map.of("authenticationTime", AT));

        assertThat(BridgeInstants.authenticationTime(AT, attributes)).isEqualTo(AT);
        assertThat(BridgeInstants.authenticationTime(null, attributes)).isNull();

        assertThat(attributes).containsOnlyKeys("authenticationTime");
    }
}
