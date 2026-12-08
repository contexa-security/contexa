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
package io.contexa.contexacore.autonomous.agent;

import java.time.Duration;
import java.time.Instant;

/**
 * Storage contract for {@link AgentCallGuard}: tracks per-delegation and per-agent sliding 1-minute call windows,
 * denial-rate outcome windows, and report cooldowns.
 * <p>
 * Standalone deployments keep this state in JVM memory; distributed deployments share it across nodes via
 * {@link RedisAgentCallGuardStore}.
 */
public interface AgentCallGuardStore {

    /** Counted calls in the 1-minute window and seconds until the next call fits within {@code limit}. */
    record CallCount(int count, long retryAfterSeconds) {
    }

    /** Counted total requests and refused requests inside the denial-alarm window. */
    record OutcomeCounts(int requests, int refused) {
    }

    /** Records one call at {@code now} in the 1-minute window and computes retry-after when {@code count > limit}. */
    CallCount recordCall(String key, int limit, Instant now);

    /** Returns the number of recorded calls in the last minute for {@code key}. */
    int recentCalls(String key, Instant now);

    /** Records one request outcome inside {@code window} and returns the updated window totals. */
    OutcomeCounts recordOutcome(String key, boolean denied, Duration window, Instant now);

    /** Claims the right to emit a limit or alarm report for {@code key} at most once per {@code every}. */
    boolean reportDue(String key, Instant now, Duration every);
}
