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

import org.springframework.lang.Nullable;

/**
 * Distributed coordination store for {@link AgentDecisionFlights}.
 * <p>
 * Shares in-flight leader ownership, per-subject concurrency caps, waiting-queue capacity, pre-verdict pass budgets,
 * and background anchor claims across nodes so bursts distributed by a load balancer trigger a single analysis per
 * flight key.
 */
public interface AgentDecisionFlightsStore {

    enum AcquireOutcome {
        LEAD,
        FOLLOW,
        WAIT,
        BUSY
    }

    /**
     * Outcome of attempting to start or join a flight.
     *
     * @param outcome        what the caller should do next
     * @param token          unique flight token when {@code LEAD} or {@code FOLLOW}
     * @param background     whether the joined flight is a background pass flight
     * @param startedAtMs    epoch millis when the flight started (relevant for background pass expiration)
     * @param leaderResource original resource of the leader request (for background anchor reconstruction)
     */
    record AcquireResult(AcquireOutcome outcome, @Nullable String token, boolean background,
                         long startedAtMs, @Nullable String leaderResource) {
    }

    enum FlightStatusKind {
        ALIVE,
        ENDED,
        FAILED
    }

    /** Current state of a flight a follower is waiting on. */
    record FlightStatus(FlightStatusKind kind, @Nullable String failureMessage) {

        public static FlightStatus alive() {
            return new FlightStatus(FlightStatusKind.ALIVE, null);
        }

        public static FlightStatus ended() {
            return new FlightStatus(FlightStatusKind.ENDED, null);
        }

        public static FlightStatus failed(String message) {
            return new FlightStatus(FlightStatusKind.FAILED, message);
        }
    }

    /**
     * Atomically attempts to lead {@code flightKey}, join an existing flight, enter/stay in the waiting queue, or
     * reject as busy.
     */
    AcquireResult acquireOrJoin(String subjectKey, String flightKey, boolean sensitive, @Nullable String resource,
                                int maxInFlight, int queueCapacity, String ticketId,
                                long nowMs, long leaseMs, long queueDeadlineMs);

    /**
     * Overload enforcing a per-flight concurrent follower hard cap ({@code maxFollowers}, 0 = unbounded) independently
     * of {@code queueCapacity}.
     */
    default AcquireResult acquireOrJoin(String subjectKey, String flightKey, boolean sensitive, @Nullable String resource,
                                        int maxInFlight, int queueCapacity, int maxFollowers, String ticketId,
                                        long nowMs, long leaseMs, long queueDeadlineMs) {
        return acquireOrJoin(subjectKey, flightKey, sensitive, resource, maxInFlight, queueCapacity, ticketId,
                nowMs, leaseMs, queueDeadlineMs);
    }

    /**
     * Ends a flight owned by {@code token}. When {@code failureMessage} is non-null, records it briefly so remote
     * followers receive the leader's failure instead of retrying blindly.
     */
    void endFlight(String subjectKey, String flightKey, String token, @Nullable String failureMessage,
                   long failureTtlMs);

    /** Removes a caller's ticket from the subject's waiting queue. */
    void leaveQueue(String subjectKey, String ticketId);

    /** Releases a follower slot held on {@code token} when the follower stops waiting. */
    default void leaveFollower(String subjectKey, @Nullable String token, String ticketId) {
    }

    /** Inspects whether the flight identified by {@code token} is still active, ended normally, or ended with failure. */
    FlightStatus inspectFlight(String subjectKey, String flightKey, String token, long nowMs);

    /**
     * Atomically checks the pre-verdict pass budget and, for the first pass in a window, opens a background flight.
     */
    AgentDecisionFlights.Pass tryPass(String subjectKey, String flightKey, @Nullable String resource,
                                      int passBudget, int maxInFlight, long passWindowMs, long nowMs, long leaseMs);

    /** Claims exclusive responsibility for recording the ALLOW anchor of a landed background flight. */
    boolean claimBackgroundAnchor(String subjectKey, String token, long ttlMs);

    /** Clears the pass budget and retires all background flights for {@code subjectKey} once a verdict is stored. */
    void verdictSeen(String subjectKey);
}
