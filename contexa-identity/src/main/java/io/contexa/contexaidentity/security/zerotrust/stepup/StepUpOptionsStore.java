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
package io.contexa.contexaidentity.security.zerotrust.stepup;

import org.springframework.lang.Nullable;

import java.io.Serializable;
import java.time.Duration;

/**
 * Keeps what a step-up hands out until the user answers it (the passkey challenge, the options of a passkey
 * registration), under the user's decision key instead of the application's HTTP session: in mode SANDBOX, where the
 * application signs its users in, Contexa does not write into its session. An entry is read once.
 * Its claims serve every way of running Contexa: the mail of a one-time code of Contexa's own sign-in is claimed here too.
 */
public interface StepUpOptionsStore {

    /** How long an entry waits for its answer. */
    Duration TIME_TO_LIVE = Duration.ofMinutes(5);

    void put(String key, Serializable value);

    /** Stores an entry with an explicit time to live (defaults to {@link #put(String, Serializable)}). */
    default void put(String key, Serializable value, Duration holdFor) {
        put(key, value);
    }

    /**
     * Reads the entry under the key without removing it; null when there is none, it expired, or it is of another type.
     */
    @Nullable
    default <T extends Serializable> T peek(String key, Class<T> type) {
        return null;
    }

    /**
     * Claims the key for the time given: true for the first caller, false while someone holds it. One claim at a
     * time, across nodes when the store is shared. For what may happen once in a while (the mail of a code) or once
     * (the spending of a code), where a check and a later write would let two requests at once both pass.
     */
    boolean claim(String key, Duration holdFor);

    /** Gives a claim up before its time is over. */
    void release(String key);

    /**
     * Counts one more under the key and answers the count, across nodes when the store is shared: callers at once each
     * get a count of their own, so none of them passes a limit between a read and a write. The count ends the time
     * given after it started, however often it is counted; a store that cannot count answers {@link Long#MAX_VALUE},
     * so that what the count guards does not happen.
     */
    long increment(String key, Duration holdFor);

    /** Ends a count before its time is over. */
    void clearCount(String key);

    /** Whether an entry stands under the key, which stays there. */
    boolean holds(String key);

    /** The entry under the key, removed; null when there is none, it expired, or it is of another type. */
    @Nullable
    <T extends Serializable> T take(String key, Class<T> type);
}
