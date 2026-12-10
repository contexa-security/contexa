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
package io.contexa.contexacore.autonomous.service;

import java.time.Duration;
import java.util.function.BooleanSupplier;

/**
 * Coordinates per-context transient gates for changed-context human requests across nodes so that concurrent or
 * round-robin retries across replicas do not duplicate background LLM analyses or over-consume
 * {@link NewContextDecisionLimit} slots.
 */
public interface ChangedContextCoordinationStore {

    /**
     * Marks {@code question} as having an analysis already started if not already marked within {@code ttl}.
     *
     * @return {@code true} if this caller was the first to claim {@code question}, {@code false} if already claimed
     */
    boolean claimAskedAbout(String question, Duration ttl);

    /** Returns {@code true} if {@code question} recently timed out awaiting a verdict within its pause window. */
    boolean isUnanswered(String question);

    /** Records that {@code question} did not receive a verdict in time and should pause for {@code ttl}. */
    void markUnanswered(String question, Duration ttl);

    /**
     * Returns whether {@code question} has a place in the new-context decision limit for the given {@code against}
     * record marker, evaluating {@code takeSlot} at most once per {@code (question, against)} across the cluster.
     *
     * @return {@code true} if a place in the limit was granted, {@code false} if refused (past the limit)
     */
    boolean resolveLimitPlace(String question, String against, Duration ttl, BooleanSupplier takeSlot);
}
