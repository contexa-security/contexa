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

/**
 * Storage contract for {@link NewContextDecisionLimit}: tracks the sliding window of new-context decisions taken per
 * subject and throttles limit-reached audit reports.
 * <p>
 * Standalone deployments keep this state in JVM memory; distributed deployments share it across nodes through
 * {@link RedisNewContextDecisionLimitStore}.
 */
public interface NewContextDecisionLimitStore {

    /**
     * Attempts to claim one new-context decision slot in the sliding window {@code (nowMs - windowMs, nowMs]}.
     * Refused attempts do not consume a slot.
     *
     * @return {@code true} when a slot was granted, {@code false} when {@code maxDecisions} are already in the window
     */
    boolean tryTake(String key, int maxDecisions, long windowMs, long nowMs);

    /**
     * Claims the right to log and audit a limit-reached event for {@code key}, at most once per {@code intervalMs}.
     *
     * @return {@code true} when this caller should emit the report
     */
    boolean markReported(String key, long intervalMs, long nowMs);
}
