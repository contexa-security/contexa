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

import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import org.springframework.lang.Nullable;

import java.time.Duration;
import java.time.Instant;

/**
 * Storage contract for {@link AgentAllowReuse}: holds the ALLOW anchors (legacy, sensitive, and general) and
 * atomically enforces request-count and distinct-resource reuse bounds.
 * <p>
 * Standalone deployments keep anchors in JVM memory; distributed deployments share them across nodes via
 * {@link RedisAgentAllowReuseStore}.
 */
public interface AgentAllowReuseStore {

    /** Which anchor bucket holds the decision. */
    enum AnchorKind {
        LEGACY("legacy"),
        SENSITIVE("sensitive"),
        GENERAL("general");

        private final String keySegment;

        AnchorKind(String keySegment) {
            this.keySegment = keySegment;
        }

        public String keySegment() {
            return keySegment;
        }
    }

    /** Replaces the anchor for {@code (kind, subjectKey)} with a freshly decided ALLOW. */
    void record(AnchorKind kind, String subjectKey, @Nullable String contextHash, ActionFamily operation,
                @Nullable String resource, Duration ttl, Instant now);

    /**
     * Checks and updates an anchor of the request's own kind.
     *
     * @return {@code true} if the anchor answers this request within its limits
     */
    boolean answerSame(AnchorKind kind, String subjectKey, @Nullable String contextHash, ActionFamily operation,
                       @Nullable String resource, int maxRequests, int distinctLimit,
                       boolean needsNamedResource, boolean counted);

    /**
     * Checks and updates the sensitive anchor when it answers a general request within general resource limits.
     *
     * @return {@code true} if the sensitive anchor answers this general request
     */
    boolean answerGeneralBySensitive(String subjectKey, @Nullable String contextHash, ActionFamily operation,
                                     @Nullable String resource, int maxRequests, int maxDistinctResources,
                                     boolean counted);
}
