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
package io.contexa.contexacore.autonomous.context.collector;

import io.contexa.contexacommon.domain.SecurityEvent;

import java.util.Collection;
import java.util.Optional;

public interface RoleScopeCollector {

    Optional<RoleScopeSnapshot> collect(SecurityEvent event);

    /** Reads the last stored scope and its bounded history without collecting a new event. */
    default StoredRoleScopeHistory inspectStoredHistory(String tenantId, String userId) {
        throw new UnsupportedOperationException("Stored role scope inspection is not supported");
    }

    /**
     * Takes back the observations of these recorded requests from the history of their role scope: they are found to be
     * no work of the role. A collector that keeps no observations takes back none.
     */
    default void forget(Collection<SecurityEvent> requests) {
    }
}
