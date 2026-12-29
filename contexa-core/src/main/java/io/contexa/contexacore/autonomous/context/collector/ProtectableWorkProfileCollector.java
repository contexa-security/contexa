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

public interface ProtectableWorkProfileCollector {

    Optional<ProtectableWorkProfileSnapshot> collect(SecurityEvent event);

    /**
     * Records a request a restriction stopped as an observation of the user's work, at the given weight, once the
     * user was verified. A collector that keeps no observations records nothing.
     */
    default void recordVerified(SecurityEvent event, double weight) {
    }

    /**
     * Takes back the observations of these recorded requests, and of every request of the sessions they were made in:
     * they are found to be no work of their user. The session of a recorded request is its reference. A collector that
     * keeps no observations takes back none.
     */
    default void forget(Collection<SecurityEvent> requests) {
    }
}
