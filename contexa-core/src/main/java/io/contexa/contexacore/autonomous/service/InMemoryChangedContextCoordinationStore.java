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

import io.contexa.contexacore.autonomous.store.ExpiringKeySpace;

import java.time.Clock;
import java.time.Duration;
import java.util.Objects;
import java.util.function.BooleanSupplier;

/**
 * Local in-memory implementation of {@link ChangedContextCoordinationStore} backed by bounded {@link ExpiringKeySpace}
 * tables, used in standalone mode and as a resilient fallback when Redis is unreachable.
 */
public class InMemoryChangedContextCoordinationStore implements ChangedContextCoordinationStore {

    private static final int UNANSWERED_KEPT = 10_000;
    private static final int CONTEXTS_KEPT = 20_000;
    private static final Duration DEFAULT_UNANSWERED_TTL = Duration.ofSeconds(60);
    private static final Duration DEFAULT_LIMIT_TTL = Duration.ofMinutes(5);
    private static final Duration DEFAULT_ASKED_TTL = Duration.ofSeconds(90);

    private final ExpiringKeySpace<Boolean> unansweredContexts;
    private final ExpiringKeySpace<PlaceInTheLimit> contextsOfTheLimit;
    private final ExpiringKeySpace<Boolean> contextsAskedAbout;

    public InMemoryChangedContextCoordinationStore() {
        this(Clock.systemUTC());
    }

    public InMemoryChangedContextCoordinationStore(Clock clock) {
        Clock effective = clock != null ? clock : Clock.systemUTC();
        this.unansweredContexts = ExpiringKeySpace.<Boolean>builder(effective)
                .ttl(DEFAULT_UNANSWERED_TTL).bound(UNANSWERED_KEPT).build();
        this.contextsOfTheLimit = ExpiringKeySpace.<PlaceInTheLimit>builder(effective)
                .ttl(DEFAULT_LIMIT_TTL).bound(CONTEXTS_KEPT).build();
        this.contextsAskedAbout = ExpiringKeySpace.<Boolean>builder(effective)
                .ttl(DEFAULT_ASKED_TTL).bound(CONTEXTS_KEPT).build();
    }

    @Override
    public boolean claimAskedAbout(String question, Duration ttl) {
        return contextsAskedAbout.putIfAbsent(question, Boolean.TRUE);
    }

    @Override
    public boolean isUnanswered(String question) {
        return unansweredContexts.containsKey(question);
    }

    @Override
    public void markUnanswered(String question, Duration ttl) {
        unansweredContexts.put(question, Boolean.TRUE);
    }

    @Override
    public boolean resolveLimitPlace(String question, String against, Duration ttl, BooleanSupplier takeSlot) {
        Boolean granted = contextsOfTheLimit.atomically(question, slot -> {
            PlaceInTheLimit remembered = slot.value();
            if (remembered != null && Objects.equals(remembered.against(), against)) {
                return remembered.found();
            }
            boolean taken = takeSlot.getAsBoolean();
            slot.set(new PlaceInTheLimit(against, taken));
            return taken;
        });
        return Boolean.TRUE.equals(granted);
    }

    private record PlaceInTheLimit(String against, boolean found) {
    }
}
