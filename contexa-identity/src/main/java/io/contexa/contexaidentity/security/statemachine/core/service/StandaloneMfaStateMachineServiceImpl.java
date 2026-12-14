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
package io.contexa.contexaidentity.security.statemachine.core.service;

import io.contexa.contexaidentity.security.statemachine.config.StateMachineProperties;
import io.contexa.contexaidentity.security.statemachine.core.persist.InMemoryStateMachinePersist;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import org.springframework.statemachine.config.StateMachineFactory;
import org.springframework.statemachine.persist.StateMachinePersister;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Standalone (in-memory) implementation of MFA StateMachine service.
 * Uses local ReentrantLock for single-node concurrency control.
 */
public class StandaloneMfaStateMachineServiceImpl extends AbstractMfaStateMachineService {

    private final ConcurrentHashMap<String, LockEntry> locks = new ConcurrentHashMap<>();
    private final InMemoryStateMachinePersist inMemoryStateMachinePersist;

    public StandaloneMfaStateMachineServiceImpl(
            StateMachineFactory<MfaState, MfaEvent> stateMachineFactory,
            StateMachinePersister<MfaState, MfaEvent, String> stateMachinePersister,
            StateMachineProperties properties,
            InMemoryStateMachinePersist inMemoryStateMachinePersist) {
        super(stateMachineFactory, stateMachinePersister, properties);
        this.inMemoryStateMachinePersist = inMemoryStateMachinePersist;
    }

    @Override
    protected boolean tryAcquireLock(String sessionId, long waitTime, TimeUnit unit) throws InterruptedException {
        LockEntry entry = locks.compute(sessionId, (k, existing) -> {
            LockEntry target = existing != null ? existing : new LockEntry();
            target.refs.incrementAndGet();
            return target;
        });
        boolean acquired = false;
        try {
            acquired = entry.lock.tryLock(waitTime, unit);
            return acquired;
        } finally {
            if (!acquired) {
                decrementAndCleanup(sessionId, entry);
            }
        }
    }

    @Override
    protected void releaseLock(String sessionId) {
        LockEntry entry = locks.get(sessionId);
        if (entry != null && entry.lock.isHeldByCurrentThread()) {
            try {
                entry.lock.unlock();
            } finally {
                decrementAndCleanup(sessionId, entry);
            }
        }
    }

    @Override
    protected void onReleaseStateMachine(String sessionId) {
        inMemoryStateMachinePersist.delete(sessionId);
    }

    private void decrementAndCleanup(String sessionId, LockEntry entry) {
        locks.computeIfPresent(sessionId, (k, current) -> {
            if (current != entry) {
                return current;
            }
            int remaining = current.refs.decrementAndGet();
            return (remaining <= 0 && !current.lock.isLocked()) ? null : current;
        });
    }

    private static final class LockEntry {
        final ReentrantLock lock = new ReentrantLock();
        final AtomicInteger refs = new AtomicInteger(0);
    }
}
