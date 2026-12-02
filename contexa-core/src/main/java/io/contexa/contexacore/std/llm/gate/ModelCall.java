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
package io.contexa.contexacore.std.llm.gate;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One model call of Contexa, from the moment its caller hands it to a provider until it ends. Whoever carries the
 * call over the wire registers how to cancel what is in flight; when the caller's time limit cuts the call, every
 * registered cancel runs, so the connection is closed and the provider stops writing an answer nobody waits for. A
 * transport that closes its connection when the calling thread is interrupted (Reactor Netty) needs no registration.
 */
public final class ModelCall {

    private final AtomicBoolean cut = new AtomicBoolean();
    private final Set<Runnable> cancels = ConcurrentHashMap.newKeySet();

    /** Whether the call was cut at its time limit; a cut call sends nothing more. */
    public boolean isCut() {
        return cut.get();
    }

    /** Cuts the call: from now on it sends nothing, and what it has in flight is cancelled. */
    public void cut() {
        if (cut.compareAndSet(false, true)) {
            for (Runnable cancel : cancels) {
                cancel.run();
            }
        }
    }

    /**
     * Registers how to cancel the part of the call in flight until the returned registration is closed; a call cut
     * already cancels it at once.
     */
    public Registration register(Runnable cancel) {
        cancels.add(cancel);
        if (cut.get()) {
            cancel.run();
        }
        return () -> cancels.remove(cancel);
    }

    /** A registered cancel, removed when the part of the call it cancels has ended. */
    @FunctionalInterface
    public interface Registration extends AutoCloseable {

        @Override
        void close();
    }
}
