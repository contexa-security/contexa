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
package io.contexa.contexacore.autonomous.tiered.strategy;

import io.contexa.contexacommon.domain.SecurityEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.document.Document;

import java.lang.reflect.Method;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mock;

@DisplayName("Phase 0 AbstractTieredStrategy regression tests (R-12 thread naming & Future.cancel(true) interrupt)")
class Phase0TieredStrategyRegressionTest {

    @Test
    @DisplayName("R-12: RAG executor creates uniquely numbered worker threads and awaitSimilarLookup interrupts on timeout when backgroundWarmup=false")
    void ragExecutorNumbersThreadsAndAwaitSimilarLookupInterruptsOnTimeout() throws Exception {
        Method ragExecutorMethod = AbstractTieredStrategy.class.getDeclaredMethod("ragExecutor");
        ragExecutorMethod.setAccessible(true);
        ExecutorService ragExecutor = (ExecutorService) ragExecutorMethod.invoke(null);

        // Verify worker threads get distinct numbered names (not all stuck at "-0").
        CountDownLatch allStarted = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);
        Set<String> names = Collections.synchronizedSet(new HashSet<>());
        Future<?> f1 = ragExecutor.submit(() -> {
            names.add(Thread.currentThread().getName());
            allStarted.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        });
        Future<?> f2 = ragExecutor.submit(() -> {
            names.add(Thread.currentThread().getName());
            allStarted.countDown();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
        });
        assertThat(allStarted.await(5, TimeUnit.SECONDS)).isTrue();
        release.countDown();
        f1.get(5, TimeUnit.SECONDS);
        f2.get(5, TimeUnit.SECONDS);
        assertThat(names).hasSize(2);
        assertThat(names).allMatch(n -> n.startsWith("contexa-tiered-rag-worker-") && !n.endsWith("-0"));

        // Verify awaitSimilarLookup actually delivers Thread.interrupt() via Future.cancel(true) on timeout.
        AbstractTieredStrategy stub = mock(AbstractTieredStrategy.class, CALLS_REAL_METHODS);
        Method awaitMethod = AbstractTieredStrategy.class.getDeclaredMethod(
                "awaitSimilarLookup", Future.class, long.class, long.class, boolean.class, SecurityEvent.class);
        awaitMethod.setAccessible(true);

        CountDownLatch taskStarted = new CountDownLatch(1);
        CountDownLatch interruptedLatch = new CountDownLatch(1);
        AtomicBoolean sawInterrupt = new AtomicBoolean(false);
        Future<List<Document>> slowTask = ragExecutor.submit(() -> {
            taskStarted.countDown();
            try {
                Thread.sleep(10_000L);
            } catch (InterruptedException expected) {
                sawInterrupt.set(true);
                interruptedLatch.countDown();
            }
            return List.of();
        });
        assertThat(taskStarted.await(5, TimeUnit.SECONDS)).isTrue();

        @SuppressWarnings("unchecked")
        List<Document> result = (List<Document>) awaitMethod.invoke(
                stub, slowTask, System.currentTimeMillis(), 30L, false, SecurityEvent.builder().eventId("evt-r12").build());

        assertThat(result).isEmpty();
        assertThat(interruptedLatch.await(5, TimeUnit.SECONDS))
                .as("Future.cancel(true) must propagate interrupt to the worker thread when backgroundWarmup=false")
                .isTrue();
        assertThat(sawInterrupt.get()).isTrue();
    }
}
