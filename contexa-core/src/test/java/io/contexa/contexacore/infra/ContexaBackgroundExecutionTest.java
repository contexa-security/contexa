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
package io.contexa.contexacore.infra;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.junit.jupiter.api.condition.JRE;
import org.springframework.core.task.VirtualThreadTaskExecutor;
import reactor.core.Disposable;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Scheduler;
import reactor.util.retry.Retry;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ContexaBackgroundExecutionTest {

    @Test
    void reactiveWorkRunsOnContexasDaemonThreadsNotTheJvmsSharedOnes() {
        Thread thread = Mono.fromCallable(Thread::currentThread)
                .subscribeOn(ContexaBackgroundExecution.scheduler())
                .block(Duration.ofSeconds(10));

        assertThat(thread).isNotNull();
        assertThat(thread.getName()).startsWith("contexa-blocking");
        assertThat(thread.isDaemon()).isTrue();
    }

    @Test
    void futureWorkRunsOnContexasDaemonThreadsNotTheCommonPool() throws Exception {
        Thread thread = CompletableFuture.supplyAsync(Thread::currentThread, ContexaBackgroundExecution.executor())
                .get(10, TimeUnit.SECONDS);

        assertThat(thread.getName()).startsWith("contexa-background-");
        assertThat(thread.isDaemon()).isTrue();
    }

    @Test
    @EnabledForJreRange(min = JRE.JAVA_21)
    void virtualThreadSchedulerSupportsTimeBasedDelayRetryBackoffAndInterruptibleCancel() throws Exception {
        ThreadFactory vtFactory = new VirtualThreadTaskExecutor("contexa-blocking-vt-").getVirtualThreadFactory();
        Scheduler vtScheduler = ContexaBackgroundExecution.createScheduler(vtFactory);
        try {
            // 1. Time-based Mono.delay works without RejectedExecutionException and executes on a virtual thread.
            AtomicReference<Thread> delayThread = new AtomicReference<>();
            Long tick = Mono.delay(Duration.ofMillis(30), vtScheduler)
                    .doOnNext(ignored -> delayThread.set(Thread.currentThread()))
                    .block(Duration.ofSeconds(5));
            assertThat(tick).isEqualTo(0L);
            assertThat(delayThread.get()).isNotNull();
            assertThat(delayThread.get().getName()).startsWith("contexa-blocking-vt-");
            boolean isVirtual = (Boolean) Thread.class.getMethod("isVirtual").invoke(delayThread.get());
            assertThat(isVirtual).isTrue();

            // 2. Retry.backoff (used by UnifiedLLMOrchestrator.llmProviderRetry) succeeds across timed retries.
            AtomicInteger attempts = new AtomicInteger();
            String retried = Mono.defer(() -> {
                        if (attempts.incrementAndGet() < 3) {
                            return Mono.error(new IllegalStateException("transient 503"));
                        }
                        return Mono.just("recovered");
                    })
                    .subscribeOn(vtScheduler)
                    .retryWhen(Retry.backoff(3, Duration.ofMillis(20)).scheduler(vtScheduler))
                    .block(Duration.ofSeconds(5));
            assertThat(retried).isEqualTo("recovered");
            assertThat(attempts.get()).isEqualTo(3);

            // 3. Disposing a running task interrupts the virtual thread so blocking I/O/waits terminate promptly.
            CountDownLatch started = new CountDownLatch(1);
            CountDownLatch interruptedLatch = new CountDownLatch(1);
            AtomicBoolean sawInterrupt = new AtomicBoolean(false);
            Disposable handle = vtScheduler.schedule(() -> {
                started.countDown();
                try {
                    Thread.sleep(10_000L);
                } catch (InterruptedException expected) {
                    sawInterrupt.set(true);
                    interruptedLatch.countDown();
                }
            });
            assertThat(started.await(5, TimeUnit.SECONDS)).isTrue();
            handle.dispose();
            assertThat(interruptedLatch.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(sawInterrupt.get()).isTrue();

            // 4. Worker enforces FIFO serial execution and retains zero tracked disposables after completion/cancel.
            ContexaBackgroundExecution.VirtualThreadScheduler.VirtualThreadWorker worker =
                    (ContexaBackgroundExecution.VirtualThreadScheduler.VirtualThreadWorker) vtScheduler.createWorker();
            try {
                List<Integer> order = Collections.synchronizedList(new ArrayList<>());
                CountDownLatch fifoDone = new CountDownLatch(10);
                for (int i = 0; i < 10; i++) {
                    int idx = i;
                    worker.schedule(() -> {
                        order.add(idx);
                        fifoDone.countDown();
                    });
                }
                assertThat(fifoDone.await(5, TimeUnit.SECONDS)).isTrue();
                assertThat(order).containsExactly(0, 1, 2, 3, 4, 5, 6, 7, 8, 9);

                // Schedule and cancel 100 delayed tasks before firing -> zero leak in active tracker.
                for (int i = 0; i < 100; i++) {
                    Disposable d = worker.schedule(() -> {}, 30, TimeUnit.SECONDS);
                    d.dispose();
                }
                assertThat(worker.activeTrackedCount()).isZero();

                // Invalid period <= 0 must throw IllegalArgumentException (not misclassified as RejectedExecutionException).
                assertThatThrownBy(() -> vtScheduler.schedulePeriodically(() -> {}, 0, 0, TimeUnit.MILLISECONDS))
                        .isInstanceOf(IllegalArgumentException.class);
            } finally {
                worker.dispose();
            }

            // 5. PeriodicVirtualTask interrupts ALL overlapping running ticks when disposed.
            CountDownLatch twoTicksRunning = new CountDownLatch(2);
            CountDownLatch twoTicksInterrupted = new CountDownLatch(2);
            Disposable periodic = vtScheduler.schedulePeriodically(() -> {
                twoTicksRunning.countDown();
                try {
                    Thread.sleep(10_000L);
                } catch (InterruptedException expected) {
                    twoTicksInterrupted.countDown();
                }
            }, 0, 15, TimeUnit.MILLISECONDS);
            assertThat(twoTicksRunning.await(5, TimeUnit.SECONDS)).isTrue();
            periodic.dispose();
            assertThat(twoTicksInterrupted.await(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            vtScheduler.dispose();
        }
    }
}
