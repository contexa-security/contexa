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
package io.contexa.contexacommon.security.bridge.runtime;

import io.contexa.contexacommon.store.ContexaStores;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RequestPathDatabaseGuardTest {

    private static final Duration WAIT = Duration.ofMillis(150);

    private final RequestPathDatabaseGuard guard = new RequestPathDatabaseGuard(WAIT, 2);
    private final CountDownLatch databaseBack = new CountDownLatch(1);

    @AfterEach
    void release() {
        databaseBack.countDown();
        guard.destroy();
    }

    private String hanging() {
        try {
            databaseBack.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return "late";
    }

    private static long millisOf(Runnable call) {
        long started = System.nanoTime();
        call.run();
        return Duration.ofNanos(System.nanoTime() - started).toMillis();
    }

    /** One request pays for the outage; while the gate is down nothing reaches the database. */
    @Test
    @DisplayName("A wait that ends lowers the gate and the next request does not wait")
    void aWaitThatEndsLowersTheGateAndTheNextRequestDoesNotWait() {
        ContexaStores stores = new ContexaStores();
        stores.database().watchWith(() -> {
            throw new IllegalStateException("still down");
        });
        RequestPathDatabaseGuard gated = new RequestPathDatabaseGuard(WAIT, 2, stores.database());
        try {
            assertThat(gated.call(this::hanging, "unavailable")).isEqualTo("unavailable");
            assertThat(stores.database().isDown()).isTrue();

            AtomicBoolean worked = new AtomicBoolean();
            long millis = millisOf(() -> assertThat(gated.call(() -> {
                worked.set(true);
                return "answer";
            }, "unavailable")).isEqualTo("unavailable"));

            assertThat(worked).isFalse();
            assertThat(millis).isLessThan(WAIT.toMillis());
        } finally {
            gated.destroy();
            stores.destroy();
        }
    }

    @Test
    @DisplayName("A database that answers gives the request its answer")
    void aDatabaseThatAnswersGivesTheRequestItsAnswer() {
        assertThat(guard.call(() -> "answer", "unavailable")).isEqualTo("answer");
    }

    @Test
    @DisplayName("A database that does not answer costs the request the wait and no more")
    void aDatabaseThatDoesNotAnswerCostsTheRequestTheWaitAndNoMore() {
        AtomicReference<String> answer = new AtomicReference<>();

        long millis = millisOf(() -> answer.set(guard.call(this::hanging, "unavailable")));

        assertThat(answer.get()).isEqualTo("unavailable");
        assertThat(millis).isGreaterThanOrEqualTo(WAIT.toMillis() - 20).isLessThan(WAIT.toMillis() + 1000);
    }

    @Test
    @DisplayName("When every worker is held, the next request does not wait at all")
    void whenEveryWorkerIsHeldTheNextRequestDoesNotWaitAtAll() {
        guard.call(this::hanging, "unavailable");
        guard.call(this::hanging, "unavailable");
        AtomicReference<String> answer = new AtomicReference<>();

        long millis = millisOf(() -> answer.set(guard.call(this::hanging, "unavailable")));

        assertThat(answer.get()).isEqualTo("unavailable");
        assertThat(millis).isLessThan(WAIT.toMillis());
    }

    @Test
    @DisplayName("A failure of the work is the caller's to handle, as before")
    void aFailureOfTheWorkIsTheCallersToHandleAsBefore() {
        assertThatThrownBy(() -> guard.call(() -> {
            throw new IllegalArgumentException("no such table");
        }, "unavailable")).isInstanceOf(IllegalArgumentException.class).hasMessage("no such table");
    }

    @Test
    @DisplayName("When the database is back, the requests get answers again")
    void whenTheDatabaseIsBackTheRequestsGetAnswersAgain() throws Exception {
        guard.call(this::hanging, "unavailable");
        guard.call(this::hanging, "unavailable");
        assertThat(guard.call(() -> "answer", "unavailable")).isEqualTo("unavailable");

        databaseBack.countDown();
        Thread.sleep(100);

        assertThat(guard.call(() -> "answer", "unavailable")).isEqualTo("answer");
    }

    @Test
    @DisplayName("A worker never keeps the JVM alive")
    void aWorkerNeverKeepsTheJvmAlive() {
        AtomicBoolean daemon = new AtomicBoolean();
        AtomicReference<String> name = new AtomicReference<>();

        guard.call(() -> {
            daemon.set(Thread.currentThread().isDaemon());
            name.set(Thread.currentThread().getName());
            return "answer";
        }, "unavailable");

        assertThat(daemon).isTrue();
        assertThat(name.get()).startsWith("contexa-request-database-");
    }

    @Test
    @DisplayName("An interrupted request goes on and keeps its interrupt")
    void anInterruptedRequestGoesOnAndKeepsItsInterrupt() {
        Thread.currentThread().interrupt();
        try {
            assertThat(guard.call(this::hanging, "unavailable")).isEqualTo("unavailable");
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    @DisplayName("After the context is closed, a request still goes on")
    void afterTheContextIsClosedARequestStillGoesOn() {
        guard.destroy();

        assertThat(guard.call(() -> "answer", "unavailable")).isEqualTo("unavailable");
    }

    @Test
    @DisplayName("A crowd of requests at once on a database that answers is not an outage")
    void aCrowdOfRequestsAtOnceOnADatabaseThatAnswersIsNotAnOutage() throws Exception {
        // 60 requests at the same moment, 4 workers (a line of 64 places), each answer takes a moment: every request gets its answer, none is told "unavailable"
        RequestPathDatabaseGuard crowded = new RequestPathDatabaseGuard(Duration.ofSeconds(5), 4);
        try {
            ExecutorService requests = Executors.newFixedThreadPool(60);
            CountDownLatch start = new CountDownLatch(1);
            List<Future<String>> answers = new ArrayList<>();
            for (int i = 0; i < 60; i++) {
                answers.add(requests.submit(() -> {
                    start.await();
                    return crowded.call(() -> {
                        try {
                            Thread.sleep(5);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return "answered";
                    }, "unavailable");
                }));
            }
            start.countDown();
            List<String> got = new ArrayList<>();
            for (Future<String> answer : answers) {
                got.add(answer.get(30, TimeUnit.SECONDS));
            }
            requests.shutdownNow();
            assertThat(got).containsOnly("answered");
        }
        finally {
            crowded.destroy();
        }
    }

    @Test
    @DisplayName("Work that waited for a worker and whose request gave up never runs later")
    void workThatWaitedForAWorkerAndWhoseRequestGaveUpNeverRunsLater() throws Exception {
        RequestPathDatabaseGuard single = new RequestPathDatabaseGuard(WAIT, 1);
        AtomicInteger ran = new AtomicInteger();
        try {
            Thread holder = new Thread(() -> single.call(this::hanging, "unavailable"));
            holder.start();
            Thread.sleep(40);
            // this request's work waits behind the held worker and its wait ends first
            String answer = single.call(() -> {
                ran.incrementAndGet();
                return "late";
            }, "unavailable");
            holder.join();
            databaseBack.countDown();
            Thread.sleep(100);
            assertThat(answer).isEqualTo("unavailable");
            assertThat(ran.get()).isZero();
        }
        finally {
            single.destroy();
        }
    }

    @Test
    @DisplayName("After the held work ends, the workers are free again and answer at once")
    void afterTheHeldWorkEndsTheWorkersAreFreeAgainAndAnswerAtOnce() throws Exception {
        guard.call(this::hanging, "unavailable");
        guard.call(this::hanging, "unavailable");
        assertThat(guard.call(() -> "x", "unavailable")).isEqualTo("unavailable");
        databaseBack.countDown();
        Thread.sleep(150);
        assertThat(guard.call(() -> "x", "unavailable")).isEqualTo("x");
    }
}
