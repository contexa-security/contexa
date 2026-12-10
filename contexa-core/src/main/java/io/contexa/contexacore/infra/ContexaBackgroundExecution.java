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

import reactor.core.Disposable;
import reactor.core.Disposables;
import reactor.core.Exceptions;
import reactor.core.publisher.Operators;
import reactor.core.scheduler.Scheduler;
import reactor.core.scheduler.Schedulers;
import reactor.util.context.Context;

import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Where Contexa's blocking background work runs. {@code ForkJoinPool.commonPool()} and {@code Schedulers.boundedElastic()}
 * belong to the whole JVM: a call to a slow model held a thread of the application's own parallel streams and reactive
 * work for as long as the model took. These pools hold threads only while there is work, and only daemon ones, so they
 * cost an idle application nothing and never keep its JVM alive.
 */
public final class ContexaBackgroundExecution {

    private static final int IDLE_SECONDS = 60;

    private ContexaBackgroundExecution() {
    }

    /** For {@code subscribeOn} and delays of Contexa's reactive calls. */
    public static Scheduler scheduler() {
        return Pools.SCHEDULER;
    }

    /** For Contexa's {@code CompletableFuture} work. */
    public static ExecutorService executor() {
        return Pools.EXECUTOR;
    }

    /**
     * Builds the reactive scheduler: when a virtual-thread factory is supplied, returns an unpooled JEP 444
     * virtual-thread scheduler with full time-based scheduling ({@code Mono.delay}, {@code Retry.backoff}) and
     * interruptible cancellation ({@code cancel(true)} interrupts the running virtual thread); otherwise returns a
     * bounded-elastic platform-thread scheduler.
     */
    static Scheduler createScheduler(ThreadFactory virtualThreadFactory) {
        if (virtualThreadFactory != null) {
            return new VirtualThreadScheduler(virtualThreadFactory, "contexa-blocking-timer-");
        }
        return Schedulers.newBoundedElastic(
                Schedulers.DEFAULT_BOUNDED_ELASTIC_SIZE, Schedulers.DEFAULT_BOUNDED_ELASTIC_QUEUESIZE,
                "contexa-blocking", IDLE_SECONDS, true);
    }

    /** Created on the first use: an application where Contexa does nothing never pays for them. */
    private static final class Pools {

        private static final Scheduler SCHEDULER = createScheduler(
                ContexaVirtualThreads.applicationVirtualThreadFactory("contexa-blocking-"));

        private static final ExecutorService EXECUTOR = executor();

        private static ExecutorService executor() {
            int size = Math.max(4, Runtime.getRuntime().availableProcessors());
            ThreadPoolExecutor pool = new ThreadPoolExecutor(size, size, IDLE_SECONDS, TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(), ContexaVirtualThreads.applicationFactory("contexa-background-", daemonThreads()));
            pool.allowCoreThreadTimeOut(true);
            return pool;
        }

        private static ThreadFactory daemonThreads() {
            AtomicInteger number = new AtomicInteger();
            return task -> {
                Thread thread = new Thread(task, "contexa-background-" + number.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            };
        }
    }

    /**
     * Reactor {@link Scheduler} that runs each task on its own unpooled virtual thread (so blocking I/O never pins or
     * exhausts a fixed pool), propagates {@link Disposable#dispose()} as {@link Thread#interrupt()} on the running
     * virtual thread, and supports delayed/periodic scheduling via a single idle-reclaimable daemon timer thread that
     * dispatches expired work onto virtual threads without ever blocking the timer.
     */
    static final class VirtualThreadScheduler implements Scheduler {

        private final ThreadFactory virtualThreadFactory;
        private final ScheduledThreadPoolExecutor timer;
        private final AtomicBoolean disposed = new AtomicBoolean(false);

        VirtualThreadScheduler(ThreadFactory virtualThreadFactory, String timerThreadPrefix) {
            this.virtualThreadFactory = Objects.requireNonNull(virtualThreadFactory, "virtualThreadFactory");
            AtomicInteger timerCount = new AtomicInteger();
            ScheduledThreadPoolExecutor scheduled = new ScheduledThreadPoolExecutor(1, runnable -> {
                Thread thread = new Thread(runnable, timerThreadPrefix + timerCount.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            });
            scheduled.setRemoveOnCancelPolicy(true);
            scheduled.setKeepAliveTime(IDLE_SECONDS, TimeUnit.SECONDS);
            scheduled.allowCoreThreadTimeOut(true);
            this.timer = scheduled;
        }

        @Override
        public Disposable schedule(Runnable task) {
            Objects.requireNonNull(task, "task");
            if (disposed.get()) {
                throw Exceptions.failWithRejected();
            }
            return startOnVirtualThread(Schedulers.onSchedule(task), null, null);
        }

        @Override
        public Disposable schedule(Runnable task, long delay, TimeUnit unit) {
            Objects.requireNonNull(task, "task");
            Objects.requireNonNull(unit, "unit");
            if (disposed.get()) {
                throw Exceptions.failWithRejected();
            }
            if (delay <= 0L) {
                return schedule(task);
            }
            Runnable decorated = Schedulers.onSchedule(task);
            DelayedVirtualTask delayedTask = new DelayedVirtualTask(null);
            try {
                ScheduledFuture<?> future = timer.schedule(() -> delayedTask.launch(this, decorated), delay, unit);
                delayedTask.attach(future);
                return delayedTask;
            } catch (RejectedExecutionException rejected) {
                delayedTask.dispose();
                throw Exceptions.failWithRejected(rejected);
            }
        }

        @Override
        public Disposable schedulePeriodically(Runnable task, long initialDelay, long period, TimeUnit unit) {
            Objects.requireNonNull(task, "task");
            Objects.requireNonNull(unit, "unit");
            if (disposed.get()) {
                throw Exceptions.failWithRejected();
            }
            Runnable decorated = Schedulers.onSchedule(task);
            PeriodicVirtualTask periodicTask = new PeriodicVirtualTask(null);
            try {
                ScheduledFuture<?> future = timer.scheduleAtFixedRate(
                        () -> periodicTask.launchTick(this, decorated), initialDelay, period, unit);
                periodicTask.attach(future);
                return periodicTask;
            } catch (RejectedExecutionException rejected) {
                periodicTask.dispose();
                throw Exceptions.failWithRejected(rejected);
            }
        }

        @Override
        public Worker createWorker() {
            return new VirtualThreadWorker(this);
        }

        @Override
        public void dispose() {
            if (disposed.compareAndSet(false, true)) {
                timer.shutdownNow();
            }
        }

        @Override
        public boolean isDisposed() {
            return disposed.get();
        }

        private Disposable startOnVirtualThread(Runnable decoratedTask, Consumer<Disposable> beforeStart,
                                                Runnable onDone) {
            if (disposed.get()) {
                if (onDone != null) {
                    onDone.run();
                }
                return Disposables.disposed();
            }
            VirtualTaskHandle handle = new VirtualTaskHandle(onDone);
            if (beforeStart != null) {
                beforeStart.accept(handle);
            }
            if (handle.isDisposed()) {
                handle.runCleanupOnce();
                return handle;
            }
            Thread thread = virtualThreadFactory.newThread(() -> {
                if (!handle.begin(Thread.currentThread())) {
                    handle.runCleanupOnce();
                    return;
                }
                try {
                    decoratedTask.run();
                } catch (Throwable error) {
                    Exceptions.throwIfFatal(error);
                    Operators.onErrorDropped(error, Context.empty());
                } finally {
                    handle.finish();
                    handle.runCleanupOnce();
                }
            });
            if (!handle.isDisposed()) {
                thread.start();
            } else {
                handle.runCleanupOnce();
            }
            return handle;
        }

        private static final class VirtualTaskHandle implements Disposable {

            private final AtomicBoolean cancelled = new AtomicBoolean(false);
            private final AtomicBoolean cleaned = new AtomicBoolean(false);
            private final AtomicReference<Thread> runningThread = new AtomicReference<>();
            private final Runnable onDone;

            VirtualTaskHandle(Runnable onDone) {
                this.onDone = onDone;
            }

            boolean begin(Thread thread) {
                if (cancelled.get()) {
                    return false;
                }
                runningThread.set(thread);
                if (cancelled.get()) {
                    runningThread.set(null);
                    return false;
                }
                return true;
            }

            void finish() {
                runningThread.set(null);
            }

            void runCleanupOnce() {
                if (onDone != null && cleaned.compareAndSet(false, true)) {
                    onDone.run();
                }
            }

            @Override
            public void dispose() {
                if (cancelled.compareAndSet(false, true)) {
                    Thread thread = runningThread.getAndSet(null);
                    if (thread != null) {
                        thread.interrupt();
                    }
                    runCleanupOnce();
                }
            }

            @Override
            public boolean isDisposed() {
                return cancelled.get();
            }
        }

        private static final class DelayedVirtualTask implements Disposable {

            private final AtomicBoolean cancelled = new AtomicBoolean(false);
            private final AtomicBoolean cleaned = new AtomicBoolean(false);
            private final AtomicReference<ScheduledFuture<?>> futureRef = new AtomicReference<>();
            private final AtomicReference<Disposable> runningRef = new AtomicReference<>();
            private final Runnable onFinished;

            DelayedVirtualTask(Runnable onFinished) {
                this.onFinished = onFinished;
            }

            void attach(ScheduledFuture<?> future) {
                futureRef.set(future);
                if (cancelled.get()) {
                    future.cancel(false);
                }
            }

            void launch(VirtualThreadScheduler scheduler, Runnable decoratedTask) {
                if (cancelled.get() || scheduler.isDisposed()) {
                    runCleanupOnce();
                    return;
                }
                Disposable running = scheduler.startOnVirtualThread(decoratedTask, runningRef::set, this::runCleanupOnce);
                if (cancelled.get()) {
                    running.dispose();
                }
            }

            private void runCleanupOnce() {
                if (onFinished != null && cleaned.compareAndSet(false, true)) {
                    onFinished.run();
                }
            }

            @Override
            public void dispose() {
                if (cancelled.compareAndSet(false, true)) {
                    ScheduledFuture<?> future = futureRef.getAndSet(null);
                    if (future != null) {
                        future.cancel(false);
                    }
                    Disposable running = runningRef.getAndSet(null);
                    if (running != null) {
                        running.dispose();
                    }
                    runCleanupOnce();
                }
            }

            @Override
            public boolean isDisposed() {
                return cancelled.get();
            }
        }

        private static final class PeriodicVirtualTask implements Disposable {

            private final AtomicBoolean cancelled = new AtomicBoolean(false);
            private final AtomicBoolean cleaned = new AtomicBoolean(false);
            private final AtomicReference<ScheduledFuture<?>> futureRef = new AtomicReference<>();
            private final Set<Disposable> runningTicks = ConcurrentHashMap.newKeySet();
            private final Runnable onStopped;

            PeriodicVirtualTask(Runnable onStopped) {
                this.onStopped = onStopped;
            }

            void attach(ScheduledFuture<?> future) {
                futureRef.set(future);
                if (cancelled.get()) {
                    future.cancel(false);
                }
            }

            void launchTick(VirtualThreadScheduler scheduler, Runnable decoratedTask) {
                if (cancelled.get() || scheduler.isDisposed()) {
                    dispose();
                    return;
                }
                AtomicReference<Disposable> tickRef = new AtomicReference<>();
                Disposable running = scheduler.startOnVirtualThread(
                        decoratedTask,
                        created -> {
                            tickRef.set(created);
                            runningTicks.add(created);
                        },
                        () -> {
                            Disposable created = tickRef.get();
                            if (created != null) {
                                runningTicks.remove(created);
                            }
                        });
                if (cancelled.get()) {
                    running.dispose();
                    runningTicks.remove(running);
                }
            }

            private void runCleanupOnce() {
                if (onStopped != null && cleaned.compareAndSet(false, true)) {
                    onStopped.run();
                }
            }

            @Override
            public void dispose() {
                if (cancelled.compareAndSet(false, true)) {
                    ScheduledFuture<?> future = futureRef.getAndSet(null);
                    if (future != null) {
                        future.cancel(false);
                    }
                    for (Disposable tick : runningTicks) {
                        tick.dispose();
                    }
                    runningTicks.clear();
                    runCleanupOnce();
                }
            }

            @Override
            public boolean isDisposed() {
                return cancelled.get();
            }
        }

        /**
         * Reactor {@link Worker} that preserves FIFO serial execution on unpooled virtual threads (starting a drainer
         * virtual thread only while the queue is non-empty), propagates cancellation via {@link Thread#interrupt()},
         * and guarantees zero retention in {@link #active} after completion or cancellation.
         */
        static final class VirtualThreadWorker implements Worker {

            private final VirtualThreadScheduler parent;
            private final AtomicBoolean disposed = new AtomicBoolean(false);
            private final ConcurrentLinkedQueue<QueuedTask> queue = new ConcurrentLinkedQueue<>();
            private final AtomicBoolean draining = new AtomicBoolean(false);
            private final AtomicReference<Thread> drainThread = new AtomicReference<>();
            private final AtomicReference<QueuedTask> runningTask = new AtomicReference<>();
            private final Set<Disposable> active = ConcurrentHashMap.newKeySet();

            VirtualThreadWorker(VirtualThreadScheduler parent) {
                this.parent = parent;
            }

            int activeTrackedCount() {
                return active.size();
            }

            @Override
            public Disposable schedule(Runnable task) {
                Objects.requireNonNull(task, "task");
                if (isDisposed()) {
                    throw Exceptions.failWithRejected();
                }
                QueuedTask queued = new QueuedTask(Schedulers.onSchedule(task), this);
                queue.offer(queued);
                if (isDisposed()) {
                    queue.remove(queued);
                    queued.dispose();
                    throw Exceptions.failWithRejected();
                }
                scheduleDrain();
                return queued;
            }

            @Override
            public Disposable schedule(Runnable task, long delay, TimeUnit unit) {
                Objects.requireNonNull(task, "task");
                Objects.requireNonNull(unit, "unit");
                if (isDisposed()) {
                    throw Exceptions.failWithRejected();
                }
                if (delay <= 0L) {
                    return schedule(task);
                }
                Runnable decorated = Schedulers.onSchedule(task);
                WorkerDelayedTask delayed = new WorkerDelayedTask(decorated, this);
                track(delayed);
                if (delayed.isDisposed()) {
                    return delayed;
                }
                try {
                    ScheduledFuture<?> future = parent.timer.schedule(delayed::enqueue, delay, unit);
                    delayed.attach(future);
                    return delayed;
                } catch (RuntimeException ex) {
                    delayed.dispose();
                    if (ex instanceof RejectedExecutionException) {
                        throw Exceptions.failWithRejected(ex);
                    }
                    throw ex;
                }
            }

            @Override
            public Disposable schedulePeriodically(Runnable task, long initialDelay, long period, TimeUnit unit) {
                Objects.requireNonNull(task, "task");
                Objects.requireNonNull(unit, "unit");
                if (isDisposed()) {
                    throw Exceptions.failWithRejected();
                }
                Runnable decorated = Schedulers.onSchedule(task);
                WorkerPeriodicTask periodic = new WorkerPeriodicTask(decorated, this);
                track(periodic);
                if (periodic.isDisposed()) {
                    return periodic;
                }
                try {
                    ScheduledFuture<?> future = parent.timer.scheduleAtFixedRate(
                            periodic::enqueueTick, initialDelay, period, unit);
                    periodic.attach(future);
                    return periodic;
                } catch (RuntimeException ex) {
                    periodic.dispose();
                    if (ex instanceof RejectedExecutionException) {
                        throw Exceptions.failWithRejected(ex);
                    }
                    throw ex;
                }
            }

            private void scheduleDrain() {
                if (isDisposed() || !draining.compareAndSet(false, true)) {
                    return;
                }
                parent.startOnVirtualThread(this::drainLoop, null, null);
            }

            private void drainLoop() {
                Thread current = Thread.currentThread();
                drainThread.set(current);
                try {
                    while (!isDisposed()) {
                        QueuedTask next = queue.poll();
                        if (next == null) {
                            break;
                        }
                        if (!next.markRunning()) {
                            continue;
                        }
                        runningTask.set(next);
                        if (next.isDisposed()) {
                            runningTask.compareAndSet(next, null);
                            continue;
                        }
                        try {
                            next.task.run();
                        } catch (Throwable error) {
                            Exceptions.throwIfFatal(error);
                            Operators.onErrorDropped(error, Context.empty());
                        } finally {
                            runningTask.compareAndSet(next, null);
                            next.markCompleted();
                            // Clear any stale interrupt targeted at the completed task before running the next task.
                            Thread.interrupted();
                        }
                    }
                } finally {
                    drainThread.compareAndSet(current, null);
                    draining.set(false);
                    if (!isDisposed() && !queue.isEmpty()) {
                        scheduleDrain();
                    }
                }
            }

            private void interruptIfRunning(QueuedTask target) {
                if (runningTask.get() == target) {
                    Thread thread = drainThread.get();
                    if (thread != null && runningTask.get() == target) {
                        thread.interrupt();
                    }
                }
            }

            private void track(Disposable disposable) {
                active.add(disposable);
                if (isDisposed()) {
                    active.remove(disposable);
                    disposable.dispose();
                }
            }

            private void untrack(Disposable disposable) {
                active.remove(disposable);
            }

            @Override
            public void dispose() {
                if (disposed.compareAndSet(false, true)) {
                    for (Disposable item : active) {
                        item.dispose();
                    }
                    active.clear();
                    QueuedTask queued;
                    while ((queued = queue.poll()) != null) {
                        queued.dispose();
                    }
                    Thread thread = drainThread.get();
                    if (thread != null) {
                        thread.interrupt();
                    }
                }
            }

            @Override
            public boolean isDisposed() {
                return disposed.get() || parent.isDisposed();
            }

            private static final class QueuedTask implements Disposable {

                private final Runnable task;
                private final VirtualThreadWorker worker;
                private final AtomicBoolean cancelled = new AtomicBoolean(false);
                private final AtomicBoolean started = new AtomicBoolean(false);

                QueuedTask(Runnable task, VirtualThreadWorker worker) {
                    this.task = task;
                    this.worker = worker;
                }

                boolean markRunning() {
                    return !cancelled.get() && started.compareAndSet(false, true);
                }

                void markCompleted() {
                    cancelled.set(true);
                }

                @Override
                public void dispose() {
                    if (cancelled.compareAndSet(false, true)) {
                        worker.queue.remove(this);
                        worker.interruptIfRunning(this);
                    }
                }

                @Override
                public boolean isDisposed() {
                    return cancelled.get();
                }
            }

            private static final class WorkerDelayedTask implements Disposable {

                private final Runnable decoratedTask;
                private final VirtualThreadWorker worker;
                private final AtomicBoolean cancelled = new AtomicBoolean(false);
                private final AtomicReference<ScheduledFuture<?>> futureRef = new AtomicReference<>();
                private final AtomicReference<Disposable> queuedRef = new AtomicReference<>();

                WorkerDelayedTask(Runnable decoratedTask, VirtualThreadWorker worker) {
                    this.decoratedTask = decoratedTask;
                    this.worker = worker;
                }

                void attach(ScheduledFuture<?> future) {
                    futureRef.set(future);
                    if (cancelled.get()) {
                        future.cancel(false);
                    }
                }

                void enqueue() {
                    if (cancelled.get() || worker.isDisposed()) {
                        worker.untrack(this);
                        return;
                    }
                    try {
                        Disposable queued = worker.schedule(() -> {
                            try {
                                decoratedTask.run();
                            } finally {
                                worker.untrack(this);
                            }
                        });
                        queuedRef.set(queued);
                        if (cancelled.get()) {
                            queued.dispose();
                            worker.untrack(this);
                        }
                    } catch (RejectedExecutionException ignored) {
                        worker.untrack(this);
                    }
                }

                @Override
                public void dispose() {
                    if (cancelled.compareAndSet(false, true)) {
                        ScheduledFuture<?> future = futureRef.getAndSet(null);
                        if (future != null) {
                            future.cancel(false);
                        }
                        Disposable queued = queuedRef.getAndSet(null);
                        if (queued != null) {
                            queued.dispose();
                        }
                        worker.untrack(this);
                    }
                }

                @Override
                public boolean isDisposed() {
                    return cancelled.get();
                }
            }

            private static final class WorkerPeriodicTask implements Disposable {

                private final Runnable decoratedTask;
                private final VirtualThreadWorker worker;
                private final AtomicBoolean cancelled = new AtomicBoolean(false);
                private final AtomicReference<ScheduledFuture<?>> futureRef = new AtomicReference<>();
                private final Set<Disposable> queuedTicks = ConcurrentHashMap.newKeySet();

                WorkerPeriodicTask(Runnable decoratedTask, VirtualThreadWorker worker) {
                    this.decoratedTask = decoratedTask;
                    this.worker = worker;
                }

                void attach(ScheduledFuture<?> future) {
                    futureRef.set(future);
                    if (cancelled.get()) {
                        future.cancel(false);
                    }
                }

                void enqueueTick() {
                    if (cancelled.get() || worker.isDisposed()) {
                        dispose();
                        return;
                    }
                    AtomicReference<Disposable> tickRef = new AtomicReference<>();
                    try {
                        Disposable queued = worker.schedule(() -> {
                            try {
                                decoratedTask.run();
                            } finally {
                                Disposable self = tickRef.get();
                                if (self != null) {
                                    queuedTicks.remove(self);
                                }
                            }
                        });
                        tickRef.set(queued);
                        queuedTicks.add(queued);
                        if (cancelled.get() || queued.isDisposed()) {
                            queued.dispose();
                            queuedTicks.remove(queued);
                        }
                    } catch (RejectedExecutionException ignored) {
                        dispose();
                    }
                }

                @Override
                public void dispose() {
                    if (cancelled.compareAndSet(false, true)) {
                        ScheduledFuture<?> future = futureRef.getAndSet(null);
                        if (future != null) {
                            future.cancel(false);
                        }
                        for (Disposable tick : queuedTicks) {
                            tick.dispose();
                        }
                        queuedTicks.clear();
                        worker.untrack(this);
                    }
                }

                @Override
                public boolean isDisposed() {
                    return cancelled.get();
                }
            }
        }
    }
}
