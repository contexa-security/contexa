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

import org.springframework.boot.thread.Threading;
import org.springframework.core.env.Environment;
import org.springframework.core.task.VirtualThreadTaskExecutor;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.ThreadFactory;

/**
 * Switches the worker threads of Contexa's blocking pools to virtual threads when the application runs them.
 * <p>
 * The decision is Spring Boot's own, {@link Threading#VIRTUAL}: {@code spring.threads.virtual.enabled} is true and the JVM is
 * Java 21 or newer. On Java 17, or with the property off, nothing changes: the pool keeps its platform threads and the
 * {@link VirtualThreadTaskExecutor} (whose constructor throws on Java 17) is never created. Contexa is compiled for Java 17 and
 * never calls {@code Thread.ofVirtual()}; the virtual thread factory comes from Spring's multi-release {@code spring-core}.
 * <p>
 * Only the thread factory is replaced. The core and maximum size, the queue, the rejection policy and the shutdown wait of a
 * pool stay as the pool declares them, so the concurrency limit and the back pressure are the same on both kinds of thread.
 */
public final class ContexaVirtualThreads {

    private static volatile Environment applicationEnvironment;

    private ContexaVirtualThreads() {
    }

    /**
     * Whether virtual threads can end this JVM: Java 21, 22 and 23 on Windows (JDK-8335362, fixed in Java 24 and in no update
     * of Java 21 so far). When a virtual thread goes on after a wait, the JVM puts its frames back on the stack of the carrier
     * thread at once. Windows hands a stack out page by page from the top, so frames deeper than any the carrier had before lie
     * beyond the pages it has, and the process ends with 0xC0000005, without a log line or an error file. A request that waits
     * for the database deep in the filters and the persistence layer is enough.
     */
    public static boolean canEndThisJvm() {
        return canEndTheJvm(System.getProperty("os.name", ""), Runtime.version().feature());
    }

    static boolean canEndTheJvm(String osName, int javaFeature) {
        return osName.startsWith("Windows") && javaFeature >= 21 && javaFeature <= 23;
    }

    /** Whether the application runs its blocking work on virtual threads: Spring Boot's own test for it. */
    public static boolean isActive(Environment environment) {
        Objects.requireNonNull(environment, "environment");
        return Threading.VIRTUAL.isActive(environment);
    }

    /**
     * Gives the pool virtual worker threads named {@code threadNamePrefix} followed by a counter, when
     * {@link #isActive(Environment)}; otherwise leaves the pool as it is. Call it before the pool is initialized.
     */
    public static void apply(ThreadPoolTaskExecutor executor, Environment environment, String threadNamePrefix) {
        Objects.requireNonNull(executor, "executor");
        if (isActive(environment)) {
            executor.setThreadFactory(virtualThreadFactory(threadNamePrefix));
        }
    }

    /**
     * The thread factory for a pool that is built from a {@code ThreadPoolExecutor} rather than a
     * {@link ThreadPoolTaskExecutor}: virtual threads named {@code threadNamePrefix} followed by a counter when
     * {@link #isActive(Environment)}, otherwise {@code platformFactory}.
     */
    public static ThreadFactory factory(Environment environment, String threadNamePrefix, ThreadFactory platformFactory) {
        Objects.requireNonNull(platformFactory, "platformFactory");
        return isActive(environment) ? virtualThreadFactory(threadNamePrefix) : platformFactory;
    }

    /**
     * Remembers the environment of the application for the pools that live as long as the JVM and are created without a bean
     * context (the static pools of the model call, the retrieval and the background work). The environment is kept by
     * reference and read when such a pool is first created, which is after the configuration files are loaded, so the
     * answer of {@code spring.threads.virtual.enabled} is the one the application finally has.
     */
    public static void bind(Environment environment) {
        applicationEnvironment = Objects.requireNonNull(environment, "environment");
    }

    /** Whether the bound application environment runs Contexa blocking work on virtual threads. */
    public static boolean isApplicationVirtual() {
        Environment environment = applicationEnvironment;
        return environment != null && isActive(environment);
    }

    /**
     * Unpooled virtual-thread executor (one virtual thread per task, per JEP 444) when the bound application
     * environment has virtual threads active; returns null on Java 17 or when virtual threads are disabled.
     */
    public static Executor applicationVirtualExecutor(String threadNamePrefix) {
        Objects.requireNonNull(threadNamePrefix, "threadNamePrefix");
        return isApplicationVirtual() ? new VirtualThreadTaskExecutor(threadNamePrefix) : null;
    }

    /**
     * Virtual thread factory named {@code threadNamePrefix} followed by a counter when the bound application
     * environment has virtual threads active; returns null on Java 17 or when virtual threads are disabled.
     */
    public static ThreadFactory applicationVirtualThreadFactory(String threadNamePrefix) {
        Objects.requireNonNull(threadNamePrefix, "threadNamePrefix");
        return isApplicationVirtual() ? virtualThreadFactory(threadNamePrefix) : null;
    }

    /**
     * For a pool that is created once for the JVM: virtual threads named {@code threadNamePrefix} followed by a counter when
     * an environment was {@linkplain #bind(Environment) bound} and {@link #isActive(Environment)} holds for it, otherwise
     * {@code platformFactory}. Without a bound environment (a unit test, a library used without Spring Boot) the pool keeps
     * its platform threads.
     */
    public static ThreadFactory applicationFactory(String threadNamePrefix, ThreadFactory platformFactory) {
        Objects.requireNonNull(platformFactory, "platformFactory");
        Environment environment = applicationEnvironment;
        return environment != null && isActive(environment) ? virtualThreadFactory(threadNamePrefix) : platformFactory;
    }

    private static ThreadFactory virtualThreadFactory(String threadNamePrefix) {
        Objects.requireNonNull(threadNamePrefix, "threadNamePrefix");
        return new VirtualThreadTaskExecutor(threadNamePrefix).getVirtualThreadFactory();
    }
}
