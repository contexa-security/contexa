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

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledForJreRange;
import org.junit.jupiter.api.condition.EnabledOnJre;
import org.junit.jupiter.api.condition.JRE;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.lang.reflect.Method;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.RejectedExecutionHandler;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ContexaVirtualThreadsTest {

    private static final String PREFIX = "contexa-virtual-test-";
    private static final String VIRTUAL_PROPERTY = "spring.threads.virtual.enabled";

    @Test
    @DisplayName("Without the property a pool keeps its platform threads and its own thread name prefix")
    void withoutThePropertyThePoolKeepsItsPlatformThreads() throws Exception {
        MockEnvironment environment = new MockEnvironment();
        ThreadPoolTaskExecutor executor = pool(environment);
        try {
            Thread worker = runOn(executor);

            assertThat(ContexaVirtualThreads.isActive(environment)).isFalse();
            assertThat(isVirtual(worker)).isFalse();
            assertThat(worker.getName()).startsWith(PREFIX);
        } finally {
            executor.shutdown();
        }
    }

    @Test
    @DisplayName("Without the property the platform thread factory is returned as it was given")
    void withoutThePropertyTheFactoryIsTheOneGiven() {
        ThreadFactory platform = Thread::new;

        assertThat(ContexaVirtualThreads.factory(new MockEnvironment(), PREFIX, platform)).isSameAs(platform);
    }

    @Test
    @EnabledForJreRange(min = JRE.JAVA_21)
    @DisplayName("On Java 21 or newer a pool of an application that runs virtual threads gets virtual workers with the same limits")
    void onJava21ThePoolGetsVirtualWorkersWithTheSameLimits() throws Exception {
        MockEnvironment environment = new MockEnvironment().withProperty(VIRTUAL_PROPERTY, "true");
        RejectedExecutionHandler handler = new ThreadPoolExecutor.AbortPolicy();
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(2);
        executor.setMaxPoolSize(4);
        executor.setQueueCapacity(8);
        executor.setThreadNamePrefix(PREFIX);
        executor.setRejectedExecutionHandler(handler);
        ContexaVirtualThreads.apply(executor, environment, PREFIX);
        executor.initialize();
        try {
            Thread worker = runOn(executor);

            assertThat(ContexaVirtualThreads.isActive(environment)).isTrue();
            assertThat(isVirtual(worker)).isTrue();
            assertThat(worker.getName()).startsWith(PREFIX);
            assertThat(executor.getCorePoolSize()).isEqualTo(2);
            assertThat(executor.getMaxPoolSize()).isEqualTo(4);
            ThreadPoolExecutor underlying = executor.getThreadPoolExecutor();
            assertThat(underlying.getQueue().remainingCapacity()).isEqualTo(8);
            assertThat(underlying.getRejectedExecutionHandler()).isSameAs(handler);
        } finally {
            executor.shutdown();
        }
    }

    @Test
    @EnabledForJreRange(min = JRE.JAVA_21)
    @DisplayName("On Java 21 or newer the factory of an application that runs virtual threads makes virtual threads")
    void onJava21TheFactoryMakesVirtualThreads() throws Exception {
        MockEnvironment environment = new MockEnvironment().withProperty(VIRTUAL_PROPERTY, "true");
        ThreadFactory platform = Thread::new;

        ThreadFactory factory = ContexaVirtualThreads.factory(environment, PREFIX, platform);
        CompletableFuture<Thread> captured = new CompletableFuture<>();
        Thread thread = factory.newThread(() -> captured.complete(Thread.currentThread()));
        thread.start();

        assertThat(factory).isNotSameAs(platform);
        assertThat(isVirtual(captured.get(10, TimeUnit.SECONDS))).isTrue();
        assertThat(thread.getName()).startsWith(PREFIX);
    }

    @Test
    @EnabledOnJre(JRE.JAVA_17)
    @DisplayName("On Java 17 the property changes nothing: platform workers, and no virtual thread executor is created")
    void onJava17ThePropertyChangesNothing() throws Exception {
        MockEnvironment environment = new MockEnvironment().withProperty(VIRTUAL_PROPERTY, "true");
        ThreadFactory platform = Thread::new;
        ThreadPoolTaskExecutor executor = pool(environment);
        try {
            Thread worker = runOn(executor);

            assertThat(ContexaVirtualThreads.isActive(environment)).isFalse();
            assertThat(ContexaVirtualThreads.factory(environment, PREFIX, platform)).isSameAs(platform);
            assertThat(isVirtual(worker)).isFalse();
            assertThat(worker.getName()).startsWith(PREFIX);
        } finally {
            executor.shutdown();
        }
    }

    @ParameterizedTest
    @CsvSource({"Windows 11, 21, true", "Windows Server 2022, 21, true", "Windows 10, 22, true", "Windows 11, 23, true",
            "Windows 11, 17, false", "Windows 11, 24, false", "Windows 11, 25, false", "Linux, 21, false", "Mac OS X, 21, false"})
    @DisplayName("Virtual threads can end the JVM on Windows from Java 21 to 23, and nowhere else (JDK-8335362)")
    void virtualThreadsCanEndTheJvmOnWindowsFromJava21To23(String osName, int javaFeature, boolean expected) {
        assertThat(ContexaVirtualThreads.canEndTheJvm(osName, javaFeature)).isEqualTo(expected);
    }

    @Test
    @DisplayName("An environment is required")
    void anEnvironmentIsRequired() {
        assertThatThrownBy(() -> ContexaVirtualThreads.isActive(null)).isInstanceOf(NullPointerException.class);
        assertThatThrownBy(() -> ContexaVirtualThreads.bind(null)).isInstanceOf(NullPointerException.class);
    }

    @AfterEach
    void leaveNoApplicationEnvironmentBound() {
        ContexaVirtualThreads.bind(new MockEnvironment());
    }

    @Test
    @DisplayName("A pool created for the whole JVM keeps its platform factory while the bound environment does not run virtual threads")
    void theApplicationFactoryIsThePlatformOneWithoutTheProperty() {
        ThreadFactory platform = Thread::new;
        ContexaVirtualThreads.bind(new MockEnvironment());

        assertThat(ContexaVirtualThreads.applicationFactory(PREFIX, platform)).isSameAs(platform);
    }

    @Test
    @EnabledForJreRange(min = JRE.JAVA_21)
    @DisplayName("On Java 21 or newer a pool created for the whole JVM gets virtual threads once the bound environment runs them")
    void theApplicationFactoryMakesVirtualThreadsWhenTheBoundEnvironmentRunsThem() throws Exception {
        ThreadFactory platform = Thread::new;
        MockEnvironment environment = new MockEnvironment();
        ContexaVirtualThreads.bind(environment);
        environment.setProperty(VIRTUAL_PROPERTY, "true");

        ThreadFactory factory = ContexaVirtualThreads.applicationFactory(PREFIX, platform);
        CompletableFuture<Thread> captured = new CompletableFuture<>();
        Thread thread = factory.newThread(() -> captured.complete(Thread.currentThread()));
        thread.start();

        assertThat(factory).isNotSameAs(platform);
        assertThat(isVirtual(captured.get(10, TimeUnit.SECONDS))).isTrue();
        assertThat(thread.getName()).startsWith(PREFIX);
    }

    @Test
    @EnabledOnJre(JRE.JAVA_17)
    @DisplayName("On Java 17 a pool created for the whole JVM keeps its platform factory although the property is true")
    void onJava17TheApplicationFactoryStaysPlatform() {
        ThreadFactory platform = Thread::new;
        ContexaVirtualThreads.bind(new MockEnvironment().withProperty(VIRTUAL_PROPERTY, "true"));

        assertThat(ContexaVirtualThreads.applicationFactory(PREFIX, platform)).isSameAs(platform);
    }

    private static ThreadPoolTaskExecutor pool(MockEnvironment environment) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setCorePoolSize(1);
        executor.setMaxPoolSize(1);
        executor.setThreadNamePrefix(PREFIX);
        ContexaVirtualThreads.apply(executor, environment, PREFIX);
        executor.initialize();
        return executor;
    }

    private static Thread runOn(ThreadPoolTaskExecutor executor) throws Exception {
        CompletableFuture<Thread> captured = new CompletableFuture<>();
        executor.execute(() -> captured.complete(Thread.currentThread()));
        return captured.get(10, TimeUnit.SECONDS);
    }

    /** Thread.isVirtual exists only on Java 21 or newer, and this class is compiled for Java 17. */
    private static boolean isVirtual(Thread thread) {
        try {
            Method method = Thread.class.getMethod("isVirtual");
            return (boolean) method.invoke(thread);
        } catch (NoSuchMethodException unsupported) {
            return false;
        } catch (ReflectiveOperationException failure) {
            throw new IllegalStateException(failure);
        }
    }
}
