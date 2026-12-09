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
package io.contexa.contexacore.autonomous.service.impl;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.event.SecurityEventCollector;
import io.contexa.contexacore.autonomous.event.SecurityEventListener;
import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustCoverageCounter;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;

@ExtendWith(MockitoExtension.class)
class SecurityMonitoringServiceTest {

    @Mock
    private SecurityEventCollector eventCollector;

    private SecurityMonitoringService service;

    @AfterEach
    void tearDown() {
        if (service != null) {
            service.shutdown();
        }
    }

    @Test
    @DisplayName("An event that arrives before the processor is registered stays in the queue and is processed in a later batch")
    void shouldQueueEventsUntilProcessorBecomesAvailable() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(32);
        properties.getMonitor().setBatchSize(4);
        properties.getMonitor().setFlushIntervalMs(20);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        SecurityEvent event = SecurityEvent.builder()
                .eventId("evt-queued")
                .userId("user-1")
                .build();

        listener.onSecurityEvent(event);

        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<List<SecurityEvent>> processedBatch = new AtomicReference<>();
        service.setBatchProcessor(events -> {
            processedBatch.set(events);
            latch.countDown();
        });

        assertThat(latch.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(processedBatch.get()).hasSize(1);
        assertThat(processedBatch.get().get(0).getEventId()).isEqualTo("evt-queued");
        assertThat(processedBatch.get().get(0).getMetadata())
                .containsEntry("queueMode", "IN_MEMORY_BOUNDED")
                .containsEntry("queueEnqueuePolicy", "BLOCK")
                .containsKeys("queuedAt", "dequeuedAt", "batchId", "batchSize");
    }

    @Test
    @DisplayName("A deferred event is processed again ahead of new events")
    void shouldDispatchDeferredEventBeforeNewlyQueuedEvent() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(32);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(20);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        SecurityEvent deferred = SecurityEvent.builder().eventId("evt-deferred").userId("user-1").build();
        SecurityEvent normal = SecurityEvent.builder().eventId("evt-normal").userId("user-2").build();

        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<List<SecurityEvent>> firstBatch = new AtomicReference<>();
        service.deferEvent(deferred, "retry");
        service.setBatchProcessor(events -> {
            firstBatch.compareAndSet(null, events);
            latch.countDown();
        });
        listener.onSecurityEvent(normal);

        assertThat(latch.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(firstBatch.get()).extracting(SecurityEvent::getEventId).containsExactly("evt-deferred");
    }

    @Test
    @DisplayName("Events still in the queue are drained even after shutdown")
    void shouldDrainQueuedEventsAfterShutdownSignal() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(32);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(20);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<List<SecurityEvent>> drained = new AtomicReference<>();
        service.setBatchProcessor(events -> {
            drained.set(events);
            latch.countDown();
        });

        SecurityEvent event = SecurityEvent.builder().eventId("evt-drain").userId("user-1").build();
        listener.onSecurityEvent(event);
        service.shutdown();

        assertThat(latch.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(drained.get()).extracting(SecurityEvent::getEventId).containsExactly("evt-drain");
    }

    @Test
    @DisplayName("While the queue is full a further event blocks, and it goes on once a slot opens")
    void shouldBlockAdditionalEnqueueWhenQueueIsFull() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(1);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(20);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        SecurityEvent first = SecurityEvent.builder().eventId("evt-first").userId("user-1").build();
        SecurityEvent second = SecurityEvent.builder().eventId("evt-second").userId("user-2").build();
        listener.onSecurityEvent(first);

        var executor = Executors.newSingleThreadExecutor();
        try {
            Future<?> blockedEnqueue = executor.submit(() -> listener.onSecurityEvent(second));
            Thread.sleep(100L);
            assertThat(blockedEnqueue.isDone()).isFalse();

            CountDownLatch latch = new CountDownLatch(2);
            service.setBatchProcessor(events -> latch.countDown());

            assertThat(latch.await(2, TimeUnit.SECONDS)).isTrue();
            blockedEnqueue.get(2, TimeUnit.SECONDS);
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    @DisplayName("batch dispatch failures should stop requeueing after retry budget is exhausted")
    void shouldStopRequeueingFailedBatchAfterRetryBudgetIsExhausted() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getAgent().setMaxDeferredRetries(1);
        properties.getMonitor().setQueueSize(32);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(20);

        CountDownLatch attemptsLatch = new CountDownLatch(2);
        AtomicInteger attempts = new AtomicInteger();

        service = new SecurityMonitoringService(eventCollector, properties);
        ZeroTrustCoverageCounter coverage = new ZeroTrustCoverageCounter(null, "node", null);
        service.setCoverageCounter(coverage);
        service.setBatchProcessor(events -> {
            attempts.incrementAndGet();
            attemptsLatch.countDown();
            throw new IllegalStateException("processor unavailable");
        });
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        SecurityEvent event = SecurityEvent.builder().eventId("evt-requeue-budget").userId("user-1").build();
        event.addMetadata("zerotrust.category", "AUTHORIZATION");
        listener.onSecurityEvent(event);

        assertThat(attemptsLatch.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(waitForMetadata(event, "batchRequeueExhausted", true)).isTrue();
        Thread.sleep(100L);

        assertThat(attempts.get()).isEqualTo(2);
        assertThat(event.getMetadata())
                .containsEntry("batchDispatchFailureCount", 2)
                .containsEntry("batchRequeueExhausted", true)
                .containsEntry("batchRequeueExhaustedReason", "max_batch_requeue_attempts_exceeded");
        // The protected call the dropped event was for is a skip.
        assertThat(coverage.pendingSkipped(ZeroTrustCoverageCounter.BATCH_REQUEUE_EXHAUSTED)).isEqualTo(1);
    }

    @Test
    @DisplayName("what the analysis is done with goes to the collector, and a collector that fails stops nothing")
    void shouldTellTheCollectorAnEventIsSettled() {
        service = new SecurityMonitoringService(eventCollector, new SecurityPlaneProperties());
        SecurityEvent event = SecurityEvent.builder().eventId("evt-settled").userId("user-1").build();
        doThrow(new IllegalStateException("collector stopped")).when(eventCollector).settled(event);

        assertThatCode(() -> service.settled(event)).doesNotThrowAnyException();

        verify(eventCollector).settled(event);
    }

    @Test
    @DisplayName("the listener of the queue says its events go on after it returns")
    void shouldSayItsEventsAreSettledLater() {
        service = new SecurityMonitoringService(eventCollector, new SecurityPlaneProperties());
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());

        assertThat(listenerCaptor.getValue().settlesItsEvents()).isTrue();
    }

    @Test
    @DisplayName("an event given up after its batch failed is settled, so it holds nothing back")
    void shouldSettleAnEventDroppedAfterTheRequeueBudget() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(4);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(10);
        properties.getAgent().setMaxDeferredRetries(1);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.setBatchProcessor(events -> {
            throw new IllegalStateException("the agent is stopped");
        });
        service.initialize();
        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEvent event = SecurityEvent.builder().eventId("evt-given-up").userId("user-1").build();

        listenerCaptor.getValue().onSecurityEvent(event);

        verify(eventCollector, timeout(3000)).settled(event);
    }

    @Test
    @DisplayName("Requeueing a failed batch when the main queue is saturated does not deadlock the single dispatcher")
    void shouldNotDeadlockWhenRequeueingFailedBatchIntoSaturatedQueue() throws Exception {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(1);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(10);
        properties.getMonitor().setEnqueueTimeoutMs(500L);
        properties.getAgent().setMaxDeferredRetries(2);

        service = new SecurityMonitoringService(eventCollector, properties);
        AtomicInteger attempts = new AtomicInteger(0);
        CountDownLatch succeeded = new CountDownLatch(2);
        CountDownLatch firstBatchEntered = new CountDownLatch(1);
        CountDownLatch releaseFirstBatch = new CountDownLatch(1);
        service.setBatchProcessor(events -> {
            if ("evt-fail-once".equals(events.get(0).getEventId()) && attempts.incrementAndGet() == 1) {
                firstBatchEntered.countDown();
                try {
                    releaseFirstBatch.await(2, TimeUnit.SECONDS);
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
                throw new IllegalStateException("transient failure");
            }
            succeeded.countDown();
        });
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        listener.onSecurityEvent(SecurityEvent.builder().eventId("evt-fail-once").userId("user-1").build());
        assertThat(firstBatchEntered.await(2, TimeUnit.SECONDS)).isTrue();
        // Saturate the 1-slot main queue before the dispatcher fails and requeues evt-fail-once.
        listener.onSecurityEvent(SecurityEvent.builder().eventId("evt-fills-main-queue").userId("user-2").build());
        releaseFirstBatch.countDown();

        assertThat(succeeded.await(3, TimeUnit.SECONDS)).isTrue();
        assertThat(attempts.get()).isGreaterThanOrEqualTo(1);
    }

    @Test
    @DisplayName("Enqueueing into a permanently saturated queue sheds after enqueueTimeoutMs and settles the event")
    void shouldShedAndSettleWhenQueueRemainsFullPastEnqueueTimeout() {
        SecurityPlaneProperties properties = new SecurityPlaneProperties();
        properties.getMonitor().setQueueSize(1);
        properties.getMonitor().setBatchSize(1);
        properties.getMonitor().setFlushIntervalMs(20);
        properties.getMonitor().setEnqueueTimeoutMs(80L);

        service = new SecurityMonitoringService(eventCollector, properties);
        service.initialize();

        ArgumentCaptor<SecurityEventListener> listenerCaptor = ArgumentCaptor.forClass(SecurityEventListener.class);
        verify(eventCollector).registerListener(listenerCaptor.capture());
        SecurityEventListener listener = listenerCaptor.getValue();

        SecurityEvent first = SecurityEvent.builder().eventId("evt-1").userId("user-1").build();
        SecurityEvent overflow = SecurityEvent.builder().eventId("evt-overflow").userId("user-2").build();
        listener.onSecurityEvent(first);
        listener.onSecurityEvent(overflow);

        assertThat(service.droppedOnFullCount()).isEqualTo(1L);
        verify(eventCollector).settled(overflow);
    }

    private boolean waitForMetadata(SecurityEvent event, String key, Object expectedValue) throws InterruptedException {
        long deadlineAt = System.currentTimeMillis() + 2000L;
        while (System.currentTimeMillis() < deadlineAt) {
            if (expectedValue.equals(event.getMetadata().get(key))) {
                return true;
            }
            Thread.sleep(10L);
        }
        return expectedValue.equals(event.getMetadata().get(key));
    }
}
