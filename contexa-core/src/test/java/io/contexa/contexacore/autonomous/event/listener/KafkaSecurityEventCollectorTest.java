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
package io.contexa.contexacore.autonomous.event.listener;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.SecurityEventListener;
import io.contexa.contexacore.properties.SecurityKafkaProperties;
import java.lang.ref.WeakReference;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicReference;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Test;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.quality.Strictness;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.kafka.support.Acknowledgment;
import tools.jackson.databind.ObjectMapper;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class KafkaSecurityEventCollectorTest {

    @Mock
    private ObjectMapper objectMapper;

    @Mock
    private KafkaTemplate<String, Object> kafkaTemplate;

    @Mock
    private SecurityEventListener listener;

    @Mock
    private Acknowledgment acknowledgment;

    private KafkaSecurityEventCollector collector;

    @BeforeEach
    void setUp() {
        collector = new KafkaSecurityEventCollector(objectMapper, kafkaTemplate, new SecurityKafkaProperties());
        when(listener.getListenerName()).thenReturn("listener");
        when(listener.isActive()).thenReturn(true);
    }

    @Test
    @DisplayName("A duplicate listener registration is kept as one, and events go only to the active listener")
    void shouldPreventDuplicateRegistrationAndDispatchOnlyToActiveListeners() throws Exception {
        ZeroTrustSpringEvent event = ZeroTrustSpringEvent.builder("evt")
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType("METHOD")
                .userId("user-1")
                .sessionId("session-1")
                .clientIp("127.0.0.1")
                .payload(Map.of("action", "ALLOW"))
                .build();

        collector.registerListener(listener);
        collector.registerListener(listener);
        when(objectMapper.readValue(eq("{json}"), eq(ZeroTrustSpringEvent.class))).thenReturn(event);

        collector.consumeZeroTrustEvents("{json}", "security.events.auth", 0, 10L, acknowledgment);

        assertThat(collector.getStatistics()).containsEntry("listener_count", 1);
        var inOrder = inOrder(listener, acknowledgment);
        inOrder.verify(listener).onSecurityEvent(any());
        inOrder.verify(acknowledgment).acknowledge();
    }

    /** An analysed event holds its whole context, and nothing ever read the events kept here. */
    @Test
    @DisplayName("An event handed to the listener is not held on to")
    void shouldNotHoldTheEventOnceItsListenersHaveIt() throws Exception {
        WeakReference<Object> consumed = consumed();

        for (int attempt = 0; attempt < 100 && consumed.get() != null; attempt++) {
            System.gc();
            Thread.sleep(10);
        }

        assertThat(consumed.get()).isNull();
        assertThat(collector.getStatistics()).containsEntry("cache_size", 1);
    }

    private WeakReference<Object> consumed() throws Exception {
        ZeroTrustSpringEvent event = ZeroTrustSpringEvent.builder("evt")
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType("METHOD")
                .userId("user-1")
                .sessionId("session-1")
                .clientIp("127.0.0.1")
                .payload(Map.of("action", "ALLOW"))
                .build();
        AtomicReference<Object> received = new AtomicReference<>();
        SecurityEventListener keeping = new SecurityEventListener() {
            @Override
            public void onSecurityEvent(SecurityEvent securityEvent) {
                received.set(securityEvent);
            }
        };
        collector.registerListener(keeping);
        when(objectMapper.readValue(eq("{json}"), eq(ZeroTrustSpringEvent.class))).thenReturn(event);

        collector.consumeZeroTrustEvents("{json}", "security.events.auth", 0, 10L, acknowledgment);

        collector.unregisterListener(keeping);
        return new WeakReference<>(received.get());
    }

    @Test
    @DisplayName("After shutdown, consume is refused and nothing is acknowledged")
    void shouldRejectConsumeWhenCollectorStopped() throws Exception {
        collector.shutdown();

        collector.consumeZeroTrustEvents("{json}", "security.events.auth", 0, 11L, acknowledgment);

        verify(objectMapper, never()).readValue(any(String.class), eq(ZeroTrustSpringEvent.class));
        verify(acknowledgment, never()).acknowledge();
    }

    @Test
    @DisplayName("When the listener fails transiently, 1st failure retries without DLQ; persistent 2nd failure dispatches DLQ once and subsequent redeliveries deduplicate")
    void shouldRequestDlqAndAvoidAckWhenListenerFails() throws Exception {
        ZeroTrustSpringEvent event = ZeroTrustSpringEvent.builder("evt")
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType("METHOD")
                .userId("user-1")
                .sessionId("session-1")
                .clientIp("127.0.0.1")
                .payload(Map.of("action", "ALLOW"))
                .build();

        collector.registerListener(listener);
        when(objectMapper.readValue(eq("{json}"), eq(ZeroTrustSpringEvent.class))).thenReturn(event);
        doReturn(CompletableFuture.completedFuture(null))
                .when(kafkaTemplate).send(anyString(), any());
        Mockito.doThrow(new IllegalStateException("listener boom"))
                .when(listener).onSecurityEvent(any());

        // 1st transient failure: schedules redelivery without polluting DLQ yet.
        assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{json}", "security.events.auth", 1, 99L, acknowledgment))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("redelivery scheduled");

        verify(acknowledgment, never()).acknowledge();
        assertThat(collector.getStatistics())
                .containsEntry("redelivery_scheduled_count", 1L)
                .containsEntry("dlq_dispatch_requested_count", 0L)
                .containsEntry("dlq_dispatch_confirmed_count", 0L);

        // 2nd consecutive failure on same offset: dispatches to DLQ once.
        assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{json}", "security.events.auth", 1, 99L, acknowledgment))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("redelivery scheduled");

        assertThat(collector.getStatistics())
                .containsEntry("redelivery_scheduled_count", 2L)
                .containsEntry("dlq_dispatch_requested_count", 1L)
                .containsEntry("dlq_dispatch_confirmed_count", 1L);

        // 3rd redelivery failure on same offset: deduplicated (no second DLQ record).
        assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{json}", "security.events.auth", 1, 99L, acknowledgment))
                .isInstanceOf(IllegalStateException.class);

        assertThat(collector.getStatistics())
                .containsEntry("redelivery_scheduled_count", 3L)
                .containsEntry("dlq_dispatch_requested_count", 1L)
                .containsEntry("dlq_dispatch_confirmed_count", 1L);
    }

    @Test
    @DisplayName("A transient 1st-attempt failure that recovers on 2nd attempt never dispatches to DLQ")
    void shouldNotDispatchDlqWhenTransientFailureRecoversOnRedelivery() throws Exception {
        ZeroTrustSpringEvent event = ZeroTrustSpringEvent.builder("evt-recover")
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType("METHOD")
                .userId("user-1")
                .sessionId("session-1")
                .clientIp("127.0.0.1")
                .payload(Map.of("action", "ALLOW"))
                .build();

        collector.registerListener(listener);
        when(objectMapper.readValue(eq("{json}"), eq(ZeroTrustSpringEvent.class))).thenReturn(event);
        Mockito.doThrow(new IllegalStateException("transient glitch"))
                .doNothing()
                .when(listener).onSecurityEvent(any());

        assertThatThrownBy(() -> collector.consumeZeroTrustEvents("{json}", "security.events.auth", 0, 100L, acknowledgment))
                .isInstanceOf(IllegalStateException.class);
        collector.consumeZeroTrustEvents("{json}", "security.events.auth", 0, 100L, acknowledgment);

        verify(acknowledgment).acknowledge();
        assertThat(collector.getStatistics())
                .containsEntry("dlq_dispatch_requested_count", 0L)
                .containsEntry("redelivery_scheduled_count", 1L);
    }
}
