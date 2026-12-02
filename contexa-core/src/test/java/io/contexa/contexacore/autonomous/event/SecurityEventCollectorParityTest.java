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
package io.contexa.contexacore.autonomous.event;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.tiered.SecurityDecision;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustEventCategory;
import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.autonomous.event.listener.InMemorySecurityEventCollector;
import io.contexa.contexacore.autonomous.event.listener.KafkaSecurityEventCollector;
import io.contexa.contexacore.autonomous.event.publisher.InMemorySecurityEventPublisher;
import io.contexa.contexacore.properties.SecurityKafkaProperties;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.kafka.core.KafkaTemplate;

import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SecurityEventCollectorParityTest {

    @Test
    @DisplayName("The standalone and distributed paths must produce the same SecurityEvent shape for the same ZeroTrust input")
    void shouldProduceEquivalentSecurityEventsAcrossStandaloneAndDistributedPaths() throws Exception {
        ZeroTrustSpringEvent sourceEvent = ZeroTrustSpringEvent.builder("test")
                .category(ZeroTrustEventCategory.AUTHORIZATION)
                .eventType("METHOD")
                .userId("user-1")
                .sessionId("session-1")
                .clientIp("192.168.1.10")
                .userAgent("Mozilla/5.0")
                .payload(Map.of("action", "ALLOW", "resource", "/admin/api/security-test/sensitive/resource-001"))
                .build();

        AtomicReference<SecurityEvent> standaloneResult = new AtomicReference<>();
        InMemorySecurityEventCollector inMemoryCollector = new InMemorySecurityEventCollector();
        inMemoryCollector.registerListener(new CapturingListener(standaloneResult));
        new InMemorySecurityEventPublisher(inMemoryCollector).publishGenericSecurityEvent(sourceEvent);

        AtomicReference<SecurityEvent> kafkaResult = new AtomicReference<>();
        ObjectMapper objectMapper = mock(ObjectMapper.class);
        KafkaSecurityEventCollector kafkaCollector = new KafkaSecurityEventCollector(
                objectMapper,
                mock(KafkaTemplate.class),
                new SecurityKafkaProperties());
        kafkaCollector.registerListener(new CapturingListener(kafkaResult));
        when(objectMapper.readValue("{json}", ZeroTrustSpringEvent.class)).thenReturn(sourceEvent);
        kafkaCollector.consumeZeroTrustEvents("{json}",
                "security.events.authorization.method", 0, 1L, null);

        assertThat(kafkaResult.get()).isNotNull();
        assertThat(standaloneResult.get()).isNotNull();
        assertEquivalent(standaloneResult.get(), kafkaResult.get());
    }

    @Test
    @DisplayName("Listener action filters should use final autonomous action")
    void listenerActionFiltersShouldUseFinalAutonomousAction() {
        SecurityEvent event = SecurityEvent.builder().eventId("event-final-action").build();
        AtomicReference<SecurityEvent> sink = new AtomicReference<>();
        CapturingListener listener = new CapturingListener(sink);
        SecurityDecision challenge = SecurityDecision.builder()
                .action(ZeroTrustAction.ESCALATE)
                .autonomousAction(ZeroTrustAction.CHALLENGE)
                .build();

        listener.onChallengeEvent(event, challenge);

        assertThat(sink.get()).isSameAs(event);
        sink.set(null);
        listener.onHighRiskEventByAction(event, challenge);
        assertThat(sink.get()).isNull();

        SecurityDecision block = SecurityDecision.builder()
                .action(ZeroTrustAction.ALLOW)
                .autonomousAction(ZeroTrustAction.BLOCK)
                .build();
        listener.onBlockEvent(event, block);
        assertThat(sink.get()).isSameAs(event);
    }

    private void assertEquivalent(SecurityEvent standalone, SecurityEvent distributed) {
        assertThat(distributed.getUserId()).isEqualTo(standalone.getUserId());
        assertThat(distributed.getSessionId()).isEqualTo(standalone.getSessionId());
        assertThat(distributed.getSourceIp()).isEqualTo(standalone.getSourceIp());
        assertThat(distributed.getUserAgent()).isEqualTo(standalone.getUserAgent());
        assertThat(distributed.getSource()).isEqualTo(standalone.getSource());
        assertThat(distributed.getSeverity()).isEqualTo(standalone.getSeverity());
        assertThat(distributed.getDescription()).isEqualTo(standalone.getDescription());
        assertThat(distributed.getMetadata()).containsEntry("action", standalone.getMetadata().get("action"));
        assertThat(distributed.getMetadata()).containsEntry("resource", standalone.getMetadata().get("resource"));
        assertThat(distributed.getMetadata()).containsKey("ingestAt");
        assertThat(standalone.getMetadata()).containsKey("ingestAt");
        assertThat(distributed.getMetadata()).containsEntry("zerotrust.category", "AUTHORIZATION");
        assertThat(distributed.getMetadata()).containsEntry("zerotrust.eventType", "METHOD");
    }

    private static final class CapturingListener implements SecurityEventListener {
        private final AtomicReference<SecurityEvent> sink;

        private CapturingListener(AtomicReference<SecurityEvent> sink) {
            this.sink = sink;
        }

        @Override
        public void onSecurityEvent(SecurityEvent event) {
            sink.set(event);
        }

        @Override
        public String getListenerName() {
            return "capturing-listener";
        }
    }
}
