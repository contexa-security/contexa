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
package io.contexa.contexacore.infra.redis;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.redisson.api.RTopic;
import org.redisson.api.RedissonClient;
import org.redisson.api.listener.MessageListener;

import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyReloadBroadcasterTest {

    @Mock private RedissonClient redissonClient;
    @Mock private RTopic topic;

    private MessageListener<String> capturedListener;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        when(redissonClient.getTopic("contexa:policy:reload-signal")).thenReturn(topic);
        when(topic.addListener(eq(String.class), any(MessageListener.class))).thenAnswer(inv -> {
            capturedListener = inv.getArgument(1);
            return 1;
        });
    }

    // ── 1. Broadcast ────────────────────────────────────────────

    @Nested
    @DisplayName("Reload signal broadcast")
    class BroadcastTests {

        @Test
        @DisplayName("broadcastReload publishes a message that carries the instance ID")
        void broadcastPublishesMessage() {
            Runnable callback = mock(Runnable.class);
            PolicyReloadBroadcaster broadcaster = new PolicyReloadBroadcaster(redissonClient, callback);

            broadcaster.broadcastReload();

            ArgumentCaptor<String> msgCaptor = ArgumentCaptor.forClass(String.class);
            verify(topic).publishAsync(msgCaptor.capture());
            assertThat(msgCaptor.getValue()).startsWith("POLICY_RELOAD:");
        }

        @Test
        @DisplayName("A failed Redis publish does not propagate an exception")
        void broadcastHandlesPublishFailure() {
            Runnable callback = mock(Runnable.class);
            PolicyReloadBroadcaster broadcaster = new PolicyReloadBroadcaster(redissonClient, callback);
            when(topic.publishAsync(any())).thenThrow(new RuntimeException("Redis down"));

            broadcaster.broadcastReload();

            verify(callback, never()).run();
        }
    }

    // ── 2. Listener behaviour ───────────────────────────────────

    @Nested
    @DisplayName("Listener behaviour")
    class ListenerTests {

        @Test
        @DisplayName("A message from a remote instance runs the callback")
        void listenerExecutesCallback() {
            AtomicInteger callCount = new AtomicInteger(0);
            new PolicyReloadBroadcaster(redissonClient, callCount::incrementAndGet);

            capturedListener.onMessage("contexa:policy:reload-signal",
                    "POLICY_RELOAD:remote-instance-id");

            assertThat(callCount.get()).isEqualTo(1);
        }

        @Test
        @DisplayName("A message the instance published itself is ignored")
        void listenerIgnoresSelfMessages() {
            AtomicInteger callCount = new AtomicInteger(0);
            PolicyReloadBroadcaster broadcaster = new PolicyReloadBroadcaster(
                    redissonClient, callCount::incrementAndGet);

            broadcaster.broadcastReload();

            ArgumentCaptor<String> msgCaptor = ArgumentCaptor.forClass(String.class);
            verify(topic).publishAsync(msgCaptor.capture());
            String selfMessage = msgCaptor.getValue();

            capturedListener.onMessage("contexa:policy:reload-signal", selfMessage);

            assertThat(callCount.get()).isEqualTo(0);
        }

        @Test
        @DisplayName("A null message is ignored")
        void listenerIgnoresNullMessages() {
            AtomicInteger callCount = new AtomicInteger(0);
            new PolicyReloadBroadcaster(redissonClient, callCount::incrementAndGet);

            capturedListener.onMessage("contexa:policy:reload-signal", null);

            assertThat(callCount.get()).isEqualTo(0);
        }

        @Test
        @DisplayName("An unrelated message is ignored")
        void listenerIgnoresUnrelatedMessages() {
            AtomicInteger callCount = new AtomicInteger(0);
            new PolicyReloadBroadcaster(redissonClient, callCount::incrementAndGet);

            capturedListener.onMessage("contexa:policy:reload-signal", "SOME_OTHER_MESSAGE");

            assertThat(callCount.get()).isEqualTo(0);
        }

        @Test
        @DisplayName("The listener keeps working when the callback throws")
        void listenerHandlesCallbackException() {
            Runnable failingCallback = () -> { throw new RuntimeException("Callback failed"); };
            new PolicyReloadBroadcaster(redissonClient, failingCallback);

            capturedListener.onMessage("contexa:policy:reload-signal",
                    "POLICY_RELOAD:remote-id");

            // should not propagate exception
        }

        @Test
        @DisplayName("Several remote messages each run the callback")
        void multipleRemoteMessagesTriggerCallback() {
            AtomicInteger callCount = new AtomicInteger(0);
            new PolicyReloadBroadcaster(redissonClient, callCount::incrementAndGet);

            capturedListener.onMessage("ch", "POLICY_RELOAD:instance-a");
            capturedListener.onMessage("ch", "POLICY_RELOAD:instance-b");
            capturedListener.onMessage("ch", "POLICY_RELOAD:instance-c");

            assertThat(callCount.get()).isEqualTo(3);
        }

        /** The console's caches of an instance follow the signal another instance sends. */
        @Test
        @DisplayName("a remote signal runs every listener after the reload, a failing one does not stop the others")
        void remoteSignalRunsTheListeners() {
            StringBuilder order = new StringBuilder();
            PolicyReloadBroadcaster broadcaster = new PolicyReloadBroadcaster(redissonClient, () -> order.append("reload,"));
            broadcaster.addReloadListener(() -> { throw new IllegalStateException("cache down"); });
            broadcaster.addReloadListener(() -> order.append("ip-rules,"));
            broadcaster.addReloadListener(null);

            capturedListener.onMessage("ch", "POLICY_RELOAD:remote-id");

            assertThat(order).hasToString("reload,ip-rules,");
        }

        @Test
        @DisplayName("the instance's own signal runs no listener")
        void ownSignalRunsNoListener() {
            AtomicInteger listened = new AtomicInteger();
            PolicyReloadBroadcaster broadcaster = new PolicyReloadBroadcaster(redissonClient, () -> { });
            broadcaster.addReloadListener(listened::incrementAndGet);

            broadcaster.broadcastReload();
            ArgumentCaptor<String> sent = ArgumentCaptor.forClass(String.class);
            verify(topic).publishAsync(sent.capture());
            capturedListener.onMessage("ch", sent.getValue());

            assertThat(listened).hasValue(0);
        }
    }

    // ── 3. Registration ─────────────────────────────────────────

    @Nested
    @DisplayName("Topic registration")
    class RegistrationTests {

        @Test
        @DisplayName("The constructor registers the listener on the right topic")
        void constructorRegistersListener() {
            new PolicyReloadBroadcaster(redissonClient, () -> {});

            verify(redissonClient).getTopic("contexa:policy:reload-signal");
            verify(topic).addListener(eq(String.class), any(MessageListener.class));
        }
    }
}
