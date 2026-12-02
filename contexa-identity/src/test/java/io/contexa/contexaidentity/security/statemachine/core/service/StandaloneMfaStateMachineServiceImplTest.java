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
package io.contexa.contexaidentity.security.statemachine.core.service;

import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.statemachine.config.StateMachineProperties;
import io.contexa.contexaidentity.security.statemachine.core.persist.InMemoryStateMachinePersist;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.statemachine.support.StateContextHelper;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.messaging.Message;
import org.springframework.security.core.Authentication;
import org.springframework.statemachine.ExtendedState;
import org.springframework.statemachine.StateMachine;
import org.springframework.statemachine.StateMachineEventResult;
import org.springframework.statemachine.access.StateMachineAccess;
import org.springframework.statemachine.access.StateMachineAccessor;
import org.springframework.statemachine.config.StateMachineFactory;
import java.lang.reflect.Method;
import org.springframework.statemachine.persist.StateMachinePersister;
import org.springframework.statemachine.state.State;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class StandaloneMfaStateMachineServiceImplTest {

    @Mock
    private StateMachineFactory<MfaState, MfaEvent> stateMachineFactory;

    @Mock
    private StateMachinePersister<MfaState, MfaEvent, String> stateMachinePersister;

    @Mock
    private InMemoryStateMachinePersist inMemoryStateMachinePersist;

    @Mock
    private StateMachine<MfaState, MfaEvent> stateMachine;

    @Mock
    private ExtendedState extendedState;

    @Mock
    private StateMachineAccess<MfaState, MfaEvent> stateMachineAccessor;

    @Mock
    private StateMachineAccessor<MfaState, MfaEvent> accessorMock;

    @Mock
    private State<MfaState, MfaEvent> mockState;

    @Mock
    private Authentication authentication;

    @Mock
    private HttpServletRequest request;

    private StandaloneMfaStateMachineServiceImpl service;
    private StateMachineProperties properties;

    @BeforeEach
    void setUp() {
        properties = new StateMachineProperties();
        properties.getMfa().setTransitionTimeoutSeconds(5);
        service = new StandaloneMfaStateMachineServiceImpl(
                stateMachineFactory,
                stateMachinePersister,
                properties,
                inMemoryStateMachinePersist
        );

        when(stateMachineFactory.getStateMachine(anyString())).thenReturn(stateMachine);
        when(stateMachine.getExtendedState()).thenReturn(extendedState);
        when(extendedState.getVariables()).thenReturn(new HashMap<>());
        when(stateMachine.getStateMachineAccessor()).thenReturn(accessorMock);
        
        // Mock doWithAllRegions
        doAnswer(invocation -> {
            Object function = invocation.getArgument(0);
            try {
                Method method = null;
                for (Method m : function.getClass().getMethods()) {
                    if (m.getName().equals("apply") || m.getName().equals("accept")) {
                        method = m;
                        break;
                    }
                }
                if (method != null) {
                    method.setAccessible(true);
                    method.invoke(function, stateMachineAccessor);
                }
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
            return null;
        }).when(accessorMock).doWithAllRegions(any());

        when(stateMachineAccessor.resetStateMachineReactively(any())).thenReturn(Mono.empty());
        when(stateMachine.startReactively()).thenReturn(Mono.empty());
        when(stateMachine.stopReactively()).thenReturn(Mono.empty());
    }

    @Test
    @DisplayName("releaseStateMachine should delete persisted in-memory state")
    void releaseStateMachineDeletesPersistedState() {
        service.releaseStateMachine("session-1");
        verify(inMemoryStateMachinePersist).delete("session-1");
    }

    @Test
    @DisplayName("initializeStateMachine should acquire lock, initialize and persist State Machine")
    void initializeStateMachineSuccessfully() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");

        service.initializeStateMachine(context, request);

        verify(stateMachineFactory).getStateMachine("session-1");
        verify(accessorMock).doWithAllRegions(any());
        verify(stateMachinePersister).persist(stateMachine, "session-1");
    }

    @Test
    @DisplayName("initializeStateMachine throws exception when failed to acquire lock")
    void initializeStateMachineThrowsExceptionOnLockTimeout() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");

        // Make another thread take the lock
        service.tryAcquireLock("session-1", 1, TimeUnit.SECONDS);

        // service.tryAcquireLock was called directly here instead of forcing a short lock timeout, so
        // initializeStateMachine fails to take the lock of the same session or meets a deadlock scenario;
        // the exception is checked on the test thread right away, reactive timeouts considered
        StandaloneMfaStateMachineServiceImpl customService = new StandaloneMfaStateMachineServiceImpl(
                stateMachineFactory,
                stateMachinePersister,
                properties,
                inMemoryStateMachinePersist
        ) {
            @Override
            protected boolean tryAcquireLock(String sessionId, long waitTime, TimeUnit unit) {
                return false; // the lock is never taken
            }
        };

        assertThatThrownBy(() -> customService.initializeStateMachine(context, request))
                .isInstanceOf(AbstractMfaStateMachineService.MfaStateMachineBusyException.class)
                .hasMessageContaining("MFA session is busy");
    }

    @Test
    @DisplayName("sendEvent successfully transitions state and synchronizes context")
    void sendEventSuccessfully() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");
        context.setVersion(2);
        when(stateMachine.getState()).thenReturn(mockState);
        when(mockState.getId()).thenReturn(MfaState.AWAITING_FACTOR_SELECTION);

        StateMachineEventResult<MfaState, MfaEvent> eventResult = mock(StateMachineEventResult.class);
        when(eventResult.getResultType()).thenReturn(StateMachineEventResult.ResultType.ACCEPTED);
        when(stateMachine.sendEvent(any(Mono.class))).thenReturn(Flux.just(eventResult));

        try (MockedStatic<StateContextHelper> helperMock = mockStatic(StateContextHelper.class)) {
            FactorContext contextFromSm = new FactorContext("session-1", authentication, MfaState.AWAITING_FACTOR_SELECTION, "test-flow");
            contextFromSm.setVersion(2);
            helperMock.when(() -> StateContextHelper.getFactorContext(any(StateMachine.class))).thenReturn(contextFromSm);

            boolean result = service.sendEvent(MfaEvent.PRIMARY_AUTH_SUCCESS, context, request);

            assertThat(result).isTrue();
            assertThat(context.getCurrentState()).isEqualTo(MfaState.AWAITING_FACTOR_SELECTION);
            assertThat(context.getVersion()).isEqualTo(2);
            verify(stateMachinePersister).persist(stateMachine, "session-1");
        }
    }

    @Test
    @DisplayName("sendEvent returns false when event is rejected")
    void sendEventRejected() {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");
        when(stateMachine.getState()).thenReturn(mockState);
        when(mockState.getId()).thenReturn(MfaState.NONE);

        StateMachineEventResult<MfaState, MfaEvent> eventResult = mock(StateMachineEventResult.class);
        when(eventResult.getResultType()).thenReturn(StateMachineEventResult.ResultType.DENIED);
        when(stateMachine.sendEvent(any(Mono.class))).thenReturn(Flux.just(eventResult));

        boolean result = service.sendEvent(MfaEvent.SUBMIT_FACTOR_CREDENTIAL, context, request);

        assertThat(result).isFalse();
    }

    @Test
    @DisplayName("getFactorContext returns retrieved context from State Machine")
    void getFactorContextRetrieval() {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");
        try (MockedStatic<StateContextHelper> helperMock = mockStatic(StateContextHelper.class)) {
            helperMock.when(() -> StateContextHelper.getFactorContext(any(StateMachine.class))).thenReturn(context);

            FactorContext retrieved = service.getFactorContext("session-1");

            assertThat(retrieved).isSameAs(context);
        }
    }

    @Test
    @DisplayName("saveFactorContext successfully restores and persists state")
    void saveFactorContextSuccessfully() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.AWAITING_FACTOR_SELECTION, "test-flow");

        service.saveFactorContext(context);

        verify(stateMachinePersister).restore(stateMachine, "session-1");
        verify(stateMachinePersister).persist(stateMachine, "session-1");
    }

    @Test
    @DisplayName("sendEvent refuses the event when the stored flow cannot be restored, and writes nothing")
    void sendEventRefusedWhenRestoreFails() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.FACTOR_VERIFICATION_PENDING, "test-flow");
        doThrow(new IllegalStateException("unreadable")).when(stateMachinePersister).restore(stateMachine, "session-1");

        assertThatThrownBy(() -> service.sendEvent(MfaEvent.FACTOR_VERIFIED_SUCCESS, context, request))
                .isInstanceOf(AbstractMfaStateMachineService.MfaStateMachineException.class)
                .hasRootCauseMessage("unreadable");

        verify(stateMachine, never()).sendEvent(any(Mono.class));
        verify(stateMachineAccessor, never()).resetStateMachineReactively(any());
        verify(stateMachinePersister, never()).persist(any(), anyString());
    }

    @Test
    @DisplayName("saveFactorContext refuses to save when the stored flow cannot be restored, and writes nothing")
    void saveFactorContextRefusedWhenRestoreFails() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.FACTOR_VERIFICATION_PENDING, "test-flow");
        doThrow(new IllegalStateException("unreadable")).when(stateMachinePersister).restore(stateMachine, "session-1");

        assertThatThrownBy(() -> service.saveFactorContext(context))
                .isInstanceOf(AbstractMfaStateMachineService.MfaStateMachineException.class)
                .hasRootCauseMessage("unreadable");

        verify(stateMachinePersister, never()).persist(any(), anyString());
    }

    @Test
    @DisplayName("updateStateOnly forces target state and persists")
    void updateStateOnlySuccessfully() throws Exception {
        FactorContext context = new FactorContext("session-1", authentication, MfaState.NONE, "test-flow");
        try (MockedStatic<StateContextHelper> helperMock = mockStatic(StateContextHelper.class)) {
            helperMock.when(() -> StateContextHelper.getFactorContext(any(StateMachine.class))).thenReturn(context);

            boolean result = service.updateStateOnly("session-1", MfaState.MFA_SUCCESSFUL);

            assertThat(result).isTrue();
            assertThat(context.getCurrentState()).isEqualTo(MfaState.MFA_SUCCESSFUL);
            verify(stateMachinePersister).persist(stateMachine, "session-1");
        }
    }

    @Test
    @DisplayName("Locks prevent concurrent access to the same session")
    void locksPreventConcurrentAccess() throws Exception {
        CountDownLatch latch1 = new CountDownLatch(1);
        CountDownLatch latch2 = new CountDownLatch(1);
        AtomicBoolean lockAcquiredByThread2 = new AtomicBoolean(false);

        ExecutorService executor = Executors.newFixedThreadPool(2);

        // Thread 1: takes the lock and waits
        executor.submit(() -> {
            try {
                boolean locked = service.tryAcquireLock("session-lock", 1, TimeUnit.SECONDS);
                if (locked) {
                    latch1.countDown(); // tells thread 2 the lock was taken
                    latch2.await();     // waits until thread 2 finished its attempt
                    service.releaseLock("session-lock");
                }
            } catch (Exception e) {
                Thread.currentThread().interrupt();
            }
        });

        // Thread 2: tries the lock before thread 1 releases it (must fail)
        executor.submit(() -> {
            try {
                latch1.await(); // waits until thread 1 holds the lock
                boolean locked = service.tryAcquireLock("session-lock", 200, TimeUnit.MILLISECONDS);
                lockAcquiredByThread2.set(locked);
                latch2.countDown();
            } catch (Exception e) {
                Thread.currentThread().interrupt();
            }
        });

        executor.shutdown();
        executor.awaitTermination(3, TimeUnit.SECONDS);

        assertThat(lockAcquiredByThread2.get()).isFalse();
    }
}

