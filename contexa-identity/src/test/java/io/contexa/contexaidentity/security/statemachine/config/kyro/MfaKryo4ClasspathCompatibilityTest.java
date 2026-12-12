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
package io.contexa.contexaidentity.security.statemachine.config.kyro;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.Registration;
import com.esotericsoftware.kryo.Serializer;
import com.esotericsoftware.kryo.io.Input;
import com.esotericsoftware.kryo.io.Output;
import com.esotericsoftware.kryo.serializers.FieldSerializer;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import io.contexa.contexaidentity.security.statemachine.support.StateContextHelper;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.statemachine.StateMachineContext;
import org.springframework.statemachine.support.DefaultExtendedState;
import org.springframework.statemachine.support.DefaultStateMachineContext;

import java.io.ByteArrayOutputStream;
import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;

/**
 * Verifies MFA Kryo serialization and allowlist invariants when {@code kryo-shaded:4.0.3}
 * precedes {@code kryo:5.x} on the classpath, as occurs in Maven / Spring Boot executable JARs
 * combining {@code spring-statemachine-data-redis} and {@code redisson}.
 */
class MfaKryo4ClasspathCompatibilityTest {

    private static final int HIGHEST_NUMBER_LOOKED_AT = 1023;

    private final PooledNode allowlisted = new PooledNode();
    private final RegistrationOptionalNode registrationOptional = new RegistrationOptionalNode();

    @Test
    @DisplayName("The Kryo loaded ahead on this classpath is Kryo 4 (kryo-shaded)")
    void theKryoLoadedOnThisClasspathIsKryo4() {
        assertThat(MfaKryoCompat.isKryo5()).isFalse();
        assertThat(new Kryo().isRegistrationRequired()).isFalse();
        assertThatThrownBy(() -> FieldSerializer.CachedField.class.getMethod("setValueClass", Class.class, Serializer.class))
                .isInstanceOf(NoSuchMethodException.class);
        assertThatCode(() -> FieldSerializer.CachedField.class.getMethod("setClass", Class.class, Serializer.class))
                .doesNotThrowAnyException();
    }

    @Test
    @DisplayName("Both Kryo instances of a flow still require registration under Kryo 4")
    void bothKryoInstancesRequireRegistration() {
        Kryo flow = allowlisted.flowKryo();

        assertThat(flow.isRegistrationRequired()).isTrue();
        assertThat(MfaKryoRegistrations.attributeValues(flow.getClassLoader()).isRegistrationRequired()).isTrue();
    }

    @Test
    @DisplayName("Flow and attribute registration tables keep the exact fixed IDs under Kryo 4")
    void registrationTablesKeepExactIds() {
        Kryo flow = allowlisted.flowKryo();
        Kryo attributes = MfaKryoRegistrations.attributeValues(flow.getClassLoader());

        assertThat(registrations(flow)).contains(
                "0 int",
                "1 java.lang.String",
                "9 void",
                "10 org.springframework.statemachine.StateMachineContext",
                "23 org.springframework.statemachine.support.ObservableMap",
                "32 io.contexa.contexaidentity.security.core.mfa.context.FactorContext",
                "44 java.time.Instant",
                "45 java.util.ImmutableCollections$List12",
                "46 java.util.ImmutableCollections$ListN");
        assertThat(registrations(attributes)).contains(
                "32 java.math.BigInteger",
                "34 java.util.UUID",
                "54 java.util.Arrays$ArrayList",
                "72 java.util.ImmutableCollections$List12",
                "78 java.util.ImmutableCollections$MapN",
                "81 io.contexa.contexacommon.enums.ZeroTrustAction");
    }

    @Test
    @DisplayName("An attribute outside the allowlist is not instantiated under Kryo 4")
    void anAttributeOutsideTheAllowlistIsNotMade() throws Exception {
        FactorContext written = aFlow();
        written.setAttribute("counted", new CountedValue());
        byte[] stored = write(registrationOptional, written);
        int made = CountedValue.MADE.get();

        FactorContext restored = read(allowlisted, stored);

        assertThat(restored.getAttribute("counted")).isNull();
        assertThat(CountedValue.MADE.get()).isEqualTo(made);
        assertThat(restored.getMfaSessionId()).isEqualTo(written.getMfaSessionId());
        assertThat(restored.getUsername()).isEqualTo(written.getUsername());
    }

    @Test
    @DisplayName("A flow naming a class outside the allowlist is rejected without instantiation under Kryo 4")
    void aFlowOutsideTheAllowlistIsNotRestored() throws Exception {
        FactorContext flow = aFlow();
        DefaultExtendedState extendedState = new DefaultExtendedState();
        StateContextHelper.setFactorContext(extendedState, flow);
        extendedState.getVariables().put("counted", new CountedValue());
        byte[] stored = registrationOptional.serialiseStateMachineContext(new DefaultStateMachineContext<>(
                flow.getCurrentState(), null, null, extendedState, null, flow.getMfaSessionId()));
        int made = CountedValue.MADE.get();

        assertThatThrownBy(() -> allowlisted.deserialiseStateMachineContext(stored))
                .hasStackTraceContaining("Class is not registered");
        assertThat(CountedValue.MADE.get()).isEqualTo(made);
    }

    static Stream<Named<Object>> everyValueOfTheAttributeTable() {
        return MfaKryoRegistrations.attributeTable().stream()
                .map(entry -> named(entry.id() + " " + entry.type().getName(), entry.sample()));
    }

    @ParameterizedTest
    @MethodSource("everyValueOfTheAttributeTable")
    @DisplayName("Every class of the attribute table round-trips under Kryo 4")
    void everyValueOfTheAttributeTableComesBack(Object sample) throws Exception {
        FactorContext written = aFlow();
        boolean held = !(sample instanceof Serializable);
        written.setAttribute("value", held ? new ArrayList<>(List.of(sample)) : sample);

        Object restored = read(allowlisted, write(allowlisted, written)).getAttribute("value");

        assertThat(restored).isNotNull();
        assertSameContents(held ? ((List<?>) restored).get(0) : restored, sample);
    }

    @Test
    @DisplayName("Pre-4.0.2 Spring Statemachine Kryo (without registerDefaults) is backfilled with identical IDs and wire compatibility under Kryo 4")
    void pre402StatemachineKryoBackfillsDefaultsWithExactWireCompatibility() throws Exception {
        Kryo pre402 = new Kryo();
        pre402.setClassLoader(Thread.currentThread().getContextClassLoader());
        allowlisted.configureKryoInstance(pre402);

        Kryo modern402 = allowlisted.flowKryo();
        assertThat(pre402.isRegistrationRequired()).isTrue();
        assertThat(registrations(pre402)).containsExactlyElementsOf(registrations(modern402));

        FactorContext written = aFlow();
        DefaultExtendedState extendedState = new DefaultExtendedState();
        StateContextHelper.setFactorContext(extendedState, written);
        DefaultStateMachineContext<MfaState, MfaEvent> context = new DefaultStateMachineContext<>(
                written.getCurrentState(), null, null, extendedState, null, written.getMfaSessionId());

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (Output out = new Output(baos)) {
            pre402.writeObject(out, context);
        }
        byte[] encodedByPre402 = baos.toByteArray();

        // Read by 4.0.2 pooled node
        FactorContext restoredBy402 = read(allowlisted, encodedByPre402);
        assertThat(restoredBy402.getMfaSessionId()).isEqualTo(written.getMfaSessionId());
        assertThat(restoredBy402.getUsername()).isEqualTo(written.getUsername());
        assertThat(restoredBy402.getAttribute("challengeReason")).isEqualTo("ZERO_TRUST_ADAPTIVE");

        // Reverse direction: bytes written by 4.0.2 pooled node read by pre-4.0.2 Kryo
        byte[] encodedBy402 = write(allowlisted, written);
        try (Input in = new Input(encodedBy402)) {
            @SuppressWarnings("unchecked")
            StateMachineContext<MfaState, MfaEvent> decoded = pre402.readObject(in, StateMachineContext.class);
            FactorContext restoredByPre402 = StateContextHelper.getFactorContext(decoded.getExtendedState());
            assertThat(restoredByPre402.getMfaSessionId()).isEqualTo(written.getMfaSessionId());
            assertThat(restoredByPre402.getUsername()).isEqualTo(written.getUsername());
        }
    }

    private static FactorContext aFlow() {
        FactorContext flow = new FactorContext("mfa-session",
                UsernamePasswordAuthenticationToken.authenticated("alice", null, List.of(new SimpleGrantedAuthority("ROLE_USER"))),
                MfaState.FACTOR_CHALLENGE_PRESENTED_AWAITING_VERIFICATION, "mfa");
        flow.setAttribute("challengeReason", "ZERO_TRUST_ADAPTIVE");
        return flow;
    }

    private static byte[] write(MfaKryoStateMachineSerialisationService node, FactorContext flow) throws Exception {
        DefaultExtendedState extendedState = new DefaultExtendedState();
        StateContextHelper.setFactorContext(extendedState, flow);
        return node.serialiseStateMachineContext(new DefaultStateMachineContext<>(
                flow.getCurrentState(), null, null, extendedState, null, flow.getMfaSessionId()));
    }

    private static FactorContext read(MfaKryoStateMachineSerialisationService node, byte[] stored) throws Exception {
        StateMachineContext<MfaState, MfaEvent> restored = node.deserialiseStateMachineContext(stored);
        return StateContextHelper.getFactorContext(restored.getExtendedState());
    }

    private static void assertSameContents(Object restored, Object written) {
        if (written instanceof Set<?> || written instanceof List<?> || written instanceof Map<?, ?>) {
            assertThat(restored).isEqualTo(written);
        } else if (written instanceof Collection<?> collection) {
            assertThat(new ArrayList<Object>((Collection<?>) restored)).isEqualTo(new ArrayList<Object>(collection));
        } else {
            assertThat(restored).isEqualTo(written);
        }
    }

    private static List<String> registrations(Kryo kryo) {
        List<String> found = new ArrayList<>();
        for (int id = 0; id <= HIGHEST_NUMBER_LOOKED_AT; id++) {
            Registration registration = kryo.getRegistration(id);
            if (registration != null) {
                found.add(id + " " + registration.getType().getName());
            }
        }
        return found;
    }

    private static final class PooledNode extends MfaKryoStateMachineSerialisationService {

        Kryo flowKryo() {
            Kryo kryo = pool.borrow();
            pool.release(kryo);
            return kryo;
        }
    }

    private static final class RegistrationOptionalNode extends MfaKryoStateMachineSerialisationService {

        @Override
        protected void configureKryoInstance(Kryo kryo) {
            super.configureKryoInstance(kryo);
            kryo.setRegistrationRequired(false);
            Kryo values = MfaKryoRegistrations.attributeValues(kryo.getClassLoader());
            values.setRegistrationRequired(false);
            kryo.register(FactorContext.class, factorContextSerializer(kryo, values), MfaKryoRegistrations.FIRST_CONTEXA_ID);
        }
    }

    public static class CountedValue implements Serializable {

        static final AtomicInteger MADE = new AtomicInteger();

        private String note = "counted";

        public CountedValue() {
            MADE.incrementAndGet();
        }

        public String getNote() {
            return note;
        }
    }
}
