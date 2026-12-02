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

import java.io.Serializable;
import java.util.ArrayList;
import java.util.BitSet;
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
 * A distributed deployment reads a stored MFA flow only as the classes of an allowlist. Both Kryo instances of a
 * flow require registration and write numbers that a fixed table gives, and a class outside the allowlist is never made
 * from stored bytes.
 */
class MfaKryoAllowlistTest {

    /** Numbers well above any number of the tables, so that a registration outside them would show. */
    private static final int HIGHEST_NUMBER_LOOKED_AT = 1023;

    private static final List<String> FLOW_REGISTRATIONS = List.of(
            "0 int",
            "1 java.lang.String",
            "2 float",
            "3 boolean",
            "4 byte",
            "5 char",
            "6 short",
            "7 long",
            "8 double",
            "9 org.springframework.statemachine.StateMachineContext",
            "10 org.springframework.statemachine.support.DefaultStateMachineContext",
            "11 org.springframework.messaging.MessageHeaders",
            "12 java.util.UUID",
            "13 java.util.HashMap",
            "14 java.util.LinkedHashMap",
            "15 java.util.TreeMap",
            "16 java.util.concurrent.ConcurrentHashMap",
            "17 java.util.ArrayList",
            "18 java.util.LinkedList",
            "19 java.util.HashSet",
            "20 java.util.LinkedHashSet",
            "21 java.util.TreeSet",
            "22 org.springframework.statemachine.support.ObservableMap",
            "32 io.contexa.contexaidentity.security.core.mfa.context.FactorContext",
            "33 io.contexa.contexaidentity.security.core.mfa.context.FactorContext$MfaAttemptDetail",
            "34 io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig",
            "35 io.contexa.contexaidentity.security.core.config.StateConfig",
            "36 io.contexa.contexacommon.enums.StateType",
            "37 io.contexa.contexaidentity.security.statemachine.enums.MfaState",
            "38 io.contexa.contexaidentity.security.statemachine.enums.MfaEvent",
            "39 io.contexa.contexacommon.enums.AuthType",
            "40 io.contexa.contexaidentity.security.handler.login.LoginFactsDetails",
            "41 java.util.concurrent.CopyOnWriteArrayList",
            "42 java.util.concurrent.atomic.AtomicReference",
            "43 java.util.concurrent.atomic.AtomicInteger",
            "44 java.time.Instant",
            "45 java.util.ImmutableCollections$List12",
            "46 java.util.ImmutableCollections$ListN");

    private static final List<String> ATTRIBUTE_REGISTRATIONS = List.of(
            "0 int",
            "1 java.lang.String",
            "2 float",
            "3 boolean",
            "4 byte",
            "5 char",
            "6 short",
            "7 long",
            "8 double",
            "32 java.math.BigInteger",
            "33 java.math.BigDecimal",
            "34 java.util.UUID",
            "35 java.util.Locale",
            "36 java.time.Instant",
            "37 java.time.Duration",
            "38 java.time.LocalDate",
            "39 java.time.LocalTime",
            "40 java.time.LocalDateTime",
            "41 java.time.OffsetDateTime",
            "42 java.time.ZonedDateTime",
            "43 java.util.ArrayList",
            "44 java.util.LinkedList",
            "45 java.util.HashMap",
            "46 java.util.LinkedHashMap",
            "47 java.util.TreeMap",
            "48 java.util.concurrent.ConcurrentHashMap",
            "49 java.util.HashSet",
            "50 java.util.LinkedHashSet",
            "51 java.util.TreeSet",
            "52 java.util.concurrent.CopyOnWriteArrayList",
            "53 java.util.EnumSet",
            "54 java.util.Arrays$ArrayList",
            "55 java.util.Collections$EmptyList",
            "56 java.util.Collections$EmptySet",
            "57 java.util.Collections$EmptyMap",
            "58 java.util.Collections$SingletonList",
            "59 java.util.Collections$SingletonSet",
            "60 java.util.Collections$SingletonMap",
            "61 java.util.Collections$UnmodifiableCollection",
            "62 java.util.Collections$UnmodifiableList",
            "63 java.util.Collections$UnmodifiableRandomAccessList",
            "64 java.util.Collections$UnmodifiableSet",
            "65 java.util.Collections$UnmodifiableSortedSet",
            "66 java.util.Collections$UnmodifiableNavigableSet",
            "67 java.util.Collections$UnmodifiableNavigableSet$EmptyNavigableSet",
            "68 java.util.Collections$UnmodifiableMap",
            "69 java.util.Collections$UnmodifiableSortedMap",
            "70 java.util.Collections$UnmodifiableNavigableMap",
            "71 java.util.Collections$UnmodifiableNavigableMap$EmptyNavigableMap",
            "72 java.util.ImmutableCollections$List12",
            "73 java.util.ImmutableCollections$ListN",
            "74 java.util.ImmutableCollections$SubList",
            "75 java.util.ImmutableCollections$Set12",
            "76 java.util.ImmutableCollections$SetN",
            "77 java.util.ImmutableCollections$Map1",
            "78 java.util.ImmutableCollections$MapN",
            "79 io.contexa.contexacommon.enums.AuthType",
            "80 io.contexa.contexaidentity.security.statemachine.enums.MfaEvent",
            "81 io.contexa.contexacommon.enums.ZeroTrustAction");

    private final PooledNode allowlisted = new PooledNode();
    private final RegistrationOptionalNode registrationOptional = new RegistrationOptionalNode();

    @Test
    @DisplayName("Both Kryo instances of a flow require registration")
    void bothKryoInstancesRequireRegistration() {
        Kryo flow = allowlisted.flowKryo();

        assertThat(flow.isRegistrationRequired()).isTrue();
        assertThat(MfaKryoRegistrations.attributeValues(flow.getClassLoader()).isRegistrationRequired()).isTrue();
    }

    @Test
    @DisplayName("The numbers of the flow and of the attribute values are the fixed tables")
    void theNumbersAreTheFixedTables() {
        Kryo flow = allowlisted.flowKryo();

        assertThat(registrations(flow)).containsExactlyElementsOf(FLOW_REGISTRATIONS);
        assertThat(registrations(MfaKryoRegistrations.attributeValues(flow.getClassLoader())))
                .containsExactlyElementsOf(ATTRIBUTE_REGISTRATIONS);
    }

    @Test
    @DisplayName("A number another class already holds stops the Kryo from being made")
    void aNumberAnotherClassHoldsStopsTheKryo() {
        Kryo kryo = new Kryo();
        kryo.register(BitSet.class, MfaKryoRegistrations.FIRST_CONTEXA_ID + 1);

        assertThatThrownBy(() -> MfaKryoRegistrations.apply(kryo, MfaKryoRegistrations.attributeTable()))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining(String.valueOf(MfaKryoRegistrations.FIRST_CONTEXA_ID + 1))
                .hasMessageContaining(BitSet.class.getName());
    }

    @Test
    @DisplayName("An attribute of a class outside the allowlist is not made from stored bytes, and the flow comes back")
    void anAttributeOutsideTheAllowlistIsNotMade() throws Exception {
        FactorContext written = aFlow();
        written.setAttribute("counted", new CountedValue());
        byte[] stored = write(registrationOptional, written);
        int made = CountedValue.MADE.get();

        FactorContext restored = read(allowlisted, stored);

        assertThat(restored.getAttribute("counted")).isNull();
        assertThat(CountedValue.MADE.get()).isEqualTo(made);
        assertSameFlow(restored, written);
        FactorContext readByName = read(registrationOptional, stored);
        assertThat(readByName.getAttribute("counted"))
                .as("a reader that makes classes from their names makes it, so the count above would have shown it")
                .isInstanceOf(CountedValue.class);
        assertThat(CountedValue.MADE.get()).isEqualTo(made + 1);
    }

    @Test
    @DisplayName("A flow that names a class outside the allowlist is not restored, and the class is not made")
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
        StateMachineContext<MfaState, MfaEvent> readByName = registrationOptional.deserialiseStateMachineContext(stored);
        assertThat(readByName.getExtendedState().getVariables().get("counted"))
                .as("a reader that makes classes from their names makes it, so the count above would have shown it")
                .isInstanceOf(CountedValue.class);
        assertThat(CountedValue.MADE.get()).isEqualTo(made + 1);
    }

    @Test
    @DisplayName("An object of the application the writing node can load is left out where the flow is written")
    void anObjectOfTheApplicationIsLeftOutWhereTheFlowIsWritten() throws Exception {
        FactorContext written = aFlow();
        written.setAttribute("appRisk", new MfaKryoFactorContextRoundTripTest.AppRisk());

        FactorContext restored = read(allowlisted, write(allowlisted, written));

        assertThat(restored.getAttribute("appRisk")).isNull();
        assertSameFlow(restored, written);
    }

    static Stream<Named<Object>> everyValueOfTheAttributeTable() {
        return MfaKryoRegistrations.attributeTable().stream()
                .map(entry -> named(entry.id() + " " + entry.type().getName(), entry.sample()));
    }

    /**
     * A value that is not Serializable cannot be an attribute itself (FactorContext.setAttribute refuses it); it reaches
     * the attribute Kryo inside a serializable collection, so it is written the way it can arrive.
     */
    @ParameterizedTest
    @MethodSource("everyValueOfTheAttributeTable")
    @DisplayName("A value of every class of the attribute table comes back")
    void everyValueOfTheAttributeTableComesBack(Object sample) throws Exception {
        FactorContext written = aFlow();
        boolean held = !(sample instanceof Serializable);
        written.setAttribute("value", held ? new ArrayList<>(List.of(sample)) : sample);

        Object restored = read(allowlisted, write(allowlisted, written)).getAttribute("value");

        assertThat(restored).isNotNull();
        assertSameContents(held ? ((List<?>) restored).get(0) : restored, sample);
    }

    @Test
    @DisplayName("The Kryo on the class path is Kryo 5, whose behaviour the allowlist is built on")
    void theKryoOnTheClassPathIsKryo5() {
        assertThat(new Kryo().isRegistrationRequired()).as("Kryo 5 requires registration by default, Kryo 4 does not").isTrue();
        assertThatCode(() -> FieldSerializer.CachedField.class.getMethod("setValueClass", Class.class, Serializer.class))
                .doesNotThrowAnyException();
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
        return StateContextHelper.getFactorContext(node.deserialiseStateMachineContext(stored).getExtendedState());
    }

    private static void assertSameFlow(FactorContext restored, FactorContext written) {
        assertThat(restored.getMfaSessionId()).isEqualTo(written.getMfaSessionId());
        assertThat(restored.getCurrentState()).isEqualTo(written.getCurrentState());
        assertThat(restored.getUsername()).isEqualTo(written.getUsername());
        assertThat(restored.getAttribute("challengeReason")).isEqualTo(written.getAttribute("challengeReason"));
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

    /** Every registration of a Kryo, as "number class". */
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

    /** The service as Spring Statemachine makes its Kryo: from the library's pool, after the library's own defaults. */
    private static final class PooledNode extends MfaKryoStateMachineSerialisationService {

        Kryo flowKryo() {
            Kryo kryo = pool.borrow();
            pool.release(kryo);
            return kryo;
        }
    }

    /**
     * A node with the settings of 0.2.x: it requires no registration, so a class outside the tables is written by its
     * name, and read by making it from its name. It gives the allowlisted node bytes that name such a class.
     */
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

    /** A value that counts the objects made of it, and does nothing else. */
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
