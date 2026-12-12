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
import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.enums.StateType;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.config.StateConfig;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.handler.login.LoginFactsDetails;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import org.objenesis.strategy.StdInstantiatorStrategy;
import org.springframework.lang.Nullable;
import org.springframework.messaging.MessageHeaders;
import org.springframework.statemachine.StateMachineContext;
import org.springframework.statemachine.kryo.MessageHeadersSerializer;
import org.springframework.statemachine.kryo.StateMachineContextSerializer;
import org.springframework.statemachine.kryo.UUIDSerializer;
import org.springframework.statemachine.support.DefaultStateMachineContext;
import org.springframework.statemachine.support.ObservableMap;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * The classes a stored MFA flow may hold, each with the number Kryo writes for it instead of its name. Both Kryo
 * instances of a flow require registration, so a class that is in neither table is neither written nor made from stored
 * bytes.
 * <ul>
 *   <li>The flow table holds what Contexa's flow itself is made of. Spring Statemachine registers its own types first,
 *   from number 9 on; Contexa's numbers start at {@value #FIRST_CONTEXA_ID}.</li>
 *   <li>The attribute table holds the values an attribute of a flow may have: JDK values, JDK collections of such values
 *   and three enums of Contexa's. Any other value is left out of the stored flow and the flow stays
 *   ({@link FactorContextAttributesSerializer}).</li>
 * </ul>
 * The tables only grow: a number, once given, keeps its class, so nodes of different builds read each other's flows as
 * long as the classes themselves did not change. A class the JDK keeps to itself is taken from a sample, never by its
 * name, so a node reads a number as the same kind of class of its own JDK. Serializers are chosen as Kryo chose them for
 * a class written by its name: Kryo's default for the class, unless the table names one.
 */
final class MfaKryoRegistrations {

    /** The first number Contexa gives; Spring Statemachine's types take the numbers before it. */
    static final int FIRST_CONTEXA_ID = 32;

    private static final String TEXT = "a";

    /**
     * Same 14 framework types registered by Spring Statemachine 4.0.2+ ({@code KryoStateMachineSerialisationDefaults}).
     * Older 4.0.x builds (4.0.0 / 4.0.1) do not call {@code registerDefaults}, which breaks distributed MFA persistence
     * as soon as {@code kryo.setRegistrationRequired(true)} is enforced unless Contexa backfills them in the exact order.
     */
    private static final List<Class<?>> SPRING_STATEMACHINE_DEFAULT_TYPES = List.of(
            StateMachineContext.class,
            DefaultStateMachineContext.class,
            MessageHeaders.class,
            UUID.class,
            HashMap.class,
            LinkedHashMap.class,
            TreeMap.class,
            ConcurrentHashMap.class,
            ArrayList.class,
            LinkedList.class,
            HashSet.class,
            LinkedHashSet.class,
            TreeSet.class,
            ObservableMap.class);

    private MfaKryoRegistrations() {
    }

    /**
     * Backfills Spring Statemachine's Kryo serializers and registrations when the host application's dependency
     * management brings a pre-4.0.2 {@code spring-statemachine-kryo} artifact that does not pre-register them.
     * No-op on Spring Statemachine 4.0.2+ where {@link DefaultStateMachineContext} is already registered.
     */
    static void ensureSpringStatemachineDefaults(Kryo kryo) {
        if (kryo.getClassResolver().getRegistration(DefaultStateMachineContext.class) != null) {
            return;
        }
        kryo.addDefaultSerializer(StateMachineContext.class, new StateMachineContextSerializer<>());
        kryo.addDefaultSerializer(MessageHeaders.class, new MessageHeadersSerializer());
        kryo.addDefaultSerializer(UUID.class, new UUIDSerializer());
        for (Class<?> type : SPRING_STATEMACHINE_DEFAULT_TYPES) {
            if (kryo.getClassResolver().getRegistration(type) == null) {
                kryo.register(type);
            }
        }
    }

    /**
     * One registration of a table.
     *
     * @param id         the number Kryo writes for the class
     * @param type       the class
     * @param serializer the serializer of the class, or {@code null} for Kryo's default for it
     * @param sample     a value of the class an attribute may hold, or {@code null} in the flow table
     */
    record Entry(int id, Class<?> type, @Nullable Serializer<?> serializer, @Nullable Object sample) {
    }

    /** What Contexa's flow is made of, apart from the types Spring Statemachine registers itself. */
    static List<Entry> flowTable(Serializer<FactorContext> factorContextSerializer) {
        return List.of(
                new Entry(32, FactorContext.class, factorContextSerializer, null),
                registered(33, FactorContext.MfaAttemptDetail.class),
                registered(34, AuthenticationStepConfig.class),
                registered(35, StateConfig.class),
                registered(36, StateType.class),
                registered(37, MfaState.class),
                registered(38, MfaEvent.class),
                registered(39, AuthType.class),
                registered(40, LoginFactsDetails.class),
                registered(41, CopyOnWriteArrayList.class),
                new Entry(42, AtomicReference.class, new AtomicReferenceSerializer(), null),
                new Entry(43, AtomicInteger.class, new AtomicIntegerSerializer(), null),
                registered(44, Instant.class),
                registered(45, List.of(TEXT).getClass()),
                registered(46, List.of().getClass()));
    }

    /** The values an attribute of a flow may hold. */
    static List<Entry> attributeTable() {
        return List.of(
                value(32, BigInteger.class, BigInteger.valueOf(42)),
                value(33, BigDecimal.class, new BigDecimal("0.85")),
                new Entry(34, UUID.class, MfaKryoCompat.uuidSerializer(),
                        UUID.fromString("0e3bdc4c-9f5e-4c6f-8a53-0d1f6c2f3a11")),
                value(35, Locale.class, Locale.KOREA),
                value(36, Instant.class, Instant.ofEpochSecond(1_760_000_000L)),
                value(37, Duration.class, Duration.ofMinutes(5)),
                value(38, LocalDate.class, LocalDate.of(2026, 11, 5)),
                value(39, LocalTime.class, LocalTime.of(18, 55)),
                value(40, LocalDateTime.class, LocalDateTime.of(2026, 11, 5, 18, 55)),
                value(41, OffsetDateTime.class, OffsetDateTime.of(2026, 11, 5, 18, 55, 0, 0, ZoneOffset.ofHours(9))),
                value(42, ZonedDateTime.class, ZonedDateTime.of(2026, 11, 5, 18, 55, 0, 0, ZoneId.of("Asia/Seoul"))),
                value(43, ArrayList.class, new ArrayList<>(List.of(TEXT))),
                value(44, LinkedList.class, new LinkedList<>(List.of(TEXT))),
                value(45, HashMap.class, new HashMap<>(Map.of(TEXT, 1))),
                value(46, LinkedHashMap.class, new LinkedHashMap<>(Map.of(TEXT, 1))),
                value(47, TreeMap.class, new TreeMap<>(Map.of(TEXT, 1))),
                value(48, ConcurrentHashMap.class, new ConcurrentHashMap<>(Map.of(TEXT, 1))),
                value(49, HashSet.class, new HashSet<>(List.of(TEXT))),
                value(50, LinkedHashSet.class, new LinkedHashSet<>(List.of(TEXT))),
                value(51, TreeSet.class, new TreeSet<>(List.of(TEXT))),
                value(52, CopyOnWriteArrayList.class, new CopyOnWriteArrayList<>(List.of(TEXT))),
                value(53, EnumSet.class, EnumSet.of(AuthType.MFA_OTT)),
                sample(54, Arrays.asList(TEXT, TEXT)),
                sample(55, Collections.emptyList()),
                sample(56, Collections.emptySet()),
                sample(57, Collections.emptyMap()),
                sample(58, Collections.singletonList(TEXT)),
                sample(59, Collections.singleton(TEXT)),
                sample(60, Collections.singletonMap(TEXT, 1)),
                sample(61, Collections.unmodifiableCollection(new ArrayList<>(List.of(TEXT)))),
                sample(62, Collections.unmodifiableList(new LinkedList<>(List.of(TEXT)))),
                sample(63, Collections.unmodifiableList(new ArrayList<>(List.of(TEXT)))),
                sample(64, Collections.unmodifiableSet(new HashSet<>(List.of(TEXT)))),
                sample(65, Collections.unmodifiableSortedSet(new TreeSet<>(List.of(TEXT)))),
                sample(66, Collections.unmodifiableNavigableSet(new TreeSet<>(List.of(TEXT)))),
                sample(67, Collections.emptyNavigableSet()),
                sample(68, Collections.unmodifiableMap(new HashMap<>(Map.of(TEXT, 1)))),
                sample(69, Collections.unmodifiableSortedMap(new TreeMap<>(Map.of(TEXT, 1)))),
                sample(70, Collections.unmodifiableNavigableMap(new TreeMap<>(Map.of(TEXT, 1)))),
                sample(71, Collections.emptyNavigableMap()),
                sample(72, List.of(TEXT)),
                sample(73, List.of()),
                sample(74, List.of(TEXT, TEXT, TEXT).subList(0, 1)),
                sample(75, Set.of(TEXT)),
                sample(76, Set.of()),
                sample(77, Map.of(TEXT, 1)),
                sample(78, Map.of()),
                value(79, AuthType.class, AuthType.MFA_OTT),
                value(80, MfaEvent.class, MfaEvent.INITIATE_CHALLENGE_AUTO),
                value(81, ZeroTrustAction.class, ZeroTrustAction.CHALLENGE));
    }

    /** Registers the flow table on the Kryo of a flow, after Spring Statemachine registered its own types. */
    static void registerFlow(Kryo kryo, Serializer<FactorContext> factorContextSerializer) {
        apply(kryo, flowTable(factorContextSerializer));
    }

    /** The Kryo of the attribute values of a flow: registration required, only the attribute table. */
    static Kryo attributeValues(ClassLoader classLoader) {
        Kryo values = new Kryo();
        values.setClassLoader(classLoader);
        values.setRegistrationRequired(true);
        applyValueTypes(values);
        apply(values, attributeTable());
        return values;
    }

    /**
     * How a value is made and which serializer reads the read-only views of {@link Collections}, ahead of any
     * registration so that a registration takes them. Kryo's collection readers would refill a view, which it refuses;
     * Kryo itself covers the empty, singleton and {@code List.of} kinds and {@code Arrays.asList}.
     */
    static void applyValueTypes(Kryo kryo) {
        kryo.setInstantiatorStrategy(MfaKryoCompat.defaultInstantiatorStrategy(new StdInstantiatorStrategy()));
        MfaKryoCompat.registerMissingKryo4Defaults(kryo);
        MfaKryoCompat.registerUnmodifiableViewSerializers(kryo);
    }

    /**
     * Registers each entry of a table under its number. A class this Kryo already registered keeps its registration, as
     * two samples of one JDK may be of the same class. A number another class already holds stops the Kryo from being
     * made: Kryo would overwrite it without a word, and a flow would then be read as another class.
     */
    static void apply(Kryo kryo, List<Entry> table) {
        for (Entry entry : table) {
            if (kryo.getClassResolver().getRegistration(entry.type()) != null) {
                continue;
            }
            Registration taken = kryo.getRegistration(entry.id());
            if (taken != null) {
                throw new IllegalStateException("Kryo registration " + entry.id() + " for " + entry.type().getName()
                        + " is already taken by " + taken.getType().getName());
            }
            if (entry.serializer() == null) {
                kryo.register(entry.type(), entry.id());
            } else {
                kryo.register(entry.type(), entry.serializer(), entry.id());
            }
        }
    }

    private static Entry registered(int id, Class<?> type) {
        return new Entry(id, type, null, null);
    }

    private static Entry value(int id, Class<?> type, Object sample) {
        return new Entry(id, type, null, sample);
    }

    private static Entry sample(int id, Object sample) {
        return new Entry(id, sample.getClass(), null, sample);
    }
}
