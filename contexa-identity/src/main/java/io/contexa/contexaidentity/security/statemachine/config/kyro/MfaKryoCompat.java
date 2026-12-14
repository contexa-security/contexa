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
import com.esotericsoftware.kryo.Serializer;
import com.esotericsoftware.kryo.io.Input;
import com.esotericsoftware.kryo.io.Output;
import com.esotericsoftware.kryo.serializers.FieldSerializer;
import org.objenesis.strategy.InstantiatorStrategy;

import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.lang.reflect.RecordComponent;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Keeps MFA state machine Kryo serialization working regardless of JAR ordering between
 * {@code com.esotericsoftware:kryo:5.x} (from Contexa / Redisson) and
 * {@code com.esotericsoftware:kryo-shaded:4.0.3} (brought transitively by
 * {@code spring-statemachine-kryo} / {@code spring-statemachine-data-redis}).
 * <p>
 * Both artifacts share the {@code com.esotericsoftware.kryo} package. In Maven / Spring Boot
 * executable JARs, {@code kryo-shaded-4.0.3.jar} frequently precedes {@code kryo-5.x.jar} in
 * {@code BOOT-INF/classpath.idx}, causing Kryo 4 classes to be loaded at runtime.
 */
final class MfaKryoCompat {

    private static final String KRYO5_INSTANTIATOR_STRATEGY = "com.esotericsoftware.kryo.util.DefaultInstantiatorStrategy";
    private static final String KRYO4_INSTANTIATOR_STRATEGY = "com.esotericsoftware.kryo.Kryo$DefaultInstantiatorStrategy";
    static final int MAX_COLLECTION_SIZE = 10_000;
    static final int MAX_ATTRIBUTE_BYTES = 1_048_576;

    private static final boolean KRYO_5;
    private static final MethodHandle SET_FIELD_VALUE_CLASS;
    private static final MethodHandle DEFAULT_INSTANTIATOR_CTOR;

    static {
        MethodHandles.Lookup lookup = MethodHandles.publicLookup();
        MethodType setterType = MethodType.methodType(void.class, Class.class, Serializer.class);
        MethodHandle setter = findVirtualOrNull(lookup, FieldSerializer.CachedField.class, "setValueClass", setterType);
        if (setter != null) {
            KRYO_5 = true;
            SET_FIELD_VALUE_CLASS = setter;
        } else {
            KRYO_5 = false;
            SET_FIELD_VALUE_CLASS = findVirtualOrNull(lookup, FieldSerializer.CachedField.class, "setClass", setterType);
            if (SET_FIELD_VALUE_CLASS == null) {
                throw new IllegalStateException(
                        "FieldSerializer.CachedField exposes neither setValueClass(Class, Serializer) nor setClass(Class, Serializer)");
            }
        }
        DEFAULT_INSTANTIATOR_CTOR = resolveInstantiatorConstructor(lookup, KRYO_5);
    }

    private MfaKryoCompat() {
    }

    /** Returns {@code true} when Kryo 5 classes are active on the classpath, {@code false} for Kryo 4. */
    static boolean isKryo5() {
        return KRYO_5;
    }

    /** Calls Kryo 5 {@code CachedField.setValueClass} or Kryo 4 {@code CachedField.setClass}. */
    static void setFieldValueClass(FieldSerializer.CachedField field, Class<?> valueClass, Serializer<?> serializer) {
        try {
            SET_FIELD_VALUE_CLASS.invoke(field, valueClass, serializer);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException("Failed to configure Kryo field serializer for " + valueClass.getName(), e);
        }
    }

    /** Creates the version-appropriate {@code DefaultInstantiatorStrategy} with the given fallback. */
    static InstantiatorStrategy defaultInstantiatorStrategy(InstantiatorStrategy fallback) {
        try {
            return (InstantiatorStrategy) DEFAULT_INSTANTIATOR_CTOR.invoke(fallback);
        } catch (RuntimeException | Error e) {
            throw e;
        } catch (Throwable e) {
            throw new IllegalStateException("Failed to instantiate Kryo DefaultInstantiatorStrategy", e);
        }
    }

    /** Wire-compatible with Kryo 5 {@code DefaultSerializers.UUIDSerializer} and Spring Statemachine {@code UUIDSerializer}. */
    static Serializer<UUID> uuidSerializer() {
        return new UuidSerializer();
    }

    /**
     * Aligns Kryo 4 defaults with Kryo 5: disables reference tracking (matching Kryo 5's default
     * {@code references = false}) and registers default serializers for JDK immutable collections,
     * {@code Arrays.asList}, and Java {@code record} classes. No-op when Kryo 5 is active.
     */
    static void registerMissingKryo4Defaults(Kryo kryo) {
        if (KRYO_5) {
            return;
        }
        kryo.setReferences(false);
        ImmutableListSerializer immutableList = new ImmutableListSerializer();
        kryo.addDefaultSerializer(List.of("a").getClass(), immutableList);
        kryo.addDefaultSerializer(List.of().getClass(), immutableList);
        kryo.addDefaultSerializer(List.of("a", "b", "c").subList(0, 1).getClass(), immutableList);

        ImmutableSetSerializer immutableSet = new ImmutableSetSerializer();
        kryo.addDefaultSerializer(Set.of("a").getClass(), immutableSet);
        kryo.addDefaultSerializer(Set.of().getClass(), immutableSet);

        ImmutableMapSerializer immutableMap = new ImmutableMapSerializer();
        kryo.addDefaultSerializer(Map.of("a", 1).getClass(), immutableMap);
        kryo.addDefaultSerializer(Map.of().getClass(), immutableMap);

        kryo.addDefaultSerializer(Arrays.asList("a", "b").getClass(), new ArraysAsListSerializer());
        kryo.addDefaultSerializer(Record.class, new RecordSerializer());
    }

    /**
     * Registers serializers for {@code Collections.unmodifiable*} views in the precedence order each
     * Kryo major version scans: Kryo 4 matches the first added entry (so subtypes {@code UnmodifiableSet}
     * and {@code UnmodifiableList} must precede {@code UnmodifiableCollection}), whereas Kryo 5 prepends
     * each entry (so the reverse order keeps subtypes ahead).
     */
    static void registerUnmodifiableViewSerializers(Kryo kryo) {
        Class<?> unmodifiableCollection = Collections.unmodifiableCollection(new ArrayList<>()).getClass();
        Class<?> unmodifiableList = Collections.unmodifiableList(new LinkedList<>()).getClass();
        Class<?> unmodifiableSet = Collections.unmodifiableSet(new HashSet<>()).getClass();
        Class<?> unmodifiableMap = Collections.unmodifiableMap(new HashMap<>()).getClass();
        if (KRYO_5) {
            kryo.addDefaultSerializer(unmodifiableCollection, new UnmodifiableListSerializer());
            kryo.addDefaultSerializer(unmodifiableList, new UnmodifiableListSerializer());
            kryo.addDefaultSerializer(unmodifiableSet, new UnmodifiableSetSerializer());
            kryo.addDefaultSerializer(unmodifiableMap, new UnmodifiableMapSerializer());
        } else {
            kryo.addDefaultSerializer(unmodifiableSet, new UnmodifiableSetSerializer());
            kryo.addDefaultSerializer(unmodifiableList, new UnmodifiableListSerializer());
            kryo.addDefaultSerializer(unmodifiableCollection, new UnmodifiableListSerializer());
            kryo.addDefaultSerializer(unmodifiableMap, new UnmodifiableMapSerializer());
        }
    }

    private static MethodHandle resolveInstantiatorConstructor(MethodHandles.Lookup lookup, boolean preferKryo5) {
        String primary = preferKryo5 ? KRYO5_INSTANTIATOR_STRATEGY : KRYO4_INSTANTIATOR_STRATEGY;
        String secondary = preferKryo5 ? KRYO4_INSTANTIATOR_STRATEGY : KRYO5_INSTANTIATOR_STRATEGY;
        MethodHandle ctor = findInstantiatorCtorOrNull(lookup, primary);
        if (ctor != null) {
            return ctor;
        }
        ctor = findInstantiatorCtorOrNull(lookup, secondary);
        if (ctor != null) {
            return ctor;
        }
        throw new IllegalStateException(
                "Neither " + KRYO5_INSTANTIATOR_STRATEGY + " nor " + KRYO4_INSTANTIATOR_STRATEGY + " is available");
    }

    private static MethodHandle findInstantiatorCtorOrNull(MethodHandles.Lookup lookup, String className) {
        try {
            Class<?> strategyClass = Class.forName(className, false, Kryo.class.getClassLoader());
            return lookup.findConstructor(strategyClass, MethodType.methodType(void.class, InstantiatorStrategy.class));
        } catch (ClassNotFoundException | NoSuchMethodException | IllegalAccessException e) {
            return null;
        }
    }

    private static MethodHandle findVirtualOrNull(
            MethodHandles.Lookup lookup, Class<?> owner, String name, MethodType type) {
        try {
            return lookup.findVirtual(owner, name, type);
        } catch (NoSuchMethodException | IllegalAccessException e) {
            return null;
        }
    }

    static int readBoundedCollectionSize(Input input) {
        int size = input.readInt(true);
        if (size < 0 || size > MAX_COLLECTION_SIZE) {
            throw new IllegalArgumentException(
                    "Deserialized collection size out of bounds: " + size + " (max " + MAX_COLLECTION_SIZE + ")");
        }
        return size;
    }

    private static final class UuidSerializer extends Serializer<UUID> {

        UuidSerializer() {
            setImmutable(true);
        }

        @Override
        public void write(Kryo kryo, Output output, UUID value) {
            output.writeLong(value.getMostSignificantBits());
            output.writeLong(value.getLeastSignificantBits());
        }

        @Override
        public UUID read(Kryo kryo, Input input, Class<? extends UUID> type) {
            return new UUID(input.readLong(), input.readLong());
        }
    }

    private static final class ImmutableListSerializer extends Serializer<List<?>> {

        ImmutableListSerializer() {
            setImmutable(true);
        }

        @Override
        public void write(Kryo kryo, Output output, List<?> value) {
            output.writeInt(value.size(), true);
            for (Object element : value) {
                kryo.writeClassAndObject(output, element);
            }
        }

        @Override
        public List<?> read(Kryo kryo, Input input, Class<? extends List<?>> type) {
            int size = readBoundedCollectionSize(input);
            List<Object> elements = new ArrayList<>(size);
            for (int i = 0; i < size; i++) {
                elements.add(kryo.readClassAndObject(input));
            }
            return List.copyOf(elements);
        }
    }

    private static final class ImmutableSetSerializer extends Serializer<Set<?>> {

        ImmutableSetSerializer() {
            setImmutable(true);
        }

        @Override
        public void write(Kryo kryo, Output output, Set<?> value) {
            output.writeInt(value.size(), true);
            for (Object element : value) {
                kryo.writeClassAndObject(output, element);
            }
        }

        @Override
        public Set<?> read(Kryo kryo, Input input, Class<? extends Set<?>> type) {
            int size = readBoundedCollectionSize(input);
            Set<Object> elements = new LinkedHashSet<>(size);
            for (int i = 0; i < size; i++) {
                elements.add(kryo.readClassAndObject(input));
            }
            return Set.copyOf(elements);
        }
    }

    private static final class ImmutableMapSerializer extends Serializer<Map<?, ?>> {

        ImmutableMapSerializer() {
            setImmutable(true);
        }

        @Override
        public void write(Kryo kryo, Output output, Map<?, ?> value) {
            output.writeInt(value.size(), true);
            for (Map.Entry<?, ?> entry : value.entrySet()) {
                kryo.writeClassAndObject(output, entry.getKey());
                kryo.writeClassAndObject(output, entry.getValue());
            }
        }

        @Override
        public Map<?, ?> read(Kryo kryo, Input input, Class<? extends Map<?, ?>> type) {
            int size = readBoundedCollectionSize(input);
            Map<Object, Object> entries = new LinkedHashMap<>(size);
            for (int i = 0; i < size; i++) {
                Object key = kryo.readClassAndObject(input);
                entries.put(key, kryo.readClassAndObject(input));
            }
            return Map.copyOf(entries);
        }
    }

    private static final class ArraysAsListSerializer extends Serializer<List<?>> {

        @Override
        public void write(Kryo kryo, Output output, List<?> value) {
            output.writeInt(value.size(), true);
            for (Object element : value) {
                kryo.writeClassAndObject(output, element);
            }
        }

        @Override
        public List<?> read(Kryo kryo, Input input, Class<? extends List<?>> type) {
            int size = readBoundedCollectionSize(input);
            Object[] elements = new Object[size];
            for (int i = 0; i < size; i++) {
                elements[i] = kryo.readClassAndObject(input);
            }
            return Arrays.asList(elements);
        }
    }

    private static final class RecordSerializer extends Serializer<Record> {

        private static final Map<Class<?>, RecordMeta> META_CACHE = new ConcurrentHashMap<>();

        RecordSerializer() {
            setImmutable(true);
        }

        @Override
        public void write(Kryo kryo, Output output, Record value) {
            RecordMeta meta = META_CACHE.computeIfAbsent(value.getClass(), RecordMeta::of);
            for (Method accessor : meta.accessors) {
                try {
                    kryo.writeClassAndObject(output, accessor.invoke(value));
                } catch (ReflectiveOperationException e) {
                    throw new IllegalStateException(
                            "Failed to read record component " + accessor.getName() + " of " + value.getClass().getName(), e);
                }
            }
        }

        @Override
        public Record read(Kryo kryo, Input input, Class<? extends Record> type) {
            RecordMeta meta = META_CACHE.computeIfAbsent(type, RecordMeta::of);
            Object[] args = new Object[meta.accessors.length];
            for (int i = 0; i < args.length; i++) {
                args[i] = kryo.readClassAndObject(input);
            }
            try {
                return (Record) meta.canonicalConstructor.newInstance(args);
            } catch (ReflectiveOperationException e) {
                throw new IllegalStateException("Failed to instantiate record " + type.getName(), e);
            }
        }

        private record RecordMeta(Method[] accessors, Constructor<?> canonicalConstructor) {

            static RecordMeta of(Class<?> recordType) {
                RecordComponent[] components = recordType.getRecordComponents();
                Method[] accessors = new Method[components.length];
                Class<?>[] paramTypes = new Class<?>[components.length];
                for (int i = 0; i < components.length; i++) {
                    accessors[i] = components[i].getAccessor();
                    accessors[i].setAccessible(true);
                    paramTypes[i] = components[i].getType();
                }
                try {
                    Constructor<?> ctor = recordType.getDeclaredConstructor(paramTypes);
                    ctor.setAccessible(true);
                    return new RecordMeta(accessors, ctor);
                } catch (NoSuchMethodException e) {
                    throw new IllegalStateException("Canonical constructor missing on record " + recordType.getName(), e);
                }
            }
        }
    }
}
