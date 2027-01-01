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
package io.contexa.contexacommon.security.bridge.identity;

import io.contexa.contexacommon.domain.TruthValues;
import io.contexa.contexacommon.security.bridge.BridgeInstants;
import io.contexa.contexacommon.security.bridge.BridgeValues;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Internal reader of the named values of an object: the objects Contexa's own sign-in keeps (its login facts and the
 * scope of an MFA sign-in) and the authentication the Spring Security stamp resolvers read. It is not part of the bridge
 * contract: an application hands Contexa its user as a {@code ContexaSubject} (bridge v2), and no reader of a legacy
 * application's own session or request objects is left.
 */
public final class BridgeObjectExtractor {

    /**
     * What is found for a (class, key) does not change while the class is loaded, and a miss is the usual answer (an
     * object seldom has every key as a member), so the lookup is made once: a lookup that fails throws an exception, and
     * on every request of a busy host that cost is the request thread's.
     */
    private static final ClassValue<ConcurrentHashMap<String, Member>> MEMBERS = new ClassValue<>() {
        @Override
        protected ConcurrentHashMap<String, Member> computeValue(Class<?> type) {
            return new ConcurrentHashMap<>();
        }
    };

    private BridgeObjectExtractor() {
    }

    public static String extractString(Object source, List<String> keys) {
        return BridgeValues.text(extractRawValue(source, keys));
    }

    public static Set<String> extractStringSet(Object source, List<String> keys) {
        Object raw = extractRawValue(source, keys);
        if (raw == null) {
            return Set.of();
        }
        LinkedHashSet<String> values = new LinkedHashSet<>();
        if (raw instanceof Collection<?> collection) {
            for (Object item : collection) {
                addNormalized(values, item);
            }
            return Set.copyOf(values);
        }
        String text = raw.toString();
        if (containsDelimiter(text)) {
            for (String token : splitTextValues(text)) {
                addNormalized(values, token);
            }
            return Set.copyOf(values);
        }
        addNormalized(values, text);
        return Set.copyOf(values);
    }

    /** The instant of the first key that holds a value, read as {@link BridgeInstants#parse(Object)} reads it. */
    public static Instant extractInstant(Object source, List<String> keys) {
        return BridgeInstants.parse(extractRawValue(source, keys));
    }

    public static Boolean extractBoolean(Object source, List<String> keys) {
        Object raw = extractRawValue(source, keys);
        if (raw instanceof Boolean booleanValue) {
            return booleanValue;
        }
        if (raw instanceof Number number) {
            return number.intValue() != 0;
        }
        if (raw instanceof Collection<?> collection) {
            if (collection.size() != 1) {
                return null;
            }
            Object item = collection.iterator().next();
            return parseBooleanValue(item);
        }
        return parseBooleanValue(raw);
    }

    public static Map<String, Object> extractAttributes(Object source, List<String> preferredKeys) {
        LinkedHashMap<String, Object> attributes = new LinkedHashMap<>();
        if (source instanceof Map<?, ?> map) {
            return readable(map);
        }
        Map<String, Object> mappedSource = extractMappedSource(source);
        if (!mappedSource.isEmpty()) {
            attributes.putAll(mappedSource);
        }
        if (source == null || preferredKeys == null || preferredKeys.isEmpty()) {
            return attributes.isEmpty() ? Map.of() : Map.copyOf(attributes);
        }
        for (String key : preferredKeys) {
            if (key == null || key.isBlank()) {
                continue;
            }
            Object value = BridgeValues.readable(extractMemberValue(source, key));
            if (value != null) {
                attributes.put(key, value);
            }
        }
        return attributes.isEmpty() ? Map.of() : Map.copyOf(attributes);
    }

    public static Object extractRawValue(Object source, List<String> keys) {
        if (source == null || keys == null || keys.isEmpty()) {
            return null;
        }
        if (source instanceof Map<?, ?> map) {
            return firstValue(readable(map), keys);
        }
        Map<String, Object> mappedSource = extractMappedSource(source);
        Object mapped = firstValue(mappedSource, keys);
        if (mapped != null) {
            return mapped;
        }
        for (String key : keys) {
            if (key == null || key.isBlank()) {
                continue;
            }
            Object value = BridgeValues.readable(extractMemberValue(source, key));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static Object firstValue(Map<String, Object> values, List<String> keys) {
        for (String key : keys) {
            Object value = key != null ? values.get(key) : null;
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    /** The values of a map the application's object holds, those under a text that the bridge can read. */
    private static Map<String, Object> readable(Map<?, ?> map) {
        LinkedHashMap<String, Object> values = new LinkedHashMap<>();
        try {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                Object value = entry.getKey() instanceof String ? BridgeValues.readable(entry.getValue()) : null;
                if (value != null) {
                    values.put((String) entry.getKey(), value);
                }
            }
        }
        catch (RuntimeException unreadable) {
            // What was read before the map failed is kept: one value that cannot be read leaves only itself out.
        }
        return Map.copyOf(values);
    }

    private record Member(Method accessor, Field field) {
    }

    private static Member memberOf(Class<?> type, String key) {
        return MEMBERS.get(type).computeIfAbsent(key, name -> new Member(findAccessor(type, name), findField(type, name)));
    }

    private static Object extractMemberValue(Object source, String key) {
        Member member = memberOf(source.getClass(), key);
        Method accessor = member.accessor();
        if (accessor != null) {
            try {
                return accessor.invoke(source);
            }
            catch (Exception ignored) {
            }
        }
        Field field = member.field();
        if (field != null) {
            try {
                return field.get(source);
            }
            catch (Exception ignored) {
            }
        }
        return null;
    }

    private static Method findAccessor(Class<?> type, String key) {
        for (String candidate : List.of(key, toGetterName(key), toBooleanGetterName(key))) {
            Method method = findPublicAccessor(type, candidate);
            if (method != null) {
                return method;
            }
            method = findDeclaredAccessor(type, candidate);
            if (method != null) {
                return method;
            }
        }
        return null;
    }

    private static Method findPublicAccessor(Class<?> type, String candidate) {
        try {
            return type.getMethod(candidate);
        }
        catch (NoSuchMethodException ignored) {
            return null;
        }
    }

    private static Method findDeclaredAccessor(Class<?> type, String candidate) {
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            try {
                Method method = current.getDeclaredMethod(candidate);
                method.setAccessible(true);
                return method;
            }
            catch (NoSuchMethodException ignored) {
            }
            catch (RuntimeException ignored) {
                return null;
            }
        }
        return null;
    }

    private static Field findField(Class<?> type, String key) {
        for (Class<?> current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            try {
                Field field = current.getDeclaredField(key);
                field.setAccessible(true);
                return field;
            }
            catch (NoSuchFieldException ignored) {
            }
            catch (RuntimeException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String toGetterName(String key) {
        if (key == null || key.isBlank()) {
            return "get";
        }
        return "get" + Character.toUpperCase(key.charAt(0)) + key.substring(1);
    }

    private static String toBooleanGetterName(String key) {
        if (key == null || key.isBlank()) {
            return "is";
        }
        return "is" + Character.toUpperCase(key.charAt(0)) + key.substring(1);
    }

    private static Map<String, Object> extractMappedSource(Object source) {
        if (source == null) {
            return Map.of();
        }
        for (String candidate : List.of("claims", "attributes", "tokenAttributes")) {
            Object mappedValue = extractMemberValue(source, candidate);
            if (mappedValue instanceof Map<?, ?> map) {
                Map<String, Object> values = readable(map);
                if (!values.isEmpty()) {
                    return values;
                }
            }
        }
        return Map.of();
    }

    private static boolean containsDelimiter(String text) {
        if (text == null) {
            return false;
        }
        return text.contains(",") || text.contains(" ");
    }

    private static List<String> splitTextValues(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        if (raw.contains(",")) {
            return List.of(raw.split("\\s*,\\s*"));
        }
        return List.of(raw.trim().split("\\s+"));
    }

    private static void addNormalized(Set<String> values, Object raw) {
        if (raw == null) {
            return;
        }
        String value = BridgeValues.text(raw);
        if (value != null) {
            values.add(value);
        }
    }

    private static Boolean parseBooleanValue(Object raw) {
        return TruthValues.parse(raw);
    }
}
