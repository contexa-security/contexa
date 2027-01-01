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
package io.contexa.contexacommon.security.bridge;

import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;

import java.net.URI;
import java.net.URL;
import java.time.temporal.TemporalAccessor;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TimeZone;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The one reading of a value the bridge takes from the application's principal or the details of its sign-in, which
 * hold what the application put there: a text, a token's claims, the lists a SAML assertion gives, an entity of its own,
 * a value whose persistence session is closed. What the bridge keeps of it goes into the sign-in facts, the copy of the
 * user, the decision's prompt and the sealed record, so it is a plain value, or a list or a map of them.
 * <p>
 * A value that says nothing (an object whose only text is its class name and its hash, which differs from one request to
 * the next) and a value that fails when it is read are left out. They never fail the reading of the others.
 */
public final class BridgeValues {

    /** Deeper than any claim of a token; an object graph that holds itself ends here. */
    private static final int MAX_DEPTH = 8;

    /** The text {@link Object#toString()} gives, alone or within the text of a record or of a generated method. */
    private static final Pattern CLASS_AND_HASH = Pattern.compile("[\\w$;]@[0-9a-f]{1,8}(?![\\w.])");

    private BridgeValues() {
    }

    /**
     * The value as the bridge keeps it: a text, a number, a truth value, a time and the like as they are; a list, a set
     * or an array as the list (the set) of its readable values; a map with its readable values under their names; an
     * authority as its name; any other object as its text.
     *
     * @return the value, or {@code null} when it says nothing or cannot be read
     */
    @Nullable
    public static Object readable(@Nullable Object value) {
        return readable(value, new ArrayList<>());
    }

    /**
     * The one text of a value, trimmed: the value itself, or the only one of a list, as a SAML assertion gives every
     * attribute.
     *
     * @return the text, or {@code null} when the value says nothing or cannot be read
     */
    @Nullable
    public static String text(@Nullable Object value) {
        Object read = single(readable(value));
        if (read == null) {
            return null;
        }
        String text = read.toString().trim();
        return text.isEmpty() ? null : text;
    }

    /** The only value of a list that has one, and any other value as it is. */
    @Nullable
    public static Object single(@Nullable Object value) {
        return value instanceof Collection<?> values && values.size() == 1 ? values.iterator().next() : value;
    }

    /**
     * The names of the authorities Spring Security gave the user, in their order. {@link GrantedAuthority#getAuthority()}
     * may name none, for an authority that only the application's own decisions can read; such an authority has no name to
     * keep, and the others stay.
     */
    public static List<String> authorities(@Nullable Authentication authentication) {
        Collection<? extends GrantedAuthority> granted = authentication != null ? authentication.getAuthorities() : null;
        if (granted == null || granted.isEmpty()) {
            return List.of();
        }
        List<String> names = new ArrayList<>(granted.size());
        for (GrantedAuthority authority : granted) {
            String name = authority != null ? authority.getAuthority() : null;
            if (name != null) {
                names.add(name);
            }
        }
        return Collections.unmodifiableList(names);
    }

    @Nullable
    private static Object readable(@Nullable Object value, List<Object> within) {
        if (value == null || isPlain(value)) {
            return value;
        }
        if (within.size() >= MAX_DEPTH || within.stream().anyMatch(holder -> holder == value)) {
            return null;
        }
        within.add(value);
        try {
            return read(value, within);
        } catch (RuntimeException | LinkageError | StackOverflowError unreadable) {
            return null;
        } finally {
            within.remove(within.size() - 1);
        }
    }

    @Nullable
    private static Object read(Object value, List<Object> within) {
        if (value instanceof Optional<?> optional) {
            return readable(optional.orElse(null), within);
        }
        if (value instanceof Map<?, ?> map) {
            return values(map, within);
        }
        if (value instanceof Collection<?> collection) {
            return values(collection, within);
        }
        if (value instanceof Object[] array) {
            return values(Arrays.asList(array), within);
        }
        if (value instanceof GrantedAuthority authority) {
            return authority.getAuthority();
        }
        if (value instanceof TimeZone zone) {
            return zone.getID();
        }
        String text = value.toString();
        return text == null || CLASS_AND_HASH.matcher(text).find() ? null : text;
    }

    @Nullable
    private static Object values(Collection<?> collection, List<Object> within) {
        Collection<Object> values = collection instanceof Set<?> ? new LinkedHashSet<>() : new ArrayList<>();
        boolean empty = true;
        for (Object each : collection) {
            empty = false;
            Object value = readable(each, within);
            if (value != null) {
                values.add(value);
            }
        }
        if (values.isEmpty() && !empty) {
            return null;
        }
        return values instanceof Set<Object> set
                ? Collections.unmodifiableSet(set)
                : Collections.unmodifiableList((List<Object>) values);
    }

    @Nullable
    private static Object values(Map<?, ?> map, List<Object> within) {
        Map<String, Object> values = new LinkedHashMap<>();
        boolean empty = true;
        for (Map.Entry<?, ?> entry : map.entrySet()) {
            empty = false;
            Object key = entry.getKey();
            Object value = key != null && isPlain(key) ? readable(entry.getValue(), within) : null;
            if (value != null) {
                values.put(key.toString(), value);
            }
        }
        return values.isEmpty() && !empty ? null : Collections.unmodifiableMap(values);
    }

    /** A value that is its own text and is written the same way every time. */
    private static boolean isPlain(Object value) {
        return value instanceof CharSequence || value instanceof Number || value instanceof Boolean
                || value instanceof Character || value instanceof Enum<?> || value instanceof TemporalAccessor
                || value instanceof Date || value instanceof UUID || value instanceof URL || value instanceof URI
                || value instanceof Locale;
    }
}
