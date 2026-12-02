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
package io.contexa.contexacommon.json;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import tools.jackson.core.StreamReadConstraints;
import tools.jackson.core.StreamWriteConstraints;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

/**
 * The JSON mappers Contexa writes and reads its own data with.
 *
 * <p>Jackson 3 changed defaults that decide the bytes of a JSON text and how a text is read: properties are sorted
 * alphabetically, dates are written as text, enums by {@code toString()}, unknown properties are accepted, a null for
 * a primitive and text after the value are refused, creators are found only when public, and nesting stops at 500
 * levels. Contexa hashes, seals and stores JSON that it wrote with Jackson 2, so every Contexa mapper starts from the
 * Jackson 2 defaults: {@link JsonMapper#builderWithJackson2Defaults()} and the defaults that method leaves at the
 * Jackson 3 value (view inclusion, void-valued properties, ordering of maps with incomparable keys, creator
 * visibility, nesting depth and text length limits).</p>
 *
 * <p>Jackson 3 reads and writes {@code java.time} and {@code Optional} values itself. A Jackson 2 mapper that called
 * {@code findAndRegisterModules()} got that from the jdk8 and jsr310 modules and, from the parameter-names module,
 * creators bound by parameter name; {@link #builderWithModules()} switches the last one on. The application's own
 * Jackson 3 modules are not looked up, so the bytes Contexa writes do not depend on what the application adds to the
 * class path.</p>
 */
public final class ContexaJsonMappers {

    /** Jackson 2's {@code StreamReadConstraints.DEFAULT_MAX_DEPTH} and {@code StreamWriteConstraints.DEFAULT_MAX_DEPTH}. */
    private static final int JACKSON2_MAX_NESTING_DEPTH = 1000;

    /** Jackson 2's {@code StreamReadConstraints.DEFAULT_MAX_STRING_LEN}. */
    private static final int JACKSON2_MAX_STRING_LENGTH = 20_000_000;

    private ContexaJsonMappers() {
    }

    /**
     * A builder that gives what Jackson 2's {@code new ObjectMapper()} gave: no module, Jackson 2 defaults.
     */
    public static JsonMapper.Builder builder() {
        JsonFactory factory = JsonFactory.builderWithJackson2Defaults()
                .streamReadConstraints(StreamReadConstraints.builder()
                        .maxNestingDepth(JACKSON2_MAX_NESTING_DEPTH)
                        .maxStringLength(JACKSON2_MAX_STRING_LENGTH)
                        .build())
                .streamWriteConstraints(StreamWriteConstraints.builder()
                        .maxNestingDepth(JACKSON2_MAX_NESTING_DEPTH)
                        .build())
                .build();
        return JsonMapper.builder(factory)
                .configureForJackson2()
                .enable(MapperFeature.DEFAULT_VIEW_INCLUSION)
                .disable(MapperFeature.ALLOW_VOID_VALUED_PROPERTIES)
                .enable(SerializationFeature.FAIL_ON_ORDER_MAP_BY_INCOMPARABLE_KEY)
                .changeDefaultVisibility(visibility -> visibility
                        .withCreatorVisibility(JsonAutoDetect.Visibility.ANY)
                        .withScalarConstructorVisibility(JsonAutoDetect.Visibility.ANY));
    }

    /**
     * A mapper that writes and reads what Jackson 2's {@code new ObjectMapper()} did.
     */
    public static JsonMapper mapper() {
        return builder().build();
    }

    /**
     * A builder that gives what Jackson 2's {@code new ObjectMapper().findAndRegisterModules()} gave on Contexa's class
     * path: the jdk8, jsr310 and parameter-names modules.
     */
    public static JsonMapper.Builder builderWithModules() {
        return builder().enable(MapperFeature.DETECT_PARAMETER_NAMES);
    }

    /**
     * A mapper that writes and reads what Jackson 2's {@code new ObjectMapper().findAndRegisterModules()} did.
     */
    public static JsonMapper mapperWithModules() {
        return builderWithModules().build();
    }
}
