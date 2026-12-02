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

import tools.jackson.core.io.NumberInput;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.POJONode;

import java.math.BigInteger;

/**
 * Reads values out of a JSON tree with the results Jackson 2's tree accessors gave.
 *
 * <p>Jackson 3 renamed the accessors and changed what several of them give back. Its {@code asString()} of a JSON
 * null is the empty text where Jackson 2's {@code asText()} gave {@code "null"}; its {@code asString()},
 * {@code asInt()}, {@code asLong()}, {@code asDouble()} and {@code asBoolean()} without a default throw for an object,
 * an array or a text that does not convert, where Jackson 2 gave the empty text, zero or {@code false}; its
 * {@code stringValue()} and number accessors throw for a node of another kind, where Jackson 2's {@code textValue()}
 * gave null and its number accessors zero. Contexa reads model answers and stored records with these accessors, so
 * each method here gives what the Jackson 2 accessor of the same name gave for every node kind.</p>
 */
public final class JsonNodeValues {

    private JsonNodeValues() {
    }

    /** Jackson 2 {@code JsonNode.asText()}. */
    public static String asText(JsonNode node) {
        if (node.isString()) {
            return node.stringValue();
        }
        if (node.isNull()) {
            return "null";
        }
        if (node.isPojo()) {
            Object pojo = ((POJONode) node).getPojo();
            return pojo == null ? "null" : pojo.toString();
        }
        if (node.isContainer() || node.isMissingNode()) {
            return "";
        }
        return node.asString();
    }

    /** Jackson 2 {@code JsonNode.asText(String)}. */
    public static String asText(JsonNode node, String defaultValue) {
        if (node.isNull() || node.isMissingNode()) {
            return defaultValue;
        }
        if (node.isPojo() && ((POJONode) node).getPojo() == null) {
            return defaultValue;
        }
        return asText(node);
    }

    /** Jackson 2 {@code JsonNode.asInt()}. */
    public static int asInt(JsonNode node) {
        return asInt(node, 0);
    }

    /** Jackson 2 {@code JsonNode.asInt(int)}. */
    public static int asInt(JsonNode node, int defaultValue) {
        if (node.isNumber()) {
            return node.numberValue().intValue();
        }
        if (node.isBoolean()) {
            return node.booleanValue() ? 1 : 0;
        }
        if (node.isString()) {
            return NumberInput.parseAsInt(node.stringValue(), defaultValue);
        }
        if (node.isPojo() && ((POJONode) node).getPojo() instanceof Number number) {
            return number.intValue();
        }
        return defaultValue;
    }

    /** Jackson 2 {@code JsonNode.asLong()}. */
    public static long asLong(JsonNode node) {
        return asLong(node, 0L);
    }

    /** Jackson 2 {@code JsonNode.asLong(long)}. */
    public static long asLong(JsonNode node, long defaultValue) {
        if (node.isNumber()) {
            return node.numberValue().longValue();
        }
        if (node.isBoolean()) {
            return node.booleanValue() ? 1L : 0L;
        }
        if (node.isString()) {
            return NumberInput.parseAsLong(node.stringValue(), defaultValue);
        }
        if (node.isPojo() && ((POJONode) node).getPojo() instanceof Number number) {
            return number.longValue();
        }
        return defaultValue;
    }

    /** Jackson 2 {@code JsonNode.asDouble()}. */
    public static double asDouble(JsonNode node) {
        return asDouble(node, 0.0d);
    }

    /** Jackson 2 {@code JsonNode.asDouble(double)}. */
    public static double asDouble(JsonNode node, double defaultValue) {
        if (node.isNumber()) {
            return node.numberValue().doubleValue();
        }
        if (node.isBoolean()) {
            return node.booleanValue() ? 1.0d : 0.0d;
        }
        if (node.isString()) {
            return NumberInput.parseAsDouble(node.stringValue(), defaultValue);
        }
        if (node.isPojo() && ((POJONode) node).getPojo() instanceof Number number) {
            return number.doubleValue();
        }
        return defaultValue;
    }

    /** Jackson 2 {@code JsonNode.asBoolean()}. */
    public static boolean asBoolean(JsonNode node) {
        return asBoolean(node, false);
    }

    /** Jackson 2 {@code JsonNode.asBoolean(boolean)}. */
    public static boolean asBoolean(JsonNode node, boolean defaultValue) {
        if (node.isBoolean()) {
            return node.booleanValue();
        }
        if (node.isString()) {
            String text = node.stringValue().trim();
            if ("true".equals(text)) {
                return true;
            }
            if ("false".equals(text)) {
                return false;
            }
            return defaultValue;
        }
        if (node.isIntegralNumber()) {
            Number number = node.numberValue();
            if (number instanceof BigInteger bigInteger) {
                return !BigInteger.ZERO.equals(bigInteger);
            }
            return number.longValue() != 0L;
        }
        if (node.isPojo() && ((POJONode) node).getPojo() instanceof Boolean value) {
            return value;
        }
        return defaultValue;
    }

    /** Jackson 2 {@code JsonNode.textValue()}: the text of a text node, null for any other node. */
    public static String textValue(JsonNode node) {
        return node.isString() ? node.stringValue() : null;
    }

    /** Jackson 2 {@code JsonNode.intValue()}: the value of a number node, zero for any other node. */
    public static int intValue(JsonNode node) {
        return node.isNumber() ? node.numberValue().intValue() : 0;
    }

    /** Jackson 2 {@code JsonNode.longValue()}: the value of a number node, zero for any other node. */
    public static long longValue(JsonNode node) {
        return node.isNumber() ? node.numberValue().longValue() : 0L;
    }

    /** Jackson 2 {@code JsonNode.doubleValue()}: the value of a number node, zero for any other node. */
    public static double doubleValue(JsonNode node) {
        return node.isNumber() ? node.numberValue().doubleValue() : 0.0d;
    }

    /** Jackson 2 {@code JsonNode.booleanValue()}: the value of a boolean node, {@code false} for any other node. */
    public static boolean booleanValue(JsonNode node) {
        return node.isBoolean() && node.booleanValue();
    }
}
