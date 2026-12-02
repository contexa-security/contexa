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
package io.contexa.contexacore.domain;

import io.contexa.contexacommon.json.JsonNodeValues;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ValueDeserializer;

import java.util.ArrayList;
import java.util.List;

public class StringToListDeserializer extends ValueDeserializer<List<String>> {

    @Override
    public List<String> deserialize(JsonParser p, DeserializationContext ctxt) {

        JsonNode node = ctxt.readTree(p);
        List<String> result = new ArrayList<>();

        if (node.isArray()) {

            for (JsonNode element : node) {
                result.add(JsonNodeValues.asText(element));
            }
        } else if (node.isString()) {

            String value = JsonNodeValues.asText(node);
            if ("[]".equals(value) || value.isEmpty()) {
                
                return result;
            }
            
            result.add(value);
        }

        return result;
    }
}