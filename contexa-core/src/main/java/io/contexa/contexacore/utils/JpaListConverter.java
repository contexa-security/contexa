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
package io.contexa.contexacore.utils;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import jakarta.persistence.AttributeConverter;
import jakarta.persistence.Converter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.util.StringUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

import java.util.Collections;
import java.util.List;

@Converter
public class JpaListConverter implements AttributeConverter<List<?>, String> {

    private static final Logger logger = LoggerFactory.getLogger(JpaListConverter.class);
    private final ObjectMapper objectMapper = ContexaJsonMappers.mapper();

    @Override
    public String convertToDatabaseColumn(List<?> attribute) {
        if (attribute == null || attribute.isEmpty()) {
            return "[]";
        }
        try {
            return objectMapper.writeValueAsString(attribute);
        } catch (JacksonException e) {
            logger.error("Error converting list to JSON string", e);
            throw new IllegalArgumentException("Could not convert list to JSON", e);
        }
    }

    @Override
    public List<?> convertToEntityAttribute(String dbData) {
        if (!StringUtils.hasText(dbData)) {
            return Collections.emptyList();
        }
        try {
            return objectMapper.readValue(dbData, new TypeReference<List<?>>() {});
        } catch (JacksonException e) {
            logger.error("Error converting JSON string to list", e);
            throw new IllegalArgumentException("Could not convert JSON to list", e);
        }
    }
}
