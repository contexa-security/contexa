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
package io.contexa.contexacore.config;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.config.jackson.CustomJacksonModule;
import io.contexa.contexacore.properties.SecurityMappingProperties;
import lombok.extern.slf4j.Slf4j;
import org.modelmapper.ModelMapper;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.cfg.DateTimeFeature;
import tools.jackson.databind.json.JsonMapper;

@Slf4j
@EnableConfigurationProperties({TieredLLMProperties.class, SecurityMappingProperties.class})
@Configuration
public class ApplicationConfig {

    /**
     * Contexa's own mapper. It starts from the Jackson 2 defaults ({@link ContexaJsonMappers}) so that what Contexa
     * stores, seals and sends keeps the bytes it had; Jackson 3 handles {@code java.time} values itself, and the
     * Contexa module's {@code Duration} reader still wins over the built-in one because modules are applied after it.
     */
    @Bean(name = "contexaObjectMapper", defaultCandidate = false)
    public JsonMapper objectMapper() {
        return ContexaJsonMappers.builder()
                .addModule(new CustomJacksonModule())
                .configure(DateTimeFeature.WRITE_DATES_AS_TIMESTAMPS, false)
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
                .build();
    }

    @Bean(name = "contexaModelMapper", defaultCandidate = false)
    public ModelMapper modelMapper() {
        return new ModelMapper();
    }
}
