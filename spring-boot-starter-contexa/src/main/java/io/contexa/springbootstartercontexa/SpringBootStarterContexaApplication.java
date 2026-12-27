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
package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.annotation.EnableAISecurity;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;

import java.util.Map;

/**
 * Entry point of the standalone Contexa platform image built from this module (see the repository Dockerfile).
 *
 * <p>This class ships inside the starter library jar, so it intentionally carries no stereotype annotation
 * such as {@code @SpringBootApplication} or {@code @Configuration}, and declares no {@code @Bean} methods
 * referencing optional {@code compileOnly} types such as Spring Security's {@code HttpSecurity}. Host applications
 * that depend on the starter and component-scan or reflect on {@code io.contexa} therefore never pick it up or
 * fail classloading, and its {@code @EnableAISecurity} only takes effect when this class is the primary source
 * passed to {@link SpringApplication}.</p>
 */
@EnableAutoConfiguration
@EnableAISecurity(mode = SecurityMode.FULL)
public class SpringBootStarterContexaApplication {

    /**
     * The image carries the clients of OpenAI, behind which the Contexa model runs, and of Ollama. The OpenAI client asks for
     * an API key as soon as one of its models is created, so an image that is set up for Ollama creates none: chat, embedding
     * and decision models come from Ollama unless a setting names another provider, and Contexa uses no other kind of model.
     */
    private static final Map<String, Object> MODEL_DEFAULTS = Map.of(
            "spring.ai.model.chat", "ollama",
            "spring.ai.model.embedding", "ollama",
            "spring.ai.model.decision", "ollama",
            "spring.ai.model.image", "none",
            "spring.ai.model.moderation", "none",
            "spring.ai.model.audio.speech", "none",
            "spring.ai.model.audio.transcription", "none");

    public static void main(String[] args) {
        SpringApplication application = new SpringApplication(
                SpringBootStarterContexaApplication.class,
                ContexaPlatformHealthConfiguration.class);
        application.setDefaultProperties(MODEL_DEFAULTS);
        application.run(args);
    }

}