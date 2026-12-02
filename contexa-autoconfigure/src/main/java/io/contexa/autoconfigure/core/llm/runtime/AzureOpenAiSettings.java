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
package io.contexa.autoconfigure.core.llm.runtime;

import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

import java.util.ArrayList;
import java.util.List;

/**
 * Azure OpenAI as Spring AI 2 runs it: Spring AI 2 has no Azure OpenAI module and calls an Azure deployment
 * through its OpenAI module, which it takes for Microsoft Foundry when the microsoft-foundry flag is on, when the base
 * URL ends with openai.azure.com or cognitiveservices.azure.com, or when a deployment name or service version is set
 * (OpenAiSetup.detectModelProvider). Each value is read as Spring AI resolves it: the model kind's own property
 * ({@code spring.ai.openai.chat.*}, {@code spring.ai.openai.embedding.*}) before the common one
 * ({@code spring.ai.openai.*}), Spring AI 2's key before its deprecated alias with ".options". Spring AI 1.1's
 * {@code spring.ai.azure.openai.*} properties reach no model of Spring AI 2 and are not read.
 */
final class AzureOpenAiSettings {

    static final String CHAT = "chat";
    static final String EMBEDDING = "embedding";

    private static final List<String> AZURE_HOST_SUFFIXES = List.of("openai.azure.com", "openai.azure.com/",
            "cognitiveservices.azure.com", "cognitiveservices.azure.com/");

    private AzureOpenAiSettings() {
    }

    /** Whether Spring AI's OpenAI model of the kind ("chat", "embedding") calls Microsoft Foundry (Azure OpenAI). */
    static boolean isAzure(Environment environment, String kind) {
        if (environment == null) {
            return false;
        }
        if ("true".equalsIgnoreCase(value(environment, kind, "microsoft-foundry"))) {
            return true;
        }
        String baseUrl = value(environment, kind, "base-url");
        if (baseUrl != null && AZURE_HOST_SUFFIXES.stream().anyMatch(baseUrl::endsWith)) {
            return true;
        }
        return value(environment, kind, "deployment-name") != null
                || value(environment, kind, "microsoft-deployment-name") != null
                || value(environment, kind, "microsoft-foundry-service-version") != null;
    }

    /**
     * The properties that name the deployment of the kind, in the order Spring AI resolves them: the kind's own, its
     * deprecated alias, the common one.
     */
    static List<String> deploymentNameKeys(String kind) {
        List<String> keys = new ArrayList<>();
        for (String name : List.of("deployment-name", "microsoft-deployment-name")) {
            keys.add("spring.ai.openai." + kind + "." + name);
            keys.add("spring.ai.openai." + kind + ".options." + name);
        }
        keys.add("spring.ai.openai.deployment-name");
        keys.add("spring.ai.openai.microsoft-deployment-name");
        return keys;
    }

    /** The property of the kind as Spring AI resolves it: the kind's own, its deprecated alias, the common one. */
    private static String value(Environment environment, String kind, String name) {
        for (String key : List.of("spring.ai.openai." + kind + "." + name, "spring.ai.openai." + kind + ".options." + name,
                "spring.ai.openai." + name)) {
            String value = environment.getProperty(key);
            if (StringUtils.hasText(value)) {
                return value.trim();
            }
        }
        return null;
    }
}
