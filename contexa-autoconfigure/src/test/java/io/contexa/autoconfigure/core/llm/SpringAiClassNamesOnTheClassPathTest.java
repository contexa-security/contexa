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
package io.contexa.autoconfigure.core.llm;

import io.contexa.contexacore.std.llm.client.ProviderAwareChatOptionsFactory;
import io.contexa.contexacore.std.llm.client.ProviderChatModelSupports;
import io.contexa.contexacore.std.llm.client.UnifiedLLMOrchestrator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.core.type.classreading.MetadataReaderFactory;
import org.springframework.core.type.classreading.SimpleMetadataReaderFactory;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.ClassUtils;

import java.io.IOException;
import java.lang.annotation.Annotation;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Contexa's model call wiring names Spring AI, provider SDK and Spring Framework retry classes in
 * strings: the Spring AI auto-configurations it orders itself before or after, the classes its conditions look for, and
 * the classes it tells a provider's models, options and errors by. The compiler does not see these, and a name that is
 * no class quietly turns an order, a condition or a check off, so every such name has to be a class of the Spring AI
 * 2.0.3 and Spring Framework this build runs on (as BootClassNamesOnTheClassPathTest does for Spring Boot's names).
 */
class SpringAiClassNamesOnTheClassPathTest {

    private static final List<String> NAMED_PREFIXES = List.of("org.springframework.ai.", "org.springframework.core.retry.",
            "com.anthropic.", "com.openai.");
    private static final List<Class<?>> NAMING_CONFIGURATIONS = List.of(CoreLLMTieredAutoConfiguration.class,
            AnthropicChatModelOptionsAutoConfiguration.class, OpenAiChatModelOptionsAutoConfiguration.class,
            OllamaChatModelOptionsAutoConfiguration.class);
    private static final List<Class<? extends Annotation>> NAMING_ANNOTATIONS = List.of(AutoConfiguration.class,
            AutoConfigureBefore.class, AutoConfigureAfter.class, ConditionalOnClass.class, ConditionalOnMissingClass.class);
    private static final List<String> NAMING_ATTRIBUTES = List.of("before", "beforeName", "after", "afterName", "value", "name");

    private final ClassLoader classLoader = getClass().getClassLoader();

    @Test
    @DisplayName("every Spring AI or retry class Contexa's model call configurations order against or condition on is on the class path")
    void theClassesNamedByTheModelCallConfigurationsExist() throws IOException {
        MetadataReaderFactory readers = new SimpleMetadataReaderFactory(classLoader);
        Set<String> named = new TreeSet<>();
        for (Class<?> configuration : NAMING_CONFIGURATIONS) {
            collectNames(readers, configuration.getName(), named);
        }

        assertThat(named).as("classes Contexa's model call configurations name")
                .contains("org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration",
                        "org.springframework.core.retry.RetryTemplate");
        assertThat(missing(named)).as("named by Contexa's model call configurations but not on the class path").isEmpty();
    }

    @Test
    @DisplayName("every Spring AI class Contexa tells a provider's models, options and errors by is on the class path")
    void theClassesNamedInContexasProviderChecksExist() throws ClassNotFoundException {
        Class<?> thinkingRules = ClassUtils.forName("io.contexa.contexacore.std.llm.client.AnthropicThinkingRules",
                classLoader);
        Set<String> named = new TreeSet<>();
        for (String field : List.of("ANTHROPIC_CHAT_MODEL", "OPENAI_CHAT_MODEL", "OLLAMA_CHAT_MODEL")) {
            named.add((String) ReflectionTestUtils.getField(ProviderChatModelSupports.class, field));
        }
        named.add((String) ReflectionTestUtils.getField(thinkingRules, "ANTHROPIC_CHAT_OPTIONS_CLASS"));
        for (String field : List.of("OPENAI_CHAT_OPTIONS_CLASS", "ANTHROPIC_CHAT_OPTIONS_CLASS")) {
            named.add((String) ReflectionTestUtils.getField(ProviderAwareChatOptionsFactory.class, field));
        }
        for (String field : List.of("NON_TRANSIENT_AI_EXCEPTION", "TRANSIENT_AI_EXCEPTION")) {
            named.add((String) ReflectionTestUtils.getField(UnifiedLLMOrchestrator.class, field));
        }

        assertThat(named).hasSize(7).allMatch(name -> name.startsWith("org.springframework.ai."));
        assertThat(missing(named)).as("named by Contexa's provider checks but not on the class path").isEmpty();
    }

    private void collectNames(MetadataReaderFactory readers, String className, Set<String> named) throws IOException {
        AnnotationMetadata metadata = readers.getMetadataReader(className).getAnnotationMetadata();
        for (Class<? extends Annotation> annotation : NAMING_ANNOTATIONS) {
            Map<String, Object> attributes = metadata.getAnnotationAttributes(annotation.getName(), true);
            if (attributes == null) {
                continue;
            }
            for (String attribute : NAMING_ATTRIBUTES) {
                if (attributes.get(attribute) instanceof String[] names) {
                    for (String name : names) {
                        if (NAMED_PREFIXES.stream().anyMatch(name::startsWith)) {
                            named.add(name);
                        }
                    }
                }
            }
        }
        for (String member : metadata.getMemberClassNames()) {
            collectNames(readers, member, named);
        }
    }

    private List<String> missing(Set<String> named) {
        return named.stream().filter(name -> !ClassUtils.isPresent(name, classLoader)).toList();
    }
}
