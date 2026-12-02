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
package io.contexa.contexacore.std.llm.model;

import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.micrometer.observation.ObservationRegistry;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.anthropic.http.okhttp.AnthropicHttpClientBuilderCustomizer;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A chat model instance of Contexa is built with the beans of the application that asks for it, handed over with the
 * call, and with no application's beans kept for the JVM: a JVM with several application contexts (a test framework's
 * context cache among them) builds each context's instances with that context's beans, and an instance made where one
 * context was closed does not read the closed context.
 */
class ChatModelCollaboratorsTest {

    @Test
    @DisplayName("without a bean factory there are no collaborators")
    void noBeanFactoryGivesNone() {
        assertThat(ProviderCollaborators.of(null)).isSameAs(ProviderCollaborators.NONE);
    }

    @Test
    @DisplayName("the collaborators of a bean factory are read from that factory when an instance is built")
    void theCollaboratorsOfAFactoryAreItsBeans() {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        ObservationRegistry registry = ObservationRegistry.create();
        AnthropicHttpClientBuilderCustomizer customizer = builder -> {
        };
        beans.registerSingleton("observationRegistry", registry);
        beans.registerSingleton("anthropicCustomizer", customizer);

        ProviderCollaborators collaborators = ProviderCollaborators.of(beans);

        assertThat(collaborators.observationRegistry().get()).isSameAs(registry);
        assertThat(collaborators.beans(AnthropicHttpClientBuilderCustomizer.class)).containsExactly(customizer);
        assertThat(ProviderCollaborators.of(new DefaultListableBeanFactory()).observationRegistry().get())
                .isSameAs(ObservationRegistry.NOOP);
    }

    @Test
    @DisplayName("each copy is built with the collaborators handed over with it, and with no other application's")
    void eachCopyUsesTheCollaboratorsItIsGiven() {
        AnthropicChatModel application = AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().apiKey("test").model("claude-haiku-5-5").build())
                .build();
        List<String> asked = new ArrayList<>();
        ProviderCollaborators first = recording("first", asked);
        ProviderCollaborators second = recording("second", asked);

        assertThat(ChatModelVariants.copyOf(application, application.getOptions(), first)).isPresent();
        assertThat(asked).isNotEmpty().allMatch(name -> name.startsWith("first "));

        asked.clear();
        assertThat(ChatModelVariants.withModel(application, "claude-sonnet-5-5", second)).isPresent();
        assertThat(asked).isNotEmpty().allMatch(name -> name.startsWith("second "));
    }

    /** Collaborators that write down what was asked of them, under their name. */
    private static ProviderCollaborators recording(String name, List<String> asked) {
        return new ProviderCollaborators(
                () -> {
                    asked.add(name + " observation registry");
                    return ObservationRegistry.NOOP;
                },
                () -> {
                    asked.add(name + " observation convention");
                    return null;
                },
                type -> {
                    asked.add(name + " beans " + type.getSimpleName());
                    return List.of();
                });
    }
}
