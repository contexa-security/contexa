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
package io.contexa.autoconfigure.core.autonomous;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The chat provider and model the decision observation records are read from
 * Spring AI 2's keys, without ".options", and from their deprecated aliases with it; with both set, Spring AI 2's key
 * wins. CoreAutonomousEventModelProviderTest keeps the cases of the aliases alone.
 */
class CoreAutonomousEventModelKeysTest {

    @Test
    @DisplayName("Spring AI 2's chat model key of the provider Spring AI runs names the recorded model")
    void theChatModelKeyOfTheProviderSpringAiRunsNamesTheModel() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.ai.model.chat", "anthropic")
                .withProperty("spring.ai.openai.chat.model", "gpt-6-luna")
                .withProperty("spring.ai.anthropic.chat.model", "claude-haiku-5-5");

        assertThat(provider(environment)).isEqualTo("anthropic");
        assertThat(modelId(environment)).isEqualTo("claude-haiku-5-5");
    }

    @Test
    @DisplayName("Without a chat provider the first provider with a model under Spring AI 2's key is recorded")
    void withoutAChatProviderTheFirstProviderWithAModelUnderTheNewKeyIsRecorded() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.ai.ollama.chat.model", "qwen3:8b");

        assertThat(provider(environment)).isEqualTo("ollama");
        assertThat(modelId(environment)).isEqualTo("qwen3:8b");
    }

    @Test
    @DisplayName("Spring AI 2's chat model key wins over its deprecated alias with options")
    void theNewKeyWinsOverItsDeprecatedAlias() {
        MockEnvironment environment = new MockEnvironment()
                .withProperty("spring.ai.model.chat", "openai")
                .withProperty("spring.ai.openai.chat.model", "gpt-6-luna")
                .withProperty("spring.ai.openai.chat.options.model", "gpt-5-nano");

        assertThat(provider(environment)).isEqualTo("openai");
        assertThat(modelId(environment)).isEqualTo("gpt-6-luna");
    }

    private static String provider(MockEnvironment environment) {
        return ReflectionTestUtils.invokeMethod(CoreAutonomousEventAutoConfiguration.class, "defaultModelProvider",
                environment);
    }

    private static String modelId(MockEnvironment environment) {
        return ReflectionTestUtils.invokeMethod(CoreAutonomousEventAutoConfiguration.class, "defaultModelId",
                environment);
    }
}
