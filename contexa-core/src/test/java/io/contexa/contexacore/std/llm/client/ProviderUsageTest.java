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
package io.contexa.contexacore.std.llm.client;

import com.openai.models.completions.CompletionUsage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.chat.metadata.DefaultUsage;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Token counts that mean the same for every provider. Spring AI 2 reports an Anthropic usage's prompt
 * tokens as its input tokens with its prompt cache reads and writes, and every usage's cache reads and writes on the
 * usage itself; OpenAI includes its cached tokens and reports its reasoning tokens inside the completion tokens. The
 * usages here are built as Spring AI 2's Anthropic and OpenAI models build them.
 */
class ProviderUsageTest {

    @Test
    @DisplayName("An Anthropic usage counts its cache reads and writes in the prompt tokens once")
    void anAnthropicUsageCountsItsCacheReadsAndWritesInThePromptTokensOnce() {
        DefaultUsage usage = new DefaultUsage(3329 + 12 + 4372, 838, 3329 + 12 + 4372 + 838, null, 4372L, 12L);

        assertThat(ProviderUsage.promptTokens(usage)).isEqualTo(7713);
        assertThat(ProviderUsage.totalTokens(usage)).isEqualTo(8551);
        assertThat(ProviderUsage.cacheReadTokens(usage)).isEqualTo(4372);
        assertThat(ProviderUsage.cacheWriteTokens(usage)).isEqualTo(12);
    }

    @Test
    @DisplayName("The cached prompt tokens are the ones the provider served from its prompt cache")
    void theCachedPromptTokensAreTheOnesTheProviderServedFromItsPromptCache() {
        DefaultUsage anthropic = new DefaultUsage(7713, 838, 8551, null, 4372L, 12L);
        DefaultUsage openAi = new DefaultUsage(4337, 212, 4549, null, 3840L, null);
        DefaultUsage openAiWithoutDetails = new DefaultUsage(4337, 212, 4549, null, null, null);

        assertThat(ProviderUsage.cachedPromptTokens(anthropic)).isEqualTo(4372);
        assertThat(ProviderUsage.cachedPromptTokens(openAi)).isEqualTo(3840);
        assertThat(ProviderUsage.cachedPromptTokens(openAiWithoutDetails)).as("not reported is not zero").isNull();
        assertThat(ProviderUsage.cachedPromptTokens(null)).isNull();
    }

    @Test
    @DisplayName("An OpenAI usage keeps its counts and names its reasoning tokens")
    void anOpenAiUsageKeepsItsCountsAndNamesItsReasoningTokens() {
        CompletionUsage completionUsage = CompletionUsage.builder()
                .completionTokens(212)
                .promptTokens(4337)
                .totalTokens(4549)
                .completionTokensDetails(CompletionUsage.CompletionTokensDetails.builder().reasoningTokens(157).build())
                .build();
        DefaultUsage usage = new DefaultUsage(4337, 212, 4549, completionUsage, null, null);

        assertThat(ProviderUsage.promptTokens(usage)).isEqualTo(4337);
        assertThat(ProviderUsage.totalTokens(usage)).isEqualTo(4549);
        assertThat(ProviderUsage.cacheWriteTokens(usage)).isNull();
        assertThat(ProviderUsage.reasoningTokens(usage)).isEqualTo(157);
    }

    @Test
    @DisplayName("A usage without the provider's own usage names no reasoning tokens")
    void aUsageWithoutTheProvidersOwnUsageNamesNoReasoningTokens() {
        assertThat(ProviderUsage.reasoningTokens(new DefaultUsage(10, 5, 15, null, null, null))).isNull();
        assertThat(ProviderUsage.reasoningTokens(null)).isNull();
    }
}
