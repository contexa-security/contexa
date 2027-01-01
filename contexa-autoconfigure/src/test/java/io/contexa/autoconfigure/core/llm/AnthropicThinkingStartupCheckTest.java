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

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The application start refuses the Anthropic thinking settings a known layer model
 * contradicts and the ones Spring AI 1.1 cannot send, naming the setting and the Claude API rule (or the Spring AI
 * version that would be needed); it warns about the ones the call adjusts. The layer model is the one
 * {@code contexa.security.tiered.llm.layerN.model} names.
 */
@ExtendWith(OutputCaptureExtension.class)
class AnthropicThinkingStartupCheckTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AnthropicChatModelOptionsAutoConfiguration.class));

    @Test
    @DisplayName("The default settings start")
    void theDefaultSettingsStart() {
        runner.withPropertyValues("contexa.security.tiered.llm.layer1.model=claude-opus-5-5")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    @DisplayName("Thinking off with an effort above high on Claude Haiku 5.5 is refused")
    void thinkingOffWithAnEffortAboveHighOnClaudeHaiku55IsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-haiku-5-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=OFF",
                        "contexa.security.tiered.layer1.anthropic-effort=XHIGH")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("contexa.security.tiered.layer1.anthropic-effort=XHIGH cannot be sent")
                        .hasMessageContaining("Contexa does not send output_config.effort")
                        .hasMessageNotContaining("Spring AI 1.1")
                        .hasMessageContaining("claude-haiku-5-5 takes thinking off only at effort high or below"));
    }

    @Test
    @DisplayName("Thinking off on a model that always thinks is refused")
    void thinkingOffOnAModelThatAlwaysThinksIsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer2.model=claude-opus-5-5",
                        "contexa.security.tiered.layer2.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("contexa.security.tiered.layer2.anthropic-thinking=OFF")
                        .hasMessageContaining("claude-opus-5-5 cannot turn thinking off"));
    }

    /** The layer's settings go out with its agent model too, so what that model refuses stops the start as well. */
    @Test
    @DisplayName("Thinking off on an agent model that always thinks is refused, and told once when both models do")
    void thinkingOffOnAnAgentModelThatAlwaysThinksIsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-haiku-4-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasNotFailed());
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-haiku-4-5",
                        "contexa.security.tiered.llm.layer1.agent-model=claude-opus-5-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("contexa.security.tiered.layer1.anthropic-thinking=OFF")
                        .hasMessageContaining("claude-opus-5-5 cannot turn thinking off"));
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-opus-5-5",
                        "contexa.security.tiered.llm.layer1.agent-model=claude-opus-5-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasFailed().getFailure().message()
                        .containsOnlyOnce("claude-opus-5-5 cannot turn thinking off"));
    }

    @Test
    @DisplayName("A thinking budget on a model that refuses it is refused")
    void aThinkingBudgetOnAModelThatRefusesItIsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-haiku-5-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=BUDGET",
                        "contexa.security.tiered.layer1.anthropic-thinking-budget-tokens=2048")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("claude-haiku-5-5 refuses thinking.type enabled with budget_tokens")
                        .hasMessageContaining("thinking.type adaptive and output_config.effort"));
    }

    @Test
    @DisplayName("Adaptive thinking is refused because Contexa does not send it, and on a model that refuses it")
    void adaptiveThinkingIsRefusedBecauseContexaDoesNotSendItAndOnAModelThatRefusesIt() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-haiku-4-5",
                        "contexa.security.tiered.layer1.anthropic-thinking=ADAPTIVE")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("anthropic-thinking=ADAPTIVE cannot be sent")
                        .hasMessageContaining("Contexa sends only the thinking types enabled and disabled")
                        .hasMessageNotContaining("Spring AI 2.0.x")
                        .hasMessageContaining("claude-haiku-4-5 refuses adaptive thinking"));
    }

    @Test
    @DisplayName("An effort setting is refused because Contexa does not send one, whatever the model")
    void anEffortIsRefusedBecauseContexaDoesNotSendOneWhateverTheModel() {
        runner.withPropertyValues("contexa.security.tiered.layer2.anthropic-effort=LOW")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("contexa.security.tiered.layer2.anthropic-effort=LOW cannot be sent")
                        .hasMessageContaining("Contexa does not send output_config.effort")
                        .hasMessageNotContaining("Spring AI"));
    }

    @Test
    @DisplayName("A budget setting without a valid budget is refused")
    void aBudgetSettingWithoutAValidBudgetIsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.layer1.anthropic-thinking=BUDGET",
                        "contexa.security.tiered.layer1.anthropic-thinking-budget-tokens=512")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("anthropic-thinking=BUDGET needs")
                        .hasMessageContaining("of at least 1024")
                        .hasMessageContaining("it is 512"));
    }

    @Test
    @DisplayName("A budget without a positive answer limit is refused")
    void aBudgetWithoutAPositiveAnswerLimitIsRefused() {
        runner.withPropertyValues(
                        "contexa.security.tiered.layer2.anthropic-thinking=BUDGET",
                        "contexa.security.tiered.layer2.anthropic-thinking-budget-tokens=2048",
                        "contexa.security.tiered.layer2.max-output-tokens=0")
                .run(context -> assertThat(context).hasFailed().getFailure()
                        .hasMessageContaining("needs a positive contexa.security.tiered.layer2.max-output-tokens")
                        .hasMessageContaining("it is 0"));
    }

    @Test
    @DisplayName("Thinking off on Claude Sonnet 5.5 starts with a warning")
    void thinkingOffOnClaudeSonnet55StartsWithAWarning(CapturedOutput output) {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer2.model=claude-sonnet-5-5",
                        "contexa.security.tiered.layer2.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasNotFailed());

        assertThat(output).contains("claude-sonnet-5-5 turns thinking off with thinking.type between_tools")
                .contains("NOT_EXPRESSIBLE_SPRING_AI_1_1");
    }

    @Test
    @DisplayName("A model the table does not name starts with what the layer asks")
    void aModelTheTableDoesNotNameStartsWithWhatTheLayerAsks() {
        runner.withPropertyValues(
                        "contexa.security.tiered.llm.layer1.model=claude-nova-1",
                        "contexa.security.tiered.layer1.anthropic-thinking=OFF")
                .run(context -> assertThat(context).hasNotFailed());
    }
}
