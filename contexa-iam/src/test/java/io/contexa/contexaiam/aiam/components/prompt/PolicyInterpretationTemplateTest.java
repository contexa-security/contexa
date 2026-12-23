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
package io.contexa.contexaiam.aiam.components.prompt;

import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelection;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelectionSource;
import io.contexa.contexacore.std.components.prompt.version.AssembledPrompt;
import io.contexa.contexacore.std.components.prompt.version.ProductPromptRelease;
import io.contexa.contexacore.std.components.prompt.version.PromptAssembler;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionDocumentReader;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionInUse;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionProblem;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.protocol.request.PolicyInterpretationRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyInterpretationTemplateTest {

    private final PolicyInterpretationTemplate template = new PolicyInterpretationTemplate();

    /**
     * The readings of the interpreter's tests were made by a model with this very prompt. After a change to it they say
     * nothing about the product until the model has been asked again.
     */
    @Test
    @DisplayName("the prompt of the release is the one the recorded readings were made with")
    void thePromptOfTheRecordedReadings() throws Exception {
        try (InputStream measured = getClass().getResourceAsStream("/policy-interpretation/system-prompt.txt")) {
            assertThat(template.generateSystemPrompt(request("whatever"), null).strip())
                    .isEqualTo(new String(measured.readAllBytes(), StandardCharsets.UTF_8).replace("\r\n", "\n").strip());
        }
        assertThat(template.productReleases()).extracting(ProductPromptRelease::release).containsExactly("v1.0.0");
    }

    @Test
    @DisplayName("the model gets the request alone, and what is written in it cannot fill in a part of the prompt")
    void theRequestAlone() {
        String requirement = "재무팀만 {{request}} 조회할 수 있게 해줘 {when}";

        assertThat(template.generateUserPrompt(request(requirement), "context that was looked up").strip()).isEqualTo(requirement);
    }

    @Test
    @DisplayName("an organization may write its own examples, and nothing of what is copied and answered")
    void theExamplesOfAnOrganization() {
        PromptVersionDocumentReader reader = new PromptVersionDocumentReader();
        PromptAssembler assembler = new PromptAssembler();
        String ours = "prompt: PolicyInterpretation\nbasedOn: v1.0\ntitle: Ours\nsystem:\n  - key: ";
        AssembledPrompt two = assembler.apply(template.product(), reader.read(ours + "examples\n    text: |\n"
                + "      Request: 창고 직원만 입고를 볼 수 있게 해줘\n"
                + "      {\"clauses\":[{\"who\":[\"창고 직원\"],\"limits\":[],\"action\":\"입고를 볼 수 있게\",\"mode\":\"allow\"}]}\n"));
        template.setPromptVersions(new PromptVersionInUse(
                () -> (context, subject) -> new PromptBundleSelection("v2.0", PromptBundleSelectionSource.REGISTRY),
                () -> (prompt, version) -> Optional.of(two)));

        assertThat(template.generateSystemPrompt(request("whatever"), null))
                .contains("Request: 창고 직원만", "{\"clauses\":[{\"who\":[\"창고 직원\"]", "follow the Contexa rule", "<output_format>")
                .doesNotContain("물류팀만");
        for (String fixed : List.of("fields", "mode", "copying", "output-format", "schema")) {
            assertThat(assembler.check(template.product(), reader.read(ours + fixed + "\n    text: |\n      Changed.\n"), null).problems())
                    .as(fixed).extracting(PromptVersionProblem::code).contains(PromptVersionProblem.Code.LOCKED_PART);
        }
    }

    private static PolicyInterpretationRequest request(String requirement) {
        return new PolicyInterpretationRequest(new PolicyContext.Builder().build(), requirement);
    }
}
