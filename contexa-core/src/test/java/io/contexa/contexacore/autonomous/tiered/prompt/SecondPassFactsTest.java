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
package io.contexa.contexacore.autonomous.tiered.prompt;

import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;
import io.contexa.contexacore.autonomous.context.support.PastRecordCounts;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The second pass asks its own model, so a second pass states only
 * what it knows that the first did not. After a first pass that retrieved its own past records the SECOND PASS
 * block names none as new and adds no record; after one that could not retrieve any it gets what the second pass found.
 */
class SecondPassFactsTest {

    private static SecurityDecisionGoldenRender golden;
    private static JsonNode a3;
    private static TieredStrategyProperties properties;
    private static String first;

    @BeforeAll
    static void render() {
        golden = SecurityDecisionGoldenRender.load();
        properties = new TieredStrategyProperties();
        a3 = golden.cases().stream().filter(item -> "A3".equals(item.path("caseKey").asText())).findFirst()
                .orElseThrow();
        first = golden.render(a3, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, properties).userText();
    }

    /** The user prompt of A3's second pass after a first pass whose past record search ended in the state. */
    private static String secondPassPrompt(String firstPassState) {
        return golden.render(a3, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, properties, null,
                secondPass(firstPassState)).userText();
    }

    /** The SECOND PASS block of A3's second pass after a first pass whose past record search ended in the state. */
    private static String secondPassBlock(String firstPassState) {
        String text = secondPassPrompt(firstPassState);
        int start = text.indexOf("=== SECOND PASS");
        assertThat(start).as("the second pass block is drawn").isGreaterThan(0);
        return text.substring(start);
    }

    @ParameterizedTest
    @DisplayName("A first pass that retrieved its records is asked again with none new")
    @ValueSource(strings = {"AVAILABLE", "ZERO_RESULTS"})
    void aFirstPassThatRetrievedItsRecordsIsAskedAgainWithNoneNew(String state) {
        String prompt = secondPassPrompt(state);

        assertThat(prompt).isEqualTo(first.stripTrailing()
                + "\n\n=== SECOND PASS (only the facts gathered after the first pass) ===\n"
                + "FirstPassVerdict: ESCALATE\n"
                + "NewlyKnown: PastRecord{i}: none new (first pass: retrieved, " + state + ")\n");
        assertThat(secondPassBlock(state)).doesNotContain("NewPastRecord").doesNotContain("not retrieved");
    }

    @Test
    @DisplayName("A first pass that could not retrieve gets what the second pass found")
    void aFirstPassThatCouldNotRetrieveGetsWhatTheSecondPassFound() {
        String block = secondPassBlock("TIMEOUT");

        assertThat(block).contains("NewlyKnown: PastRecord{i}: 5 found (first pass: not retrieved, TIMEOUT)\n")
                .contains("NewPastRecord5: ")
                .doesNotContain("NewPastRecord6: ");
    }

    /**
     * The second pass's prompt holds the first prompt as it was, so what the first drew from the past record lookup is kept
     * with the second too: the sealed decision is drawn again from it. A first pass that could not retrieve stated no
     * counts, so what the second pass's own search counted is not kept as the first's.
     */
    @Test
    @DisplayName("A second pass keeps the past record facts its first prompt drew")
    void aSecondPassKeepsThePastRecordFactsItsFirstPromptDrew() {
        PastRecordCounts counts = new PastRecordCounts("EXPORT", "POST /api/projects/{projectKey}/exports", 1,
                LocalDateTime.of(2026, 9, 28, 14, 20), 4, LocalDateTime.of(2026, 9, 29, 10, 5), 0, 5);
        PastDeniedDecisions denied = new PastDeniedDecisions(List.of(new PastDeniedDecisions.Entry(
                LocalDateTime.of(2026, 9, 29, 10, 5), "EXPORT", "projectKey=HX-310", "CHALLENGE",
                PastDeniedDecisions.NOT_VERIFIED)));
        ObjectMapper json = JsonMapper.builder().build();
        ObjectNode counted = (ObjectNode) a3.deepCopy();
        ((ObjectNode) counted.get("ragResults")).set(PastRecordCounts.EVENT_METADATA_KEY, json.valueToTree(counts.toMetadata()));
        counted.set("pastDeniedDecisions", json.valueToTree(denied.toMetadata()));

        Map<String, Object> firstKept = kept(counted, Map.of());
        Map<String, Object> secondKept = kept(counted, secondPass("AVAILABLE"));
        Map<String, Object> searchedAgain = kept(counted, secondPass("TIMEOUT"));

        assertThat(firstKept).containsEntry(PromptExecutionMetadata.PROMPT_PAST_RECORD_COUNTS, counts.toMetadata())
                .containsEntry(PromptExecutionMetadata.PROMPT_PAST_DENIED_DECISIONS, denied.toMetadata());
        assertThat(secondKept).containsEntry(PromptExecutionMetadata.PROMPT_PAST_RECORD_COUNTS, counts.toMetadata())
                .containsEntry(PromptExecutionMetadata.PROMPT_PAST_DENIED_DECISIONS, denied.toMetadata())
                .containsEntry("layer2SecondPass", true);
        assertThat(searchedAgain).doesNotContainKeys(PromptExecutionMetadata.PROMPT_PAST_RECORD_COUNTS,
                PromptExecutionMetadata.PROMPT_PAST_DENIED_DECISIONS);
    }

    private static Map<String, String> secondPass(String firstPassState) {
        return Map.of("layer2FirstPassUserPrompt", first, "layer2FirstPassVerdict", "ESCALATE",
                "layer2FirstPassPastRecordsState", firstPassState);
    }

    private static Map<String, Object> kept(JsonNode item, Map<String, String> parameters) {
        return golden.render(item, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, properties, null, parameters)
                .executionMetadata().supplementalMetadata();
    }
}
