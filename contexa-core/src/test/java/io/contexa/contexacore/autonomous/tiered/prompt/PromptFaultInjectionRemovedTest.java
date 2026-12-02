package io.contexa.contexacore.autonomous.tiered.prompt;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The renderer injects no fault. Even the fault metadata the retired verification bridge used to set (a fault
 * scenario with its capability) leaves the rendered prompt and its metadata as they are without it.
 */
class PromptFaultInjectionRemovedTest {

    private static final SecurityDecisionGoldenRender GOLDEN = SecurityDecisionGoldenRender.load();
    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();

    @Test
    void anAuthorizedFaultScenarioLeavesTheRenderedPromptAsItIs() {
        JsonNode goldenCase = GOLDEN.cases().get(0);
        for (String scenario : new String[]{"CCSR_RESOURCE_ACTION_NA", "ALL_12_RUNTIME_SLOT_FAULTS"}) {
            ObjectNode faulted = (ObjectNode) goldenCase.deepCopy();
            Map<String, Object> authorization = new HashMap<>();
            authorization.put("pqaPromptFaultEnabled", true);
            authorization.put("pqaPromptFaultScenario", scenario);
            authorization.put("pqaPromptFaultCapability", UUID.randomUUID().toString());
            ObjectNode facts = (ObjectNode) faulted.path("requestFacts");
            authorization.forEach((key, value) -> facts.set(key, JSON.valueToTree(value)));

            SecurityDecisionGoldenRender.RenderedCase plain =
                    GOLDEN.render(goldenCase, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT);
            SecurityDecisionGoldenRender.RenderedCase withScenario =
                    GOLDEN.render(faulted, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT);

            assertThat(withScenario.userText()).as(scenario).isEqualTo(plain.userText());
            assertThat(withScenario.executionMetadata().toMetadataMap()).as(scenario)
                    .doesNotContainKeys("pqaPromptFaultApplied", "pqaPromptFaultScenario", "pqaPromptFaultTarget");
        }
    }
}
