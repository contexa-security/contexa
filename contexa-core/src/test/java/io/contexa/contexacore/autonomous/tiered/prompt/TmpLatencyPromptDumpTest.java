package io.contexa.contexacore.autonomous.tiered.prompt;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Temporary: dumps the rendered layer 1 prompts of the golden cases for a local latency measurement. */
class TmpLatencyPromptDumpTest {

    @Test
    void dump() throws Exception {
        String target = System.getProperty("latencyDumpFile",
                "C:/Users/0221200/AppData/Local/Temp/claude/s/196745367775/scratchpad/latency-prompts.json");
        SecurityDecisionGoldenRender golden = SecurityDecisionGoldenRender.load();
        List<Map<String, Object>> prompts = new ArrayList<>();
        for (JsonNode goldenCase : golden.cases()) {
            SecurityDecisionGoldenRender.RenderedCase rendered =
                    golden.render(goldenCase, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT);
            Map<String, Object> prompt = new LinkedHashMap<>();
            prompt.put("caseKey", rendered.caseKey());
            prompt.put("systemText", rendered.systemText());
            prompt.put("userText", rendered.userText());
            prompts.add(prompt);
        }
        Map<String, Object> dump = new LinkedHashMap<>();
        dump.put("schema", SecurityDecisionOutputContractV5.providerSchema());
        dump.put("prompts", prompts);
        ObjectMapper mapper = ContexaJsonMappers.builderWithModules().build();
        mapper.writeValue(new File(target), dump);
    }
}
