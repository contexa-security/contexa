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

import io.contexa.contexacore.std.llm.gate.ModelCallTimer;
import lombok.Builder;
import lombok.Data;
import lombok.experimental.Accessors;
import org.springframework.ai.chat.client.advisor.api.Advisor;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.tool.ToolCallback;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Data
@Builder
@Accessors(chain = true)
public class ExecutionContext {

    /** The calling layer's model call limit in milliseconds, which lowers the provider call limit. */
    public static final String CALL_TIMEOUT_MS = "callTimeoutMs";

    /** The JSON schema the provider enforces on the response when its options support structured output. */
    public static final String OUTPUT_SCHEMA = "outputSchema";

    /** Set when the output schema went out with the provider options. */
    public static final String OUTPUT_SCHEMA_APPLIED = "outputSchemaApplied";
    /** The determinism settings the call asked for that the provider's options do not carry. */
    public static final String DETERMINISM_NOT_APPLIED = "determinismNotApplied";
    /** The reasoning effort the provider options carried on the call. */
    public static final String PROVIDER_REASONING_EFFORT = "providerReasoningEffort";
    /** The context length (Ollama num_ctx) the call asked the model server for. */
    public static final String PROVIDER_CONTEXT_LENGTH = "providerContextLength";
    /** The input tokens the prompt was estimated at before the call. */
    public static final String ESTIMATED_PROMPT_TOKENS = "estimatedPromptTokens";
    /** Set when the model server read fewer input tokens than the call sent (it cut the prompt). */
    public static final String PROMPT_TRUNCATED_BY_PROVIDER = "promptTruncatedByProvider";

    /**
     * Whether the call judges the request of an agent acting for a person, so that a layer's agent model applies; set by
     * the platform and never a request.
     */
    public static final String DELEGATED_AGENT_REQUEST = "delegatedAgentRequest";

    /** The layer's Anthropic thinking setting ({@link AnthropicThinkingMode}), set by the platform and never a request. */
    public static final String ANTHROPIC_THINKING = "anthropicThinking";
    /** The layer's Anthropic effort setting ({@link AnthropicEffort}); Spring AI 1.1 cannot send it. */
    public static final String ANTHROPIC_EFFORT = "anthropicEffort";
    /** The layer's thinking budget, used with the BUDGET setting. */
    public static final String ANTHROPIC_THINKING_BUDGET_TOKENS = "anthropicThinkingBudgetTokens";
    /** The tokens the output limit adds for thinking without a budget. */
    public static final String ANTHROPIC_THINKING_ALLOWANCE_TOKENS = "anthropicThinkingAllowanceTokens";

    /** The layer's thinking setting the call ran with. */
    public static final String PROVIDER_THINKING_REQUESTED = "providerThinkingRequested";
    /** The layer's effort setting the call ran with. */
    public static final String PROVIDER_EFFORT_REQUESTED = "providerEffortRequested";
    /** The thinking the request carried: ABSENT, DISABLED or ENABLED. */
    public static final String PROVIDER_THINKING = "providerThinking";
    /** The thinking budget the request carried. */
    public static final String PROVIDER_THINKING_BUDGET_TOKENS = "providerThinkingBudgetTokens";
    /** Where the thinking came from: LAYER_SETTING, SPRING_AI_DEFAULT_OPTIONS or MODEL_DEFAULT. */
    public static final String PROVIDER_THINKING_SOURCE = "providerThinkingSource";
    /** Why the request carried other than the setting asked, in the order the reasons applied. */
    public static final String PROVIDER_THINKING_ADJUSTMENT = "providerThinkingAdjustment";
    /** The fields the provider refused for the model, left out of the request. */
    public static final String PROVIDER_REJECTED_FIELDS = "providerRejectedFields";
    /** The output limit (max_tokens) the request carried. */
    public static final String PROVIDER_MAX_TOKENS_SENT = "providerMaxTokensSent";

    private Prompt prompt;
    private String requestId;
    private String userId;
    private String sessionId;

    private String preferredModel;
    private SecurityTaskType securityTaskType;  
    private Integer tier;  
    private AnalysisLevel analysisLevel;  

    private Integer timeoutMs;

    @Builder.Default
    private List<ToolCallback> toolCallbacks = new ArrayList<>();
    
    @Builder.Default
    private List<Object> toolProviders = new ArrayList<>();
    
    @Builder.Default
    private List<Advisor> advisors = new ArrayList<>();

    private ChatOptions chatOptions;
    private Double temperature;
    private Double topP;  
    private Integer seed;
    private Integer maxTokens;

    @Builder.Default
    private Map<String, Object> metadata = new HashMap<>();

    private Boolean streamingMode;
    private Boolean toolExecutionEnabled;
    private Boolean advisorEnabled;

    /**
     * The model's tool calls go back to the caller instead of being run: the chat client's tool calling advisor is not
     * registered for the call. Spring AI 1 left that to an option on the prompt, which Spring AI 2 no longer has.
     */
    private Boolean toolCallsLeftToCaller;

    /**
     * The timer of the work the call belongs to (a layer's analysis); the wait at the model server's gate is left
     * out of its limits and bounded by its deadline. Taken from the calling thread when not set.
     */
    private transient ModelCallTimer modelCallTimer;

    public enum AnalysisLevel {
        QUICK(1),     
        NORMAL(2),    
        DEEP(3);      

        private final int defaultTier;

        AnalysisLevel(int defaultTier) {
            this.defaultTier = defaultTier;
        }

        public int getDefaultTier() {
            return defaultTier;
        }

        public String getDefaultModelName() {
            return switch (this) {
                case QUICK -> "tinyllama:latest";
                case NORMAL -> "llama3.1:8b";
                case DEEP -> "llama3.1:8b";
            };
        }

        public int getDefaultTimeoutMs() {
            return switch (this) {
                case QUICK -> 50;
                case NORMAL -> 300;
                case DEEP -> 5000;
            };
        }
    }

    public enum SecurityTaskType {
        
        THREAT_FILTERING,      
        QUICK_DETECTION,       

        CONTEXTUAL_ANALYSIS,   
        BEHAVIOR_ANALYSIS,     
        CORRELATION,           

        EXPERT_INVESTIGATION,  
        INCIDENT_RESPONSE,     
        FORENSIC_ANALYSIS,     

        SOAR_AUTOMATION,       
        APPROVAL_WORKFLOW;     

        public int getDefaultTier() {
            return switch (this) {
                case THREAT_FILTERING, QUICK_DETECTION -> 1;
                case CONTEXTUAL_ANALYSIS, BEHAVIOR_ANALYSIS, CORRELATION -> 2;
                case EXPERT_INVESTIGATION, INCIDENT_RESPONSE, FORENSIC_ANALYSIS,
                     SOAR_AUTOMATION, APPROVAL_WORKFLOW -> 3;
            };
        }
    }

    public static ExecutionContext from(Prompt prompt) {
        return ExecutionContext.builder()
                .prompt(prompt)
                .streamingMode(false)
                .toolExecutionEnabled(false)
                .advisorEnabled(true)
                .build();
    }

    public ExecutionContext addMetadata(String key, Object value) {
        this.metadata.put(key, value);
        return this;
    }

    public ExecutionContext addAdvisor(Advisor advisor) {
        this.advisors.add(advisor);
        return this;
    }

    public ExecutionContext addToolCallback(ToolCallback callback) {
        this.toolCallbacks.add(callback);
        this.toolExecutionEnabled = true;
        return this;
    }

    public static ExecutionContext forTier(int tier, Prompt prompt) {
        return ExecutionContext.builder()
                .prompt(prompt)
                .tier(tier)
                .streamingMode(false)
                .toolExecutionEnabled(false)
                .advisorEnabled(true)
                .build();
    }

    public Integer getEffectiveTier() {
        if (analysisLevel != null) {
            return analysisLevel.getDefaultTier();
        }
        if (securityTaskType != null) {
            return securityTaskType.getDefaultTier();
        }
        return tier;
    }
}
