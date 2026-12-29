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
package io.contexa.contexacore.autonomous.processor;

import com.fasterxml.jackson.annotation.JsonIgnore;
import io.contexa.contexacore.autonomous.tiered.prompt.PromptFactLines;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionCitationCheck;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.ToString;

import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ProcessingResult {

    private boolean success;

    private Double riskScore;

    private double currentRiskLevel;

    private Double llmAuditRiskScore;

    private ProcessingPath processingPath;

    /**
     * Final action applied by the runtime after autonomy constraints.
     */
    private String action;

    /**
     * Primary semantic action proposed by the LLM.
     */
    private String proposedAction;

    /**
     * Effective confidence after autonomy constraints.
     */
    private Double confidence;

    /**
     * Raw confidence proposed by the LLM.
     */
    private Double llmAuditConfidence;
    private Boolean llmDecisionPresent;
    private Boolean technicalFallbackApplied;
    private String technicalFallbackCategory;
    private String technicalFallbackReason;
    private String technicalFallbackAction;
    private Boolean responseActionFallbackApplied;
    private String responseActionFallbackCategory;
    private String responseActionFallbackReason;
    private String responseActionFallbackAction;

    private String reasoning;

    private String llmReasoning;

    /** The reason codes of the output contract v3 with the fact IDs they cite; empty for a v19 decision. */
    private List<SecurityDecisionOutputContract.Citation> reasonCodes;
    /** The explanations a v21 model weighed (id, name, assessment, the fact ids for and against); none before v21. */
    private List<Map<String, Object>> hypotheses;
    /** What the response check found of the reason codes of the answer; null without a model answer. */
    private SecurityDecisionCitationCheck citationCheck;
    /**
     * The numbered facts of the prompt the reason codes were given on, which name what a cited ID meant; null when no
     * prompt was drawn. They hold request values, so the result is neither written nor printed with them.
     */
    @JsonIgnore
    @ToString.Exclude
    private PromptFactLines promptFacts;

    @Builder.Default
    private Map<String, Object> analysisData = new HashMap<>();

    private List<String> threatIndicators;

    private long processingTimeMs;

    private LocalDateTime processedAt;

    private int aiAnalysisLevel;

    private List<String> recommendedActions;

    private ProcessingStatus status;

    private String errorMessage;

    private String message;

    private Boolean autonomyConstraintApplied;

    private List<String> autonomyConstraintReasons;

    private String autonomyConstraintSummary;

    private String autonomyConstraintPolicy;

    private String autonomyConstraintSource;

    private String autonomyConstraintVersion;

    private Map<String, String> fieldProvenance;

    public enum ProcessingPath {
        COLD_PATH("Cold Path - AI Analysis"),
        BYPASS("Bypass - No Processing");

        private final String description;

        ProcessingPath(String description) {
            this.description = description;
        }

        public String getDescription() {
            return description;
        }
    }

    public enum ProcessingStatus {
        SUCCESS("Processing completed successfully"),
        PARTIAL_SUCCESS("Processing partially completed"),
        FAILED("Processing failed"),
        TIMEOUT("Processing timeout"),
        SKIPPED("Processing skipped");

        private final String description;

        ProcessingStatus(String description) {
            this.description = description;
        }

        public String getDescription() {
            return description;
        }
    }

    public static ProcessingResult success(ProcessingPath path, Double riskScore) {
        return ProcessingResult.builder()
                .processingPath(path)
                .llmAuditRiskScore(riskScore)
                .riskScore(null)
                .success(true)
                .status(ProcessingStatus.SUCCESS)
                .processedAt(LocalDateTime.now())
                .build();
    }

    public static ProcessingResult failure(ProcessingPath path, String error) {
        return ProcessingResult.builder()
                .processingPath(path)
                .success(false)
                .status(ProcessingStatus.FAILED)
                .errorMessage(error)
                .processedAt(LocalDateTime.now())
                .build();
    }

    public void addAnalysisData(String key, Object value) {
        if (this.analysisData == null) {
            this.analysisData = new HashMap<>();
        }
        this.analysisData.put(key, value);
    }

    public void setProcessingComplete(long startTimeMs) {
        this.processingTimeMs = System.currentTimeMillis() - startTimeMs;
        this.processedAt = LocalDateTime.now();
    }

    public Double resolveAuditRiskScore() {
        return llmAuditRiskScore;
    }

    public Double resolveAuditConfidence() {
        return llmAuditConfidence;
    }
}
