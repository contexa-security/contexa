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
package io.contexa.contexaiam.domain.entity.policy;

import com.fasterxml.jackson.annotation.JsonManagedReference;
import jakarta.persistence.*;
import lombok.*;

import java.io.Serializable;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Set;

@Entity
@Getter @Setter @Builder
@NoArgsConstructor @AllArgsConstructor
@Table(name = "CTXA_POLICY")
public class Policy implements Serializable {

    /** How the name of the automatic policy of a role begins; the name of the role follows. */
    public static final String AUTOMATIC_NAME_PREFIX = "AUTO_POLICY_FOR_";
    /** The longest description of the conditions the column keeps. */
    public static final int FRIENDLY_DESCRIPTION_MAX = 2048;

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(unique = true, nullable = false)
    private String name;

    private String description;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Effect effect;

    @Column(nullable = false)
    private int priority;

    @OneToMany(mappedBy = "policy", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    @JsonManagedReference("policy-targets")
    @Builder.Default
    private Set<PolicyTarget> targets = new HashSet<>();

    @OneToMany(mappedBy = "policy", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.LAZY)
    @JsonManagedReference("policy-rules")
    @Builder.Default
    private Set<PolicyRule> rules = new HashSet<>();

    @Column(length = FRIENDLY_DESCRIPTION_MAX)
    private String friendlyDescription;

    @Enumerated(EnumType.STRING)
    @Column(name = "source", length = 50)
    @Builder.Default
    private PolicySource source = PolicySource.MANUAL;

    @Enumerated(EnumType.STRING)
    @Column(name = "approval_status", length = 50)
    @Builder.Default
    private ApprovalStatus approvalStatus = ApprovalStatus.PENDING;

    @Column(name = "approved_by", length = 255)
    private String approvedBy;

    @Column(name = "approved_at")
    private LocalDateTime approvedAt;

    @Column(name = "confidence_score")
    private Double confidenceScore;

    @Column(name = "ai_model", length = 255)
    private String aiModel;

    @Column(name = "reasoning", length = 4096)
    private String reasoning;

    /** The request in words the policy was made from; null for a policy put together by hand. */
    @Column(name = "source_request", columnDefinition = "text")
    private String sourceRequest;

    @Column(name = "created_at", nullable = false, updatable = false)
    @Builder.Default
    private LocalDateTime createdAt = LocalDateTime.now();

    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    @Column(name = "is_active", nullable = false)
    @Builder.Default
    private Boolean isActive = false;

    public boolean getIsActive() {
        return this.isActive != null && this.isActive;
    }

    public void setIsActive(Boolean isActive) {
        this.isActive = isActive != null ? isActive : true;
    }

    public enum Effect { ALLOW, DENY }

    public enum PolicySource {
        
        MANUAL,

        AI_GENERATED,

        AI_EVOLVED,

        IMPORTED
    }

    public enum ApprovalStatus {
        
        PENDING,

        APPROVED,

        REJECTED,

        NOT_REQUIRED
    }

    public void addTarget(PolicyTarget target) {
        this.targets.add(target);
        target.setPolicy(this);
    }

    public void addRule(PolicyRule rule) {
        this.rules.add(rule);
        rule.setPolicy(this);
    }

    /**
     * Whether this is the automatic policy of a role, which says who comes in through that role. It is one alternative
     * among those of the other roles, not a rule that shuts out everybody else.
     */
    public boolean grantsByRole() {
        return effect != Effect.DENY && name != null && name.startsWith(AUTOMATIC_NAME_PREFIX);
    }

    public boolean isAIGenerated() {
        return source == PolicySource.AI_GENERATED || source == PolicySource.AI_EVOLVED;
    }

    public boolean requiresApproval() {
        return approvalStatus == ApprovalStatus.PENDING;
    }

    public void approve(String approver) {
        this.approvalStatus = ApprovalStatus.APPROVED;
        this.approvedBy = approver;
        this.approvedAt = LocalDateTime.now();
        this.setIsActive(true);
        this.updatedAt = LocalDateTime.now();
    }

    public void reject(String rejector) {
        this.approvalStatus = ApprovalStatus.REJECTED;
        this.approvedBy = rejector;
        this.approvedAt = LocalDateTime.now();
        this.setIsActive(false);
        this.updatedAt = LocalDateTime.now();
    }

    public void activate() {
        if (approvalStatus == ApprovalStatus.APPROVED) {
            this.setIsActive(true);
            this.updatedAt = LocalDateTime.now();
        }
    }

    public void deactivate() {
        this.setIsActive(false);
        this.updatedAt = LocalDateTime.now();
    }

    @PrePersist
    protected void onCreate() {
        if (this.createdAt == null) {
            this.createdAt = LocalDateTime.now();
        }

        applyDefaults();
    }

    private void applyDefaults() {
        if (this.source == null) {
            this.source = PolicySource.MANUAL;
        }

        if (this.approvalStatus == null) {
            this.approvalStatus = ApprovalStatus.PENDING;
        }

        if (this.isActive == null) {
            this.isActive = false;
        }
    }

    @PreUpdate
    protected void onUpdate() {
        applyDefaults();
        this.updatedAt = LocalDateTime.now();
    }
}
