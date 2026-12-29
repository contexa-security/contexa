package io.contexa.contexacore.domain.entity.prompt;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EntityListeners;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.LastModifiedDate;
import io.contexa.contexacommon.entity.ContexaAuditingEntityListener;

import java.time.LocalDateTime;

@Entity
@Table(name = "ctxa_prompt_governance_registry", indexes = {
        @Index(name = "ctxa_idx_prompt_governance_registry_identity", columnList = "registry_scope,prompt_key,prompt_version", unique = true),
        @Index(name = "ctxa_idx_prompt_governance_registry_current", columnList = "registry_scope,prompt_key,updated_at"),
        @Index(name = "ctxa_idx_prompt_governance_registry_release", columnList = "registry_scope,release_status,updated_at")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
@EntityListeners(ContexaAuditingEntityListener.class)
public class PromptGovernanceRegistryRecord {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "registry_scope", nullable = false, length = 128)
    private String registryScope;

    @Column(name = "prompt_key", nullable = false, length = 128)
    private String promptKey;

    @Column(name = "template_key", nullable = false, length = 128)
    private String templateKey;

    @Column(name = "prompt_version", nullable = false, length = 128)
    private String promptVersion;

    @Column(name = "contract_version", nullable = false, length = 128)
    private String contractVersion;

    @Column(name = "prompt_artifact_hash_sha256", nullable = false, length = 64)
    private String promptArtifactHashSha256;

    /**
     * The artifact hashes this version had before the one in effect, comma separated: a prompt sealed under one of them
     * names a content the version was published with.
     */
    @Column(name = "earlier_artifact_hashes", columnDefinition = "text")
    private String earlierArtifactHashes;

    @Column(name = "release_status", nullable = false, length = 64)
    private String releaseStatus;

    @Column(name = "owner_name", nullable = false, length = 128)
    private String owner;

    @Column(name = "release_approval_reference", length = 256)
    private String releaseApprovalReference;

    @Column(name = "evaluation_baseline_reference", length = 256)
    private String evaluationBaselineReference;

    @Column(name = "rollback_prompt_version", length = 128)
    private String rollbackPromptVersion;

    @Column(name = "change_summary", length = 2000)
    private String changeSummary;

    @Column(name = "template_class_name", nullable = false, length = 512)
    private String templateClassName;

    @Column(name = "registration_source", nullable = false, length = 128)
    private String registrationSource;

    @Column(name = "supported_model_profiles_json", length = 8000)
    private String supportedModelProfilesJson;

    /**
     * The share of a scope's requests a CANARY release runs for, by the hash of the requester; null is
     * the whole scope.
     */
    @Column(name = "canary_percent")
    private Integer canaryPercent;

    /** The tenants a CANARY release runs for, comma separated; none is every tenant. */
    @Column(name = "canary_tenants", length = 2000)
    private String canaryTenants;

    /**
     * The starts of the resource addresses, or the resource ids, a CANARY release runs for, comma
     * separated; none is every resource.
     */
    @Column(name = "canary_resource_families", length = 2000)
    private String canaryResourceFamilies;

    @CreatedDate
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @LastModifiedDate
    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    void prePersist() {
        LocalDateTime now = LocalDateTime.now();
        if (createdAt == null) {
            createdAt = now;
        }
        if (updatedAt == null) {
            updatedAt = now;
        }
    }

    @PreUpdate
    void preUpdate() {
        if (updatedAt == null) {
            updatedAt = LocalDateTime.now();
        }
    }
}
