package io.contexa.contexacore.std.components.prompt.governance;


import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceRegistryRecord;
import io.contexa.contexacore.repository.prompt.PromptGovernanceRegistryRepository;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptBundles;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptor;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleState;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.util.StringUtils;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

@Transactional(transactionManager = "contexaTransactionManager")
public class PromptGovernanceRegistryService {

    public static final String PLATFORM_GLOBAL_SCOPE = "PLATFORM_GLOBAL";
    private static final int DEFAULT_LIMIT = 16;
    private static final int MAX_LIMIT = 40;
    /**
     * The bundles the build runs, registered at start: a new row takes its
     * descriptor's status as the first value, so a bundle shipped as a draft is registered as AVAILABLE.
     */
    private static final List<PromptGovernanceDescriptor> PLATFORM_STANDARD_DESCRIPTORS =
            SecurityDecisionPromptBundles.ALL.stream().map(SecurityDecisionPromptBundles.Bundle::descriptor).toList();

    private final PromptGovernanceRegistryRepository repository;
    private final ObjectMapper objectMapper = ContexaJsonMappers.mapperWithModules();

    public PromptGovernanceRegistryService(PromptGovernanceRegistryRepository repository) {
        this.repository = repository;
    }

    public PromptRegistrationReceipt registerPromptArtifact(
            String registryScope,
            PromptGovernanceDescriptor descriptor,
            String registrationSource) {
        String safeRegistryScope = normalizeRegistryScope(registryScope);
        String safeRegistrationSource = StringUtils.hasText(registrationSource)
                ? registrationSource.trim()
                : "UNSPECIFIED";
        PromptGovernanceRegistryRecord record = repository
                .findFirstByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(
                        safeRegistryScope,
                        descriptor.promptKey(),
                        descriptor.promptVersion())
                .orElseGet(PromptGovernanceRegistryRecord::new);
        boolean created = record.getId() == null;
        boolean contentChanged = applyContentFields(record, descriptor);
        if (created) {
            // The declaration is only the first value of the operational fields; after that they belong to the
            // release workflow and a code sync must not overwrite them.
            record.setRegistryScope(safeRegistryScope);
            record.setPromptKey(descriptor.promptKey());
            record.setPromptVersion(descriptor.promptVersion());
            // A declared production release does not take the default selection from an active release of
            // a bundle this build runs; beside one it enters AVAILABLE (the release gate activates bundles).
            record.setReleaseStatus(firstReleaseStatus(safeRegistryScope, descriptor).name());
            record.setReleaseApprovalReference(descriptor.releaseApprovalReference());
            record.setEvaluationBaselineReference(descriptor.evaluationBaselineReference());
            record.setRollbackPromptVersion(descriptor.rollbackPromptVersion());
            record.setRegistrationSource(safeRegistrationSource);
        }
        if (!created && !contentChanged) {
            return receipt(safeRegistryScope, record, false);
        }
        applyTimestamps(record, created);
        PromptGovernanceRegistryRecord saved = repository.save(record);
        return receipt(safeRegistryScope, saved, created);
    }

    /**
     * The first release status of a new row, the declaration. A declared production release enters AVAILABLE
     * when the scope already has an active release of the prompt that this build runs: the release gate activated it
     * (and deprecated the one it replaced), and a code sync must not take the default selection from it. An
     * active release of a bundle this build no longer runs (an earlier version of the build default) does not hold a
     * new build default back, so the registry keeps selecting a bundle the build can run. Existing rows keep their
     * state.
     */
    private PromptBundleState firstReleaseStatus(String registryScope, PromptGovernanceDescriptor descriptor) {
        PromptBundleState declared = PromptBundleState.fromReleaseStatus(descriptor.releaseStatus());
        if (declared != PromptBundleState.ACTIVE) {
            return declared;
        }
        Set<String> runnable = PLATFORM_STANDARD_DESCRIPTORS.stream()
                .filter(standard -> standard.promptKey().equals(descriptor.promptKey()))
                .map(PromptGovernanceDescriptor::promptVersion)
                .collect(Collectors.toSet());
        boolean runnableActive = repository.findByRegistryScopeAndPromptKeyOrderByUpdatedAtDesc(registryScope,
                        descriptor.promptKey()).stream()
                .filter(other -> !descriptor.promptVersion().equals(other.getPromptVersion()))
                .anyMatch(other -> runnable.contains(other.getPromptVersion())
                        && PromptBundleState.is(other.getReleaseStatus(), PromptBundleState.ACTIVE));
        return runnableActive ? PromptBundleState.AVAILABLE : declared;
    }

    private PromptRegistrationReceipt receipt(String registryScope, PromptGovernanceRegistryRecord record, boolean created) {
        return new PromptRegistrationReceipt(
                registryScope,
                record.getPromptKey(),
                record.getPromptVersion(),
                record.getReleaseStatus(),
                created,
                LocalDateTime.now());
    }

    /** Writes the fields that the code owns and returns whether any of them changed. */
    private boolean applyContentFields(PromptGovernanceRegistryRecord record, PromptGovernanceDescriptor descriptor) {
        String modelProfilesJson = writeJsonList(descriptor.supportedModelProfiles());
        String artifactHash = computeArtifactHash(descriptor);
        String earlierHashes = earlierArtifactHashes(record, descriptor, artifactHash);
        boolean changed = !Objects.equals(record.getTemplateKey(), descriptor.templateKey())
                || !Objects.equals(record.getContractVersion(), descriptor.contractVersion())
                || !Objects.equals(record.getPromptArtifactHashSha256(), artifactHash)
                || !Objects.equals(record.getEarlierArtifactHashes(), earlierHashes)
                || !Objects.equals(record.getOwner(), descriptor.owner())
                || !Objects.equals(record.getChangeSummary(), descriptor.changeSummary())
                || !Objects.equals(record.getTemplateClassName(), descriptor.templateClassName())
                || !Objects.equals(record.getSupportedModelProfilesJson(), modelProfilesJson);
        record.setTemplateKey(descriptor.templateKey());
        record.setContractVersion(descriptor.contractVersion());
        record.setPromptArtifactHashSha256(artifactHash);
        record.setEarlierArtifactHashes(earlierHashes);
        record.setOwner(descriptor.owner());
        record.setChangeSummary(descriptor.changeSummary());
        record.setTemplateClassName(descriptor.templateClassName());
        record.setSupportedModelProfilesJson(modelProfilesJson);
        return changed;
    }

    /**
     * The hashes the version had before the one in effect: those the row keeps, the one this sync replaces, and those
     * earlier product releases published the version with. The prompts sealed under them stay traceable to the version
     * after its content changes. Null when there is none.
     */
    private static String earlierArtifactHashes(PromptGovernanceRegistryRecord record,
                                                PromptGovernanceDescriptor descriptor, String artifactHash) {
        Set<String> hashes = new LinkedHashSet<>(
                SecurityDecisionPromptBundles.publishedArtifactHashes(descriptor.promptVersion()));
        if (StringUtils.hasText(record.getEarlierArtifactHashes())) {
            hashes.addAll(Arrays.asList(StringUtils.tokenizeToStringArray(record.getEarlierArtifactHashes(), ",")));
        }
        if (StringUtils.hasText(record.getPromptArtifactHashSha256())) {
            hashes.add(record.getPromptArtifactHashSha256().trim());
        }
        hashes.remove(artifactHash);
        return hashes.isEmpty() ? null : String.join(",", hashes);
    }

    public void syncPlatformRegistry() {
        for (PromptGovernanceDescriptor descriptor : PLATFORM_STANDARD_DESCRIPTORS) {
            registerPromptArtifact(PLATFORM_GLOBAL_SCOPE, descriptor, "STANDARD_TEMPLATE_BOOTSTRAP");
        }
    }

    public static List<PromptGovernanceDescriptor> platformStandardDescriptors() {
        return PLATFORM_STANDARD_DESCRIPTORS;
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public PromptGovernanceView.PromptGovernanceRegistrySnapshot getPlatformSnapshot(Integer limit) {
        return getSnapshot(PLATFORM_GLOBAL_SCOPE, limit);
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public PromptGovernanceView.PromptGovernanceRegistrySnapshot getSnapshot(String registryScope, Integer limit) {
        int safeLimit = PaginationHelper.safeLimit(limit, DEFAULT_LIMIT, MAX_LIMIT);
        List<PromptGovernanceRegistryRecord> records = currentRecords(
                repository.findByRegistryScopeOrderByUpdatedAtDesc(normalizeRegistryScope(registryScope)));
        long productionCount = records.stream().filter(record -> PromptBundleState.is(record.getReleaseStatus(), PromptBundleState.ACTIVE)).count();
        long approvalLinkedCount = records.stream().filter(this::hasReleaseApprovalReference).count();
        long evalLinkedCount = records.stream().filter(this::hasEvalReference).count();
        long rollbackReadyCount = records.stream().filter(this::hasRollbackReference).count();
        long modelCompatibleCount = records.stream().filter(this::hasModelProfiles).count();
        List<PromptGovernanceView.PromptGovernanceRegistryItem> prompts = records.stream()
                .sorted(Comparator
                        .comparing((PromptGovernanceRegistryRecord record) -> PromptBundleState.is(record.getReleaseStatus(), PromptBundleState.ACTIVE))
                        .reversed()
                        .thenComparing(PromptGovernanceRegistryRecord::getUpdatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
                .limit(safeLimit)
                .map(this::toItem)
                .toList();
        return new PromptGovernanceView.PromptGovernanceRegistrySnapshot(
                normalizeRegistryScope(registryScope),
                records.size(),
                productionCount,
                approvalLinkedCount,
                evalLinkedCount,
                rollbackReadyCount,
                modelCompatibleCount,
                determineRegistryState(records, productionCount),
                prompts,
                LocalDateTime.now());
    }

    private PromptGovernanceView.PromptGovernanceRegistryItem toItem(PromptGovernanceRegistryRecord record) {
        List<String> modelProfiles = readJsonList(record.getSupportedModelProfilesJson());
        boolean releaseApproved = hasReleaseApprovalReference(record);
        boolean evalLinked = hasEvalReference(record);
        boolean rollbackReady = hasRollbackReference(record);
        boolean modelProfilesDeclared = !modelProfiles.isEmpty();
        List<String> governanceFacts = List.of(
                String.format(Locale.ROOT, "releaseStatus=%s", safeValue(record.getReleaseStatus(), "UNKNOWN")),
                String.format(Locale.ROOT, "releaseApprovalLinked=%s", releaseApproved),
                String.format(Locale.ROOT, "evalLinked=%s", evalLinked),
                String.format(Locale.ROOT, "rollbackReady=%s", rollbackReady),
                String.format(Locale.ROOT, "modelProfilesDeclared=%s", modelProfilesDeclared),
                String.format(Locale.ROOT, "registrationSource=%s", safeValue(record.getRegistrationSource(), "UNSPECIFIED"))
        );
        String summary = String.format(
                Locale.ROOT,
                "Prompt %s version %s is %s with evalLinked=%s, releaseApproved=%s, rollbackReady=%s, modelProfilesDeclared=%s.",
                safeValue(record.getPromptKey(), "unknown"),
                safeValue(record.getPromptVersion(), "unknown"),
                safeValue(record.getReleaseStatus(), "UNKNOWN"),
                evalLinked,
                releaseApproved,
                rollbackReady,
                modelProfilesDeclared);
        return new PromptGovernanceView.PromptGovernanceRegistryItem(
                record.getPromptKey(),
                record.getTemplateKey(),
                record.getPromptVersion(),
                record.getContractVersion(),
                record.getPromptArtifactHashSha256(),
                record.getReleaseStatus(),
                record.getOwner(),
                record.getReleaseApprovalReference(),
                record.getEvaluationBaselineReference(),
                record.getRollbackPromptVersion(),
                releaseApproved,
                evalLinked,
                rollbackReady,
                modelProfilesDeclared,
                modelProfiles,
                record.getTemplateClassName(),
                record.getRegistrationSource(),
                record.getUpdatedAt(),
                governanceFacts,
                summary);
    }

    private String determineRegistryState(List<PromptGovernanceRegistryRecord> records, long productionCount) {
        if (records.isEmpty()) {
            return "EMPTY";
        }
        boolean governanceGap = records.stream()
                .filter(record -> PromptBundleState.is(record.getReleaseStatus(), PromptBundleState.ACTIVE))
                .anyMatch(record -> !hasReleaseApprovalReference(record)
                        || !hasEvalReference(record)
                        || !hasRollbackReference(record)
                        || !hasModelProfiles(record));
        if (governanceGap) {
            return "PRODUCTION_GOVERNANCE_GAP";
        }
        boolean canaryActive = records.stream().anyMatch(record -> PromptBundleState.is(record.getReleaseStatus(), PromptBundleState.CANARY));
        if (canaryActive) {
            return "CANARY_ACTIVE";
        }
        if (productionCount > 0) {
            return "CONTROLLED_PRODUCTION";
        }
        return "REGISTERED_ONLY";
    }

    private List<PromptGovernanceRegistryRecord> currentRecords(List<PromptGovernanceRegistryRecord> records) {
        Map<String, PromptGovernanceRegistryRecord> latestByPrompt = new LinkedHashMap<>();
        records.stream()
                .sorted(Comparator
                        .comparing(PromptGovernanceRegistryRecord::getUpdatedAt, Comparator.nullsLast(Comparator.reverseOrder()))
                        .thenComparing(PromptGovernanceRegistryRecord::getCreatedAt, Comparator.nullsLast(Comparator.reverseOrder())))
                .forEach(record -> latestByPrompt.putIfAbsent(currentRecordKey(record), record));
        return new ArrayList<>(latestByPrompt.values());
    }

    private String currentRecordKey(PromptGovernanceRegistryRecord record) {
        return safeValue(record.getPromptKey(), "UNKNOWN");
    }

    private boolean hasReleaseApprovalReference(PromptGovernanceRegistryRecord record) {
        return StringUtils.hasText(record.getReleaseApprovalReference());
    }

    private boolean hasEvalReference(PromptGovernanceRegistryRecord record) {
        return StringUtils.hasText(record.getEvaluationBaselineReference());
    }

    private boolean hasRollbackReference(PromptGovernanceRegistryRecord record) {
        return StringUtils.hasText(record.getRollbackPromptVersion());
    }

    private boolean hasModelProfiles(PromptGovernanceRegistryRecord record) {
        return !readJsonList(record.getSupportedModelProfilesJson()).isEmpty();
    }

    private String normalizeRegistryScope(String registryScope) {
        return StringUtils.hasText(registryScope) ? registryScope.trim() : PLATFORM_GLOBAL_SCOPE;
    }

    private String writeJsonList(List<String> values) {
        try {
            return objectMapper.writeValueAsString(values == null ? List.of() : values);
        }
        catch (JacksonException ex) {
            throw new IllegalStateException("Failed to serialize prompt governance model profiles", ex);
        }
    }

    private List<String> readJsonList(String json) {
        if (!StringUtils.hasText(json)) {
            return List.of();
        }
        try {
            return objectMapper.readValue(json, objectMapper.getTypeFactory().constructCollectionType(List.class, String.class));
        }
        catch (JacksonException ex) {
            return List.of();
        }
    }

    private String computeArtifactHash(PromptGovernanceDescriptor descriptor) {
        return descriptor.artifactHashSha256();
    }

    private String safeValue(String value, String fallback) {
        return StringUtils.hasText(value) ? value.trim() : fallback;
    }

    private void applyTimestamps(PromptGovernanceRegistryRecord record, boolean created) {
        LocalDateTime now = LocalDateTime.now();
        if (created && record.getCreatedAt() == null) {
            record.setCreatedAt(now);
        }
        if (record.getUpdatedAt() == null || !created) {
            record.setUpdatedAt(now);
        }
    }

    public record PromptRegistrationReceipt(
            String registryScope,
            String promptKey,
            String promptVersion,
            String releaseStatus,
            boolean created,
            LocalDateTime acceptedAt) {
    }
}
