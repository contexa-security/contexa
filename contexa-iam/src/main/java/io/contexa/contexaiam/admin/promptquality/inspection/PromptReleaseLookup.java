package io.contexa.contexaiam.admin.promptquality.inspection;

import java.util.List;
import java.util.Optional;

/** The prompt release registry as the bundle trace check reads it: one release by its identity. */
@FunctionalInterface
public interface PromptReleaseLookup {

    /**
     * A release of the registry.
     *
     * @param artifactHash      the hash of the content the version has now
     * @param earlierHashes     the hashes of the contents the version was published with before
     * @param approvalReference the reference of the release approval, null when the release has none
     * @param releaseStatus     the release state now; it says nothing of the state when a prompt was sealed
     */
    record PromptRelease(String promptVersion, String contractVersion, String artifactHash, List<String> earlierHashes,
                         String approvalReference, String releaseStatus) {

        public PromptRelease {
            earlierHashes = earlierHashes == null ? List.of() : List.copyOf(earlierHashes);
        }
    }

    Optional<PromptRelease> find(String registryScope, String promptKey, String templateKey, String promptVersion);
}
