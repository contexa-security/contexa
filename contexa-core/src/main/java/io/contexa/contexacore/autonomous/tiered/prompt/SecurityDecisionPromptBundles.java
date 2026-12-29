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

import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptor;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * The security decision bundle this build runs: one, the product prompt of its release. What a decision's
 * prompt says and does beyond it is the version the decision runs (its parts and their effects), not another bundle:
 * the earlier bundles v19, v20 and v21 and the measured v1.0 variants are gone, and their functions are parts of the
 * product prompt document a version includes.
 */
public final class SecurityDecisionPromptBundles {

    /** The bundle: its descriptor, whose prompt version names its manifest. */
    public record Bundle(PromptGovernanceDescriptor descriptor) {

        public Bundle {
            Objects.requireNonNull(descriptor, "descriptor");
        }

        public String version() {
            return descriptor.promptVersion();
        }
    }

    /** v1.0, the product prompt and the build default. */
    public static final Bundle V1 = new Bundle(
            SecurityDecisionStandardPromptTemplate.SECURITY_DECISION_PROMPT_GOVERNANCE);

    /** The build's default bundle: the one every request runs. */
    public static final Bundle DEFAULT = V1;

    public static final List<Bundle> ALL = List.of(V1);

    /**
     * The artifact hashes earlier product releases published a bundle version with. A release may change the content of
     * the version it carries, and the registry keeps what it replaces from then on; these are the ones a registry
     * replaced before it kept them.
     */
    private static final Map<String, List<String>> PUBLISHED_ARTIFACT_HASHES = Map.of(V1.version(), List.of(
            // 0.2.0 and 0.2.1
            "8d58989d8480afa4a9e6e347dae5ef8ee39cd7fad2f28d1cc49b4be10d173af0",
            // 0.3.0
            "8391f298bb2c624ae656ebf6074891cf3ec6b36fee5e90e3bc80c4c176cb2da0",
            // 0.4.0
            "ad247f7e8abcde5b4eb93bfaa43203dd64ee95e293f25c5e24ce57004a225f29"));

    private SecurityDecisionPromptBundles() {
    }

    /** The artifact hashes earlier product releases published the bundle version with; none for another version. */
    public static List<String> publishedArtifactHashes(String bundleVersion) {
        return bundleVersion == null ? List.of() : PUBLISHED_ARTIFACT_HASHES.getOrDefault(bundleVersion.trim(), List.of());
    }

    /** The bundle of the given version, when this build runs it. */
    public static Optional<Bundle> find(String bundleVersion) {
        if (bundleVersion == null) {
            return Optional.empty();
        }
        String version = bundleVersion.trim();
        return ALL.stream().filter(bundle -> bundle.version().equals(version)).findFirst();
    }
}
