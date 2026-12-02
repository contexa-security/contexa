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
package io.contexa.contexacore.std.components.prompt.bundle;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptor;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PromptBundleCatalogTest {

    @Test
    @DisplayName("Bundle hash covers every element in the fixed order")
    void bundleHashCoversEveryElementInTheFixedOrder() {
        List<PromptBundleElement> elements = elements("content");
        List<PromptBundleElement> changed = new ArrayList<>(elements);
        changed.set(6, PromptBundleHashes.present("B7", "other content", "values"));

        assertThat(PromptBundleHashes.bundleHash(elements)).matches("[0-9a-f]{64}");
        assertThat(PromptBundleHashes.bundleHash(changed)).isNotEqualTo(PromptBundleHashes.bundleHash(elements));
        assertThat(PromptBundleHashes.bundleHash(reversed(elements))).isEqualTo(PromptBundleHashes.bundleHash(elements));
    }

    @Test
    @DisplayName("Line endings do not change a content hash")
    void lineEndingsDoNotChangeAContentHash() {
        assertThat(PromptBundleHashes.present("B1", "a\r\nb\r\n", "text").hash())
                .isEqualTo(PromptBundleHashes.present("B1", "a\nb\n", "text").hash());
    }

    @Test
    @DisplayName("An element state is part of the identity")
    void anElementStateIsPartOfTheIdentity() {
        assertThat(PromptBundleHashes.marker("B2", PromptBundleElementState.ABSENT, "none").hash())
                .isNotEqualTo(PromptBundleHashes.marker("B2", PromptBundleElementState.UNVERSIONED, "none").hash());
        assertThatThrownBy(() -> PromptBundleHashes.marker("B2", PromptBundleElementState.PRESENT, "none"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("A missing or repeated element is rejected")
    void aMissingOrRepeatedElementIsRejected() {
        List<PromptBundleElement> missing = new ArrayList<>(elements("content"));
        missing.remove(10);
        List<PromptBundleElement> repeated = new ArrayList<>(elements("content"));
        repeated.set(10, PromptBundleHashes.present("B10", "again", "values"));

        assertThatThrownBy(() -> PromptBundleHashes.bundleHash(missing)).hasMessageContaining("B11 is missing");
        assertThatThrownBy(() -> PromptBundleHashes.bundleHash(repeated)).hasMessageContaining("B10 is listed twice");
    }

    @Test
    @DisplayName("A manifest whose hash does not match its elements is rejected")
    void aManifestWhoseHashDoesNotMatchItsElementsIsRejected() {
        assertThatThrownBy(() -> manifest("cortex.test", "2026.10.10-v1", elements("content"), "0".repeat(64)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("elements hash to");
    }

    @Test
    @DisplayName("The same name with two hashes fails and the newest name is chosen by date and number")
    void theSameNameWithTwoHashesFailsAndTheNewestNameIsChosenByDateAndNumber() {
        PromptBundleManifest first = manifest("cortex.test", "2026.10.10-v1", elements("one"), null);
        PromptBundleManifest second = manifest("cortex.test", "2026.10.10-v1", elements("two"), null);
        assertThatThrownBy(() -> new PromptBundleCatalog(List.of(first, second)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("two different hashes");

        PromptBundleCatalog catalog = new PromptBundleCatalog(List.of(
                manifest("cortex.test", "2026.10.10-v9", elements("a"), null),
                manifest("cortex.test", "2026.10.10-v10", elements("b"), null),
                manifest("cortex.test", "2026.10.10-v10.2", elements("c"), null),
                manifest("cortex.test", "2026.09.30-v20", elements("d"), null)));
        assertThat(catalog.newest("cortex.test")).map(PromptBundleManifest::bundleVersion).contains("2026.10.10-v10.2");
        assertThat(catalog.find("cortex.test", "2026.10.10-v9")).isPresent();
        assertThat(catalog.find("cortex.test", "2026.10.10-v8")).isEmpty();
    }

    @Test
    @DisplayName("Shipped security decision bundle is the descriptor identity and has no rollback target without text")
    void shippedSecurityDecisionBundleIsTheDescriptorIdentityAndHasNoRollbackTargetWithoutText() {
        PromptGovernanceDescriptor descriptor = SecurityDecisionStandardPromptTemplate.SECURITY_DECISION_PROMPT_GOVERNANCE;
        PromptBundleManifest manifest = PromptBundleCatalog.shared()
                .find(descriptor.promptKey(), descriptor.promptVersion())
                .orElseThrow();

        assertThat(descriptor.artifactHashSha256()).isEqualTo(manifest.bundleHash());
        assertThat(descriptor.rollbackPromptVersion()).isNull();
        assertThat(manifest.rollbackTargets()).isEmpty();
        assertThat(descriptor.toMetadataMap())
                .containsEntry("promptBundleVersion", "2026.11.16-v1.0")
                .containsEntry("promptBundleHash", manifest.bundleHash())
                .doesNotContainKey("promptRollbackVersion");
    }

    @Test
    @DisplayName("A prompt without any bundle keeps the unversioned default")
    void aPromptWithoutAnyBundleKeepsTheUnversionedDefault() {
        PromptGovernanceDescriptor descriptor =
                PromptGovernanceSupport.buildDefaultDescriptor("NoSuchPromptTemplate", PromptBundleCatalogTest.class);

        assertThat(descriptor.promptVersion()).isEqualTo("UNVERSIONED");
        assertThat(descriptor.rollbackPromptVersion()).isNull();
        assertThat(descriptor.bundle()).isEmpty();
    }

    // The evaluation scenario families are a hand field; they do not enter the bundle hash.
    @Test
    @DisplayName("The evaluation scenario families do not enter the bundle hash")
    void theEvaluationScenarioFamiliesDoNotEnterTheBundleHash() {
        List<PromptBundleElement> elements = elements("content");
        PromptBundleManifest undeclared = manifest("cortex.test", "2026.10.16-v1", elements, null);
        PromptBundleManifest declared = declared(elements);

        assertThat(declared.bundleHash()).isEqualTo(undeclared.bundleHash());
        assertThat(declared.evaluationScenarioFamilies()).containsExactly("PROMPT_INJECTION", "MEMORY_POISONING");
        assertThat(undeclared.evaluationScenarioFamilies()).isEmpty();
    }

    @Test
    @DisplayName("A manifest reads with its scenario families and a manifest frozen before the field reads with none")
    void aManifestReadsWithItsScenarioFamiliesAndAManifestFrozenBeforeTheFieldReadsWithNone() throws IOException {
        ObjectMapper objectMapper = ContexaJsonMappers.builder()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false).build();
        PromptBundleManifest declared = declared(elements("content"));

        assertThat(objectMapper.readValue(objectMapper.writeValueAsString(declared), PromptBundleManifest.class))
                .isEqualTo(declared);
        // A manifest frozen before the field existed (the earlier security decision manifests went).
        String older = objectMapper.writeValueAsString(manifest("cortex.test", "2026.10.16-v1", elements("content"), null))
                .replaceAll(",?\"evaluationScenarioFamilies\":\\[[^\\]]*\\]", "");
        assertThat(older).doesNotContain("evaluationScenarioFamilies");
        assertThat(objectMapper.readValue(older, PromptBundleManifest.class).evaluationScenarioFamilies()).isEmpty();
    }

    private static PromptBundleManifest declared(List<PromptBundleElement> elements) {
        return new PromptBundleManifest("cortex.test", "2026.10.16-v1", PromptBundleHashes.bundleHash(elements), elements,
                null, null, "summary", List.of(), "author", "2026-10-16", null, List.of(), List.of(), List.of(),
                List.of("PROMPT_INJECTION", "MEMORY_POISONING"));
    }

    private static List<PromptBundleElement> elements(String content) {
        List<PromptBundleElement> elements = new ArrayList<>();
        for (String id : PromptBundleHashes.ELEMENT_IDS) {
            elements.add("B1".equals(id)
                    ? PromptBundleHashes.present(id, content, "text")
                    : PromptBundleHashes.marker(id, PromptBundleElementState.ABSENT, "none"));
        }
        return elements;
    }

    private static List<PromptBundleElement> reversed(List<PromptBundleElement> elements) {
        List<PromptBundleElement> copy = new ArrayList<>(elements);
        Collections.reverse(copy);
        return copy;
    }

    private static PromptBundleManifest manifest(String key, String version, List<PromptBundleElement> elements, String hash) {
        return new PromptBundleManifest(key, version, hash != null ? hash : PromptBundleHashes.bundleHash(elements), elements,
                null, null, "summary", List.of(), "author", "2026-10-10", null, List.of(), List.of(), List.of());
    }
}
