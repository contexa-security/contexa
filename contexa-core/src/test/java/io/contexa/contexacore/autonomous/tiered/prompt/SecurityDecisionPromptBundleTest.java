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

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.context.decision.MinimumActionRules;
import io.contexa.contexacore.autonomous.context.support.VocabularyVersion;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceChangeRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceRegistryRecord;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptor;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleCatalog;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleElement;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleElementState;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleGoldenInputs;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleHashes;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleManifest;
import jakarta.persistence.Column;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.SerializationFeature;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build verification of the security decision prompt bundles: for every bundle the build runs, the
 * element hashes of the code are recomputed and must equal the manifest of the bundle's version. A changed element
 * under the same version name fails the build; the computed manifest is written to build/prompt-bundles so a new
 * version can be frozen from it.
 */
class SecurityDecisionPromptBundleTest {

    private static final String MINIMUM_ACTION_RULES_SOURCE =
            "src/main/java/io/contexa/contexacore/autonomous/context/decision/MinimumActionRules.java";
    /** The v1.0 response check: the v21 check and the v1.0 rules, read through the short answer's adapter. */
    private static final List<String> INSPECTOR_SOURCES = List.of(
            "src/main/java/io/contexa/contexacore/std/pipeline/processor/SecurityDecisionV21OutputInspector.java",
            "src/main/java/io/contexa/contexacore/autonomous/tiered/prompt/SecurityDecisionAnswerChecks.java",
            "src/main/java/io/contexa/contexacore/std/pipeline/processor/SecurityDecisionV1OutputInspector.java",
            "src/main/java/io/contexa/contexacore/autonomous/tiered/prompt/SecurityDecisionFactChecks.java",
            "src/main/java/io/contexa/contexacore/std/pipeline/processor/SecurityDecisionRawOutputContractInspector.java",
            "src/main/java/io/contexa/contexacore/std/pipeline/processor/SecurityDecisionCompactAnswer.java");
    private static final ObjectMapper OBJECT_MAPPER = ContexaJsonMappers.builder()
            .enable(SerializationFeature.INDENT_OUTPUT).build();

    private static SecurityDecisionGoldenRender golden;
    private static Map<String, List<SecurityDecisionGoldenRender.RenderedCase>> renderedByBundle;

    @BeforeAll
    static void render() {
        golden = SecurityDecisionGoldenRender.load();
        renderedByBundle = new LinkedHashMap<>();
        for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
            renderedByBundle.put(bundle.descriptor().promptVersion(), renderAll(bundle));
        }
    }

    @Test
    @DisplayName("Golden render is deterministic")
    void goldenRenderIsDeterministic() {
        for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
            assertThat(SecurityDecisionGoldenRender.digest(renderAll(bundle)))
                    .as(bundle.descriptor().promptVersion())
                    .isEqualTo(SecurityDecisionGoldenRender.digest(rendered(bundle)));
        }
    }

    @Test
    @DisplayName("System text is the same for every case of a profile")
    void systemTextIsTheSameForEveryCaseOfAProfile() {
        for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
            for (PromptBudgetProfile profile : SecurityDecisionGoldenRender.PROFILES) {
                Set<String> systemTexts = new LinkedHashSet<>();
                rendered(bundle).stream().filter(item -> item.profile() == profile)
                        .forEach(item -> systemTexts.add(item.systemText()));
                assertThat(systemTexts).as("system text of " + profile + " in " + bundle.descriptor().promptVersion())
                        .hasSize(1);
            }
        }
    }

    /**
     * Every bundle's change summary fits the registry and change ledger columns the bundle is registered into at start
     * (the first v20.6 summary did not, and the host failed to start).
     */
    @Test
    @DisplayName("Every bundles change summary fits the registry columns")
    void everyBundlesChangeSummaryFitsTheRegistryColumns() throws NoSuchFieldException {
        for (Class<?> record : List.of(PromptGovernanceRegistryRecord.class, PromptGovernanceChangeRecord.class)) {
            int length = record.getDeclaredField("changeSummary").getAnnotation(Column.class).length();
            for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
                assertThat(bundle.descriptor().changeSummary().length())
                        .as(bundle.descriptor().promptVersion() + " " + record.getSimpleName())
                        .isLessThanOrEqualTo(length);
            }
        }
    }

    /** The verifier contracts of the former quality assurance are no element of a bundle. */
    @Test
    @DisplayName("The verifier contracts are no element of the bundles the build runs")
    void theVerifierContractsAreNoElementOfTheBundlesTheBuildRuns() {
        for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
            PromptGovernanceDescriptor descriptor = bundle.descriptor();
            PromptBundleElement verifierContracts = PromptBundleCatalog.shared()
                    .find(descriptor.promptKey(), descriptor.promptVersion()).orElseThrow().elements().stream()
                    .filter(element -> "B9".equals(element.id())).findFirst().orElseThrow();
            assertThat(verifierContracts.state()).as(descriptor.promptVersion()).isEqualTo(PromptBundleElementState.ABSENT);
        }
    }

    @Test
    @DisplayName("Code matches the manifest of every bundle the build runs")
    void codeMatchesTheManifestOfEveryBundleTheBuildRuns() throws IOException {
        for (SecurityDecisionPromptBundles.Bundle bundle : SecurityDecisionPromptBundles.ALL) {
            codeMatchesTheManifestOf(bundle);
        }
    }

    private void codeMatchesTheManifestOf(SecurityDecisionPromptBundles.Bundle bundle) throws IOException {
        PromptGovernanceDescriptor descriptor = bundle.descriptor();
        PromptBundleManifest computed = computedManifest(bundle);
        Path written = Path.of("build/prompt-bundles/manifests", computed.promptKey(), computed.bundleVersion() + ".json");
        Files.createDirectories(written.getParent());
        Files.writeString(written, OBJECT_MAPPER.writeValueAsString(computed).replace("\r\n", "\n") + "\n");

        PromptBundleManifest shipped = PromptBundleCatalog.shared()
                .find(descriptor.promptKey(), descriptor.promptVersion())
                .orElse(null);
        assertThat(shipped)
                .as("no manifest ships for " + descriptor.promptKey() + "@" + descriptor.promptVersion()
                        + "; freeze it from " + written.toAbsolutePath())
                .isNotNull();
        List<String> changed = new ArrayList<>();
        for (PromptBundleElement element : computed.elements()) {
            PromptBundleElement declared = shipped.elements().stream()
                    .filter(item -> item.id().equals(element.id()))
                    .findFirst()
                    .orElseThrow();
            if (!declared.hash().equals(element.hash()) || declared.state() != element.state()) {
                changed.add(element.id() + " (" + element.detail() + ")");
            }
        }
        assertThat(changed)
                .as("bundle " + descriptor.promptVersion() + " changed; give the changed content a new bundle version"
                        + " (computed manifest: " + written.toAbsolutePath() + ")")
                .isEmpty();
        assertThat(shipped.bundleHash()).isEqualTo(computed.bundleHash());
        // The manifest declares the vocabulary its build writes, and reads it.
        assertThat(shipped.vocabularyVersion()).as(descriptor.promptVersion()).isEqualTo(VocabularyVersion.CURRENT);
        assertThat(shipped.compatibleVocabularyVersions()).as(descriptor.promptVersion())
                .contains(VocabularyVersion.CURRENT);
        assertThat(shipped.goldenInputs().sha256()).isEqualTo(golden.contentSha256());
        assertThat(descriptor.artifactHashSha256()).isEqualTo(shipped.bundleHash());
    }

    /**
     * The golden renders of a bundle: every case with the L1 and L2 budget profiles, and the second analysis as well:
     * the second-pass layout over a case's first prompt, for each case with past records the first pass could not
     * retrieve.
     */
    private static List<SecurityDecisionGoldenRender.RenderedCase> renderAll(SecurityDecisionPromptBundles.Bundle bundle) {
        TieredStrategyProperties properties = new TieredStrategyProperties();
        properties.getPromptBundle().setActive(bundle.descriptor().promptVersion());
        List<SecurityDecisionGoldenRender.RenderedCase> rendered = new ArrayList<>();
        for (JsonNode goldenCase : golden.cases()) {
            for (PromptBudgetProfile profile : SecurityDecisionGoldenRender.PROFILES) {
                rendered.add(golden.render(goldenCase, profile, properties));
            }
        }
        for (JsonNode goldenCase : golden.cases()) {
            if (goldenCase.path("ragResults").path("relatedDocuments").isEmpty()) {
                continue;
            }
            String first = golden.render(goldenCase, PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, properties)
                    .userText();
            rendered.add(golden.render(goldenCase, PromptBudgetProfile.CORTEX_L2_EXPERT_STRICT, properties, null,
                    Map.of("layer2FirstPassUserPrompt", first,
                            "layer2FirstPassVerdict", "ESCALATE",
                            "layer2FirstPassPastRecordsState", "TIMEOUT")));
        }
        return rendered;
    }

    private static List<SecurityDecisionGoldenRender.RenderedCase> rendered(SecurityDecisionPromptBundles.Bundle bundle) {
        return renderedByBundle.get(bundle.descriptor().promptVersion());
    }

    private PromptBundleManifest computedManifest(SecurityDecisionPromptBundles.Bundle bundle) throws IOException {
        PromptGovernanceDescriptor descriptor = bundle.descriptor();
        List<SecurityDecisionGoldenRender.RenderedCase> rendered = rendered(bundle);
        long secondPasses = rendered.size() - (long) golden.cases().size() * SecurityDecisionGoldenRender.PROFILES.size();
        List<PromptBundleElement> elements = new ArrayList<>();
        // The product version states no automation client boundary, so an agent's request leaves nothing out of it (a
        // version with the decision rules leaves it out, PreparedPartsEquivalenceTest).
        elements.add(PromptBundleHashes.present("B1", systemTexts(rendered),
                "rendered system text of the L1 and L2 budget profiles"));
        elements.add(PromptBundleHashes.present("B2", SecurityDecisionPromptDictionary.contentTextV1(), "prompt dictionary "
                + SecurityDecisionPromptDictionary.V1_VERSION + ": every entry with all its fields, the block"
                + " header labels and the block titles"));
        elements.add(PromptBundleHashes.presentHash("B3", SecurityDecisionGoldenRender.digest(rendered),
                "golden render digest: " + golden.cases().size() + " cases x L1/L2 and " + secondPasses
                        + " second passes, inputs " + golden.contentSha256()));
        elements.add(PromptBundleHashes.present("B4", outputContract(),
                "format instructions, the output contract v5 schema and the response fields"));
        // v1.0 keeps the minimum action rules; it states them when the host enforces them and records them always.
        elements.add(PromptBundleHashes.present("B5", Files.readString(Path.of(MINIMUM_ACTION_RULES_SOURCE),
                        StandardCharsets.UTF_8) + MinimumActionRules.Settings.DEFAULTS,
                "minimum action rules P1-P3: the rule source and the default settings"));
        elements.add(PromptBundleHashes.present("B6", sources(INSPECTOR_SOURCES),
                "v1.0 response check sources: the v21 check, the past record claim, the boundaries and the floors,"
                        + " and the fallback actions, read through the short answer's adapter"));
        elements.add(PromptBundleHashes.present("B7", retrievalSettings(), "retrieval counts, thresholds, waits and document truncation defaults"));
        elements.add(PromptBundleHashes.present("B8", budgetProfiles(), "all prompt budget profiles"));
        elements.add(PromptBundleHashes.marker("B9", PromptBundleElementState.ABSENT,
                "no verifier contracts: the former quality assurance contracts are not part of the prompt"));
        // The vocabulary the build's data is written in; every bundle of a build declares the same one.
        elements.add(PromptBundleHashes.present("B10", vocabulary(), "vocabulary " + VocabularyVersion.CURRENT
                + ": the version and the classifier sources it was given for"));
        elements.add(PromptBundleHashes.marker("B11", PromptBundleElementState.INCLUDED,
                "the second analysis renders inside B3: the L2 budget profile and the second-pass layout"));
        Map<String, String> excluded = golden.excludedCases();
        return new PromptBundleManifest(
                descriptor.promptKey(),
                descriptor.promptVersion(),
                PromptBundleHashes.bundleHash(elements),
                elements,
                new PromptBundleGoldenInputs(SecurityDecisionGoldenRender.RESOURCE, golden.contentSha256(),
                        golden.cases().size(), excluded,
                        SecurityDecisionGoldenRender.PROFILES.stream().map(Enum::name).toList()),
                null,
                descriptor.changeSummary(),
                List.of(),
                descriptor.owner(),
                "2026-10-10",
                null,
                List.of(),
                List.of(),
                descriptor.supportedModelProfiles());
    }

    /** The vocabulary version and the classifier sources, as its pin test reads them. */
    private static String vocabulary() throws IOException {
        StringBuilder text = new StringBuilder(VocabularyVersion.CURRENT).append('\n');
        for (String source : VocabularyVersion.SOURCES) {
            text.append(PromptBundleHashes.normalizeText(
                    Files.readString(Path.of("src/main/java", source), StandardCharsets.UTF_8)));
        }
        return text.toString();
    }

    private static String systemTexts(List<SecurityDecisionGoldenRender.RenderedCase> rendered) {
        StringBuilder text = new StringBuilder();
        for (PromptBudgetProfile profile : SecurityDecisionGoldenRender.PROFILES) {
            String systemText = rendered.stream()
                    .filter(item -> item.profile() == profile)
                    .map(SecurityDecisionGoldenRender.RenderedCase::systemText)
                    .findFirst()
                    .orElseThrow();
            text.append(profile.name()).append(":\n").append(systemText).append('\n');
        }
        return text.toString();
    }

    void theDictionaryDigestIsTheHashOfTheBundlesDictionaryElement() {
        assertThat(SecurityDecisionPromptDictionary.contentDigestV1())
                .isEqualTo(dictionaryElement(SecurityDecisionPromptBundles.V1).hash());
    }

    private static PromptBundleElement dictionaryElement(SecurityDecisionPromptBundles.Bundle bundle) {
        PromptBundleManifest shipped = PromptBundleCatalog.shared()
                .find("cortex.security-decision", bundle.descriptor().promptVersion())
                .orElseThrow();
        return shipped.elements().stream().filter(element -> "B2".equals(element.id())).findFirst().orElseThrow();
    }

    private static String sources(List<String> paths) throws IOException {
        StringBuilder text = new StringBuilder();
        for (String source : paths) {
            text.append(Files.readString(Path.of(source), StandardCharsets.UTF_8));
        }
        return text.toString();
    }

    /** The output of the product version: its format instructions, the output contract v5 schema, the response fields. */
    private static String outputContract() {
        StringBuilder text = new StringBuilder(SecurityDecisionContractSectionBuilder.formatInstructions()).append('\n')
                .append(SecurityDecisionOutputContractV5.providerSchema()).append('\n');
        Arrays.stream(SecurityDecisionResponseLite.class.getDeclaredFields())
                .filter(field -> !field.isSynthetic() && !Modifier.isStatic(field.getModifiers()))
                .sorted(Comparator.comparing(Field::getName))
                .forEach(field -> text.append(field.getName()).append(':').append(field.getGenericType().getTypeName()).append('\n'));
        return text.toString();
    }

    private static String retrievalSettings() {
        TieredStrategyProperties properties = new TieredStrategyProperties();
        Map<String, Object> values = new TreeMap<>();
        values.put("layer1.vectorSearchLimit", properties.getLayer1().getVectorSearchLimit());
        values.put("layer1.prompt.maxSimilarEvents", properties.getLayer1().getPrompt().getMaxSimilarEvents());
        values.put("layer1.prompt.maxRagDocuments", properties.getLayer1().getPrompt().getMaxRagDocuments());
        values.put("layer1.rag.similarityThreshold", properties.getLayer1().getRag().getSimilarityThreshold());
        values.put("layer1.rag.multiQuerySearchEnabled", properties.getLayer1().getRag().isMultiQuerySearchEnabled());
        values.put("layer1.rag.supportingSearchEnabled", properties.getLayer1().getRag().isSupportingSearchEnabled());
        values.put("layer1.timeout.ragMs", properties.getLayer1().getTimeout().getRagMs());
        values.put("layer1.timeout.interactiveRagWaitMs", properties.getLayer1().getTimeout().getInteractiveRagWaitMs());
        values.put("layer2.ragTopK", properties.getLayer2().getRagTopK());
        values.put("layer2.rag.similarityThreshold", properties.getLayer2().getRag().getSimilarityThreshold());
        values.put("truncation.layer1.ragDocument", properties.getTruncation().getLayer1().getRagDocument());
        values.put("truncation.layer2.ragDocument", properties.getTruncation().getLayer2().getRagDocument());
        StringBuilder text = new StringBuilder();
        values.forEach((key, value) -> text.append(key).append('=').append(value).append('\n'));
        return text.toString();
    }

    private static String budgetProfiles() {
        StringBuilder text = new StringBuilder();
        for (PromptBudgetProfile profile : PromptBudgetProfile.values()) {
            text.append(profile.name()).append('=').append(new TreeMap<>(profile.toMetadataMap())).append('\n');
        }
        return text.toString();
    }

}
