package io.contexa.contexacore.verification.inspection;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptBundles;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleCatalog;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleElement;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleHashes;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleManifest;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackage;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PromptInspectorTest {

    private static final ObjectMapper JSON = ContexaJsonMappers.mapper();
    /** A dictionary prompt of the v1.0 layout without the conclusion lines of the decision rules. */
    private static final String V1_PROMPT = """
            === REQUEST ===
            Time: Mon 16:15
            """;
    /** Why a check does not read a package of a bundle this build no longer ships. */
    private static final String NOT_READ_AGAIN = "so it cannot be inspected again";

    /**
     * A sealed package's inspection is the evidence audit, whose core check is
     * the seal integrity; the renderer's checks and the reason codes run in the build over the golden inputs.
     */
    @Test
    @DisplayName("The core checks are the checks of the sealed package alone in report order")
    void theCoreChecksAreTheChecksOfTheSealedPackageAloneInReportOrder() {
        assertThat(PromptInspector.coreChecks()).extracting(PromptInspectionCheck::code).containsExactly("SEAL_INTEGRITY");
        assertThat(RendererInspectionChecks.coreChecks()).extracting(PromptInspectionCheck::code).containsExactly(
                "SEAL_INTEGRITY", "DICTIONARY_CONTRACT", "DECISION_FACT_MATCH", "FACT_ACCURACY", "UNKNOWN_DECLARED",
                "PAST_RECORD_NOTATION", "SAME_FACT", "REASON_MATCH");
        assertThat(RendererInspectionChecks.coreChecks()).filteredOn(check -> !check.dictionaryPromptOnly())
                .extracting(PromptInspectionCheck::code).containsExactly("SEAL_INTEGRITY");
    }

    /**
     * The version moves when a check finds something else; each raise and its reason is kept in
     * {@link PromptInspectorVersions}. Before that list: 2 for the bundle trace, 3 for the past records, 4 for the
     * evidence line's baseline state, 5 for the fact IDs of every cited block, 6 for the coverage levels as parts of the
     * line, 7 for the evidence line without the baseline state, 8 for the status line compared with the sealed baseline
     * state, 9 for the render's own value functions (requests of the same time expected in the render's order), 10 for
     * one place of each rule the render and the checks share (an unknown kind is a word the renderer draws and its
     * reason is compared as the renderer trims it; the differences line without a difference may state the closest past
     * record), 11 for the usual lines of a user without any learning compared with the sealed NONE state, 12 for one
     * rule of sealed sources that do not read: named once and the lines drawn from them left unchecked.
     */
    @Test
    @DisplayName("The version is the one of the current checks")
    void theVersionIsTheOneOfTheCurrentChecks() {
        // 23: a v21 package is read with the v21 dictionary, the records notation and the output contract v4;
        // 24: the target scope line; 25: the counted fact of the past records as a same-target citation;
        // 26: the argument origin line and the tool output sentence; 27: the learned and the
        // arguments fields of a past record line; 28: a missing signature and a broken link of the chain;
        // 29: a key the installation never held, and a lowered package with any text as its signature; 30: the
        // evidence audit only, the source truth compared with what the sealed decision collected; 31: the
        // bundle trace compared with every content the sealed version was published with.
        assertThat(PromptInspector.INSPECTOR_VERSION).isEqualTo("prompt-inspector/31");
    }

    /**
     * The dictionary checks read a package drawn in this build's form only: its bundle has this build's
     * dictionary (B2) and the render of this build's bundle (B3). The other elements do not change the form.
     */
    @Test
    @DisplayName("A bundle is of this form with this dictionary and this render")
    void aBundleIsOfThisFormWithThisDictionaryAndThisRender() {
        PromptBundleManifest current = PromptBundleCatalog.shared()
                .find("cortex.security-decision", SecurityDecisionPromptBundles.V1.descriptor().promptVersion())
                .orElseThrow();
        String other = "0".repeat(64);

        assertThat(PromptInspector.drawnInThisForm(current, current)).isTrue();
        assertThat(PromptInspector.drawnInThisForm(withElement(current, "B2", other), current)).isFalse();
        assertThat(PromptInspector.drawnInThisForm(withElement(current, "B3", other), current)).isFalse();
        assertThat(PromptInspector.drawnInThisForm(withElement(current, "B4", other), current)).isTrue();
    }

    /** The manifest with one element's hash replaced, under another bundle version. */
    private static PromptBundleManifest withElement(PromptBundleManifest manifest, String elementId, String hash) {
        List<PromptBundleElement> elements = new ArrayList<>();
        for (PromptBundleElement element : manifest.elements()) {
            elements.add(element.id().equals(elementId)
                    ? new PromptBundleElement(element.id(), element.state(), hash, element.detail()) : element);
        }
        return new PromptBundleManifest(manifest.promptKey(), manifest.bundleVersion() + "-other",
                PromptBundleHashes.bundleHash(elements), elements, manifest.goldenInputs(), manifest.parentVersion(),
                manifest.changeSummary(), manifest.problemIds(), manifest.author(), manifest.frozenOn(),
                manifest.vocabularyVersion(), manifest.compatibleVocabularyVersions(), manifest.rollbackTargets(),
                manifest.declaredModelProfiles());
    }

    @Test
    @DisplayName("A v1 prompt without findings passes")
    void aV1PromptWithoutFindingsPasses() {
        PromptInspectionResult result = inspector(check("A", tally -> tally.matched()), check("B", tally -> tally.matched()))
                .inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.PASS);
        assertThat(result.matchedCount()).isEqualTo(2);
        assertThat(result.mismatchCount()).isZero();
        assertThat(result.unverifiableCount()).isZero();
        assertThat(result.packageId()).isEqualTo("pkg-1");
        assertThat(result.inspectorVersion()).isEqualTo(PromptInspector.INSPECTOR_VERSION);
        assertThat(result.dictionaryVersion()).isEqualTo(PromptInspector.V1_DICTIONARY_VERSION);
        assertThat(result.layoutVersion()).isEqualTo(PromptInspector.V1_LAYOUT);
    }

    @Test
    @DisplayName("An unverifiable item makes the result incomplete not passing")
    void anUnverifiableItemMakesTheResultIncompleteNotPassing() {
        PromptInspectionResult result = inspector(
                check("A", tally -> tally.matched()),
                check("B", tally -> tally.unverifiable(finding("B", PromptInspectionOutcome.UNVERIFIABLE))))
                .inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.INCOMPLETE);
        assertThat(result.unverifiableCount()).isEqualTo(1);
        assertThat(result.findings()).extracting(PromptInspectionFinding::checkCode).containsExactly("B");
    }

    @Test
    @DisplayName("A mismatch fails whatever else is unverifiable")
    void aMismatchFailsWhateverElseIsUnverifiable() {
        PromptInspectionResult result = inspector(
                check("A", tally -> tally.mismatch(finding("A", PromptInspectionOutcome.MISMATCH))),
                check("B", tally -> tally.unverifiable(finding("B", PromptInspectionOutcome.UNVERIFIABLE))))
                .inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.FAIL);
        assertThat(result.mismatchCount()).isEqualTo(1);
        assertThat(result.unverifiableCount()).isEqualTo(1);
    }

    /**
     * A v19 prompt runs only the checks that do not read the dictionary; each dictionary check records that it could
     * not read the prompt, so the package is incomplete and never taken for a clean one. The result names no
     * dictionary.
     */
    @Test
    @DisplayName("A v19 prompt runs only the checks that do not read the dictionary")
    void aV19PromptRunsOnlyTheChecksThatDoNotReadTheDictionary() {
        PromptInspectionCheck dictionary = check("DICT", tally -> tally.mismatch(finding("DICT", PromptInspectionOutcome.MISMATCH)));
        PromptInspectionCheck seal = new FakeCheck("SEAL", false, tally -> tally.matched());

        PromptInspectionResult result = inspector(dictionary, seal)
                .inspect(sealed("=== CURRENT REQUEST ===\nRequestPath: /a\n", "2026.10.11-v19.8"));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.INCOMPLETE);
        assertThat(result.checks()).extracting(PromptInspectionCheckResult::checkCode).containsExactly("DICT", "SEAL");
        assertThat(result.checks().get(0).mismatched()).isZero();
        assertThat(result.checks().get(0).unverifiable()).isEqualTo(1);
        assertThat(result.layoutVersion()).isEqualTo("2026.10.11-v19.8");
        assertThat(result.dictionaryVersion()).isEqualTo(PromptInspector.NO_DICTIONARY);
    }

    @Test
    @DisplayName("A mismatch of a check that runs on every layout fails a v19 prompt")
    void aMismatchOfACheckThatRunsOnEveryLayoutFailsAV19Prompt() {
        PromptInspectionCheck seal = new FakeCheck("SEAL", false,
                tally -> tally.mismatch(finding("SEAL", PromptInspectionOutcome.MISMATCH)));

        PromptInspectionResult result = inspector(seal)
                .inspect(sealed("=== CURRENT REQUEST ===\nRequestPath: /a\n", "2026.10.11-v19.8"));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.FAIL);
    }

    @Test
    @DisplayName("A package without a sealed layout is not read as a dictionary prompt")
    void aPackageWithoutASealedLayoutIsNotReadAsADictionaryPrompt() {
        PromptInspectionCheck dictionary = check("DICT", tally -> tally.matched());

        PromptInspectionResult result = inspector(dictionary).inspect(sealed(V1_PROMPT, null));

        // The dictionary check says it did not read the prompt, so the package is incomplete, not clean.
        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.INCOMPLETE);
        assertThat(result.checks()).extracting(PromptInspectionCheckResult::checkCode).containsExactly("DICT");
        assertThat(result.checks().get(0).matched()).isZero();
        assertThat(result.layoutVersion()).isNull();
        assertThat(result.dictionaryVersion()).isEqualTo(PromptInspector.NO_DICTIONARY);
    }

    @Test
    @DisplayName("An unreadable execution metadata is an error")
    void anUnreadableExecutionMetadataIsAnError() {
        SealedEvidencePackage evidencePackage = sealed(V1_PROMPT, PromptInspector.V1_LAYOUT);
        evidencePackage.setPromptExecutionMetadataJson("{not json");

        PromptInspectionResult result = inspector(check("A", tally -> tally.matched())).inspect(evidencePackage);

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.ERROR);
        assertThat(result.errorReason()).contains("execution metadata");
        assertThat(result.checks()).isEmpty();
    }

    @Test
    @DisplayName("A package without the user prompt the model got is an error")
    void aPackageWithoutTheUserPromptTheModelGotIsAnError() {
        SealedEvidencePackage evidencePackage = sealed(V1_PROMPT, PromptInspector.V1_LAYOUT);
        evidencePackage.setUserPromptText(null);

        PromptInspectionResult result = inspector(check("A", tally -> tally.matched())).inspect(evidencePackage);

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.ERROR);
        assertThat(result.errorReason()).contains("user prompt");
    }

    @Test
    @DisplayName("A check that throws is an error of that check not of the others")
    void aCheckThatThrowsIsAnErrorOfThatCheckNotOfTheOthers() {
        PromptInspectionCheck broken = check("BROKEN", tally -> {
            throw new IllegalStateException("boom");
        });

        PromptInspectionResult result = inspector(check("A", tally -> tally.matched()), broken)
                .inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.ERROR);
        assertThat(result.errorReason()).contains("BROKEN").contains("boom");
        assertThat(result.checks()).extracting(PromptInspectionCheckResult::checkCode).containsExactly("A");
    }

    @Test
    @DisplayName("The subject carries the parsed prompt of the text the model got")
    void theSubjectCarriesTheParsedPromptOfTheTextTheModelGot() {
        PromptInspectionCheck reader = check("READ", tally -> {
            assertThat(tally.subject().prompt().lines()).hasSize(2);
            assertThat(tally.subject().prompt().lines().get(1).entryLine().label()).isEqualTo("Time");
            tally.matched();
        });

        PromptInspectionResult result = inspector(reader).inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.PASS);
    }

    /** A source a check reads that cannot be read now leaves no result, not a lasting error. */
    @Test
    @DisplayName("A source a check reads that is unavailable now leaves no result")
    void aSourceACheckReadsThatIsUnavailableNowLeavesNoResult() {
        PromptInspector inspector = inspector(check("A", PromptInspectionTally::matched), check("B", tally -> {
            throw new PromptInspectionUnavailableException("the release registry is not available", null);
        }));

        assertThatThrownBy(() -> inspector.inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT)))
                .isInstanceOf(PromptInspectionUnavailableException.class);
    }

    /** A result names the dictionary it was read with by the digest of its content, not a fixed version. */
    @Test
    @DisplayName("A result names the dictionary it was read with by its digest")
    void aResultNamesTheDictionaryItWasReadWithByItsDigest() {
        PromptInspectionResult result = inspector(check("A", PromptInspectionTally::matched))
                .inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));

        assertThat(SecurityDecisionPromptDictionary.contentDigestV1()).matches("[0-9a-f]{64}");
        assertThat(result.dictionaryVersion()).isEqualTo(SecurityDecisionPromptDictionary.V1_VERSION + "@"
                + SecurityDecisionPromptDictionary.contentDigestV1().substring(0, 12));
    }

    /**
     * A v1.0 package sealed under a bundle this build does not hold in its form is not read against
     * this one: the checks that read the dictionary prompt leave it unchecked and say why, the others run.
     */
    @Test
    @DisplayName("A package sealed under another dictionary is not read against this one")
    void aPackageSealedUnderAnotherDictionaryIsNotReadAgainstThisOne() {
        int[] dictionaryReads = {0};
        PromptInspector inspector = inspector(check("D", tally -> {
            dictionaryReads[0]++;
            tally.matched();
        }), new FakeCheck("S", false, PromptInspectionTally::matched));
        String other = SecurityDecisionPromptBundles.V1.descriptor().promptVersion() + "-other";

        PromptInspectionResult result = inspector.inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT, other));

        assertThat(dictionaryReads[0]).isZero();
        assertThat(result.verdict()).isEqualTo(PromptInspectionVerdict.INCOMPLETE);
        assertThat(result.checks()).extracting(PromptInspectionCheckResult::checkCode).containsExactly("D", "S");
        assertThat(result.checks().get(0).findings()).singleElement().satisfies(finding -> {
            assertThat(finding.outcome()).isEqualTo(PromptInspectionOutcome.UNVERIFIABLE);
            assertThat(finding.sourceRef()).isEqualTo("executionMetadata.governanceDescriptor.promptBundleVersion");
            assertThat(finding.actual()).isEqualTo(other);
            assertThat(finding.reason()).contains("another bundle's prompt dictionary or render");
        });
        assertThat(result.checks().get(1).matched()).isEqualTo(1);

        inspector.inspect(sealed(V1_PROMPT, PromptInspector.V1_LAYOUT));
        assertThat(dictionaryReads[0]).isEqualTo(1);
    }

    /**
     * A package of a bundle this build no longer ships (v20, v21) is not read again, whichever
     * bundle version it names: the checks that read the dictionary prompt never see it and say why, the others run, and
     * the result still names the dictionary of its layout.
     */
    @Test
    @DisplayName("A package of a bundle this build no longer ships is not read again")
    void aPackageOfABundleThisBuildNoLongerShipsIsNotReadAgain() {
        int[] dictionaryReads = {0};
        PromptInspector inspector = inspector(check("D", tally -> {
            dictionaryReads[0]++;
            tally.mismatch(finding("D", PromptInspectionOutcome.MISMATCH));
        }), new FakeCheck("S", false, PromptInspectionTally::matched));

        Map<String, String> layouts = Map.of(PromptInspector.V20_LAYOUT, PromptInspector.DICTIONARY_VERSION,
                PromptInspector.V21_LAYOUT, PromptInspector.V21_DICTIONARY_VERSION);
        layouts.forEach((layout, dictionaryVersion) -> {
            for (String bundle : List.of("2026.10.17-v20.25", "2026.10.30-v21.19",
                    SecurityDecisionPromptBundles.V1.descriptor().promptVersion())) {
                PromptInspectionResult result = inspector.inspect(sealed(V1_PROMPT, layout, bundle));

                assertThat(result.verdict()).as(layout + " " + bundle).isEqualTo(PromptInspectionVerdict.INCOMPLETE);
                assertThat(result.layoutVersion()).isEqualTo(layout);
                assertThat(result.dictionaryVersion()).isEqualTo(dictionaryVersion);
                assertThat(result.mismatchCount()).isZero();
                assertThat(result.checks()).extracting(PromptInspectionCheckResult::checkCode).containsExactly("D", "S");
                assertThat(result.checks().get(0).findings()).singleElement().satisfies(finding -> {
                    assertThat(finding.outcome()).isEqualTo(PromptInspectionOutcome.UNVERIFIABLE);
                    assertThat(finding.sourceRef())
                            .isEqualTo("executionMetadata.governanceDescriptor.promptBundleVersion");
                    assertThat(finding.actual()).isEqualTo(bundle);
                    assertThat(finding.reason()).contains(NOT_READ_AGAIN);
                });
                assertThat(result.checks().get(1).matched()).isEqualTo(1);
            }
        });
        assertThat(dictionaryReads[0]).isZero();
    }

    private static PromptInspector inspector(PromptInspectionCheck... checks) {
        return new PromptInspector(List.of(checks), JSON);
    }

    private static PromptInspectionCheck check(String code, Consumer<PromptInspectionTally> body) {
        return new FakeCheck(code, true, body);
    }

    private static PromptInspectionFinding finding(String code, PromptInspectionOutcome outcome) {
        return PromptInspectionFinding.builder(code, outcome).reason("fake").build();
    }

    static SealedEvidencePackage sealed(String userPrompt, String layout) {
        return sealed(userPrompt, layout, SecurityDecisionPromptBundles.V1.descriptor().promptVersion());
    }

    /** A package as the assembler seals it: the governance descriptor names the bundle the prompt was drawn with. */
    static SealedEvidencePackage sealed(String userPrompt, String layout, String bundleVersion) {
        String metadata;
        try {
            metadata = layout == null
                    ? JSON.writeValueAsString(Map.of("promptVersion", "2026.10.11-v19.8"))
                    : JSON.writeValueAsString(Map.of("governanceDescriptor",
                    Map.of("userPromptLayoutVersion", layout, "promptKey", "cortex.security-decision",
                            "promptBundleVersion", bundleVersion)));
        }
        catch (Exception exception) {
            throw new IllegalStateException(exception);
        }
        return SealedEvidencePackage.builder()
                .packageId("pkg-1")
                .rawUserPrompt(userPrompt)
                .userPromptText(userPrompt)
                .promptExecutionMetadataJson(metadata)
                .build();
    }

    private record FakeCheck(String code, boolean dictionaryPromptOnly,
                             Consumer<PromptInspectionTally> body) implements PromptInspectionCheck {

        @Override
        public void inspect(PromptInspectionTally tally) {
            body.accept(tally);
        }
    }
}
