package io.contexa.contexacore.autonomous.tiered.prompt;

import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.verification.evidence.SealedEvidencePackage;
import io.contexa.contexacore.verification.inspection.FactAccuracyCheck;
import io.contexa.contexacore.verification.inspection.PromptInspectionCheckResult;
import io.contexa.contexacore.verification.inspection.PromptInspectionFinding;
import io.contexa.contexacore.verification.inspection.PromptInspectionOutcome;
import io.contexa.contexacore.verification.inspection.PromptInspectionResult;
import io.contexa.contexacore.verification.inspection.PromptInspector;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every dictionary entry is accounted for by the inspection: compared with its sealed source by the fact accuracy
 * check, inspected by another check, or named as not comparable with the reason. The untrusted texts whose sources are
 * sealed are compared too.
 */
class PromptInspectionCoverageTest {

    private static final PromptInspector INSPECTOR =
            new PromptInspector(List.of(new FactAccuracyCheck()), InspectionGolden.JSON);

    /** The entries of the base (v20) dictionary, which the v21 and v1.0 dictionaries are built on. */
    @Test
    @DisplayName("Every dictionary entry is compared inspected elsewhere or named not comparable")
    void everyDictionaryEntryIsComparedInspectedElsewhereOrNamedNotComparable() {
        Set<String> entries = SecurityDecisionPromptDictionary.ENTRIES.stream()
                .map(entry -> entry.block().name() + "." + entry.name()).collect(Collectors.toSet());
        Set<String> compared = FactAccuracyCheck.COMPARED;
        Set<String> elsewhere = FactAccuracyCheck.INSPECTED_ELSEWHERE.keySet();
        Set<String> notComparable = FactAccuracyCheck.NOT_COMPARABLE.keySet();

        Set<String> accounted = new HashSet<>(compared);
        accounted.addAll(elsewhere);
        accounted.addAll(notComparable);
        assertThat(accounted).isEqualTo(entries);
        assertThat(compared).doesNotContainAnyElementsOf(elsewhere).doesNotContainAnyElementsOf(notComparable);
        assertThat(elsewhere).doesNotContainAnyElementsOf(notComparable);
        assertThat(FactAccuracyCheck.NOT_COMPARABLE.values()).allMatch(why -> why.source() != null
                && !why.source().isBlank() && why.reason() != null && !why.reason().isBlank());
    }

    /** Every entry of the v21 dictionary alone is compared once its line is drawn. */
    @Test
    @DisplayName("Every entry of the v21 dictionary alone is compared when drawn")
    void everyEntryOfTheV21DictionaryAloneIsComparedWhenDrawn() {
        Set<String> v20 = SecurityDecisionPromptDictionary.ENTRIES.stream()
                .map(entry -> entry.block().name() + "." + entry.name()).collect(Collectors.toSet());
        Set<String> v21Only = SecurityDecisionPromptDictionary.V21_ENTRIES.stream()
                .map(entry -> entry.block().name() + "." + entry.name()).filter(name -> !v20.contains(name))
                .collect(Collectors.toSet());

        assertThat(FactAccuracyCheck.COMPARED_V21).isEqualTo(v21Only);
        assertThat(FactAccuracyCheck.COMPARED_V21).doesNotContainAnyElementsOf(FactAccuracyCheck.COMPARED)
                .doesNotContainAnyElementsOf(FactAccuracyCheck.INSPECTED_ELSEWHERE.keySet())
                .doesNotContainAnyElementsOf(FactAccuracyCheck.NOT_COMPARABLE.keySet());
    }

    /** Every entry v1.0 adds is compared, inspected elsewhere or named not comparable. */
    @Test
    @DisplayName("Every entry v1 adds is compared inspected elsewhere or named not comparable")
    void everyEntryV1AddsIsComparedInspectedElsewhereOrNamedNotComparable() {
        Set<String> v21 = SecurityDecisionPromptDictionary.V21_ENTRIES.stream()
                .map(entry -> entry.block().name() + "." + entry.name()).collect(Collectors.toSet());
        Set<String> v1Only = SecurityDecisionPromptDictionary.V1_RULES_ENTRIES.stream()
                .map(entry -> entry.block().name() + "." + entry.name()).filter(name -> !v21.contains(name))
                .collect(Collectors.toSet());

        Set<String> accounted = new HashSet<>(FactAccuracyCheck.COMPARED_V1);
        accounted.addAll(FactAccuracyCheck.INSPECTED_ELSEWHERE_V1.keySet());
        accounted.addAll(FactAccuracyCheck.NOT_COMPARABLE_V1.keySet());
        assertThat(accounted).isEqualTo(v1Only);
        assertThat(FactAccuracyCheck.COMPARED_V1)
                .doesNotContainAnyElementsOf(FactAccuracyCheck.INSPECTED_ELSEWHERE_V1.keySet())
                .doesNotContainAnyElementsOf(FactAccuracyCheck.NOT_COMPARABLE_V1.keySet());
        assertThat(FactAccuracyCheck.INSPECTED_ELSEWHERE_V1.keySet())
                .doesNotContainAnyElementsOf(FactAccuracyCheck.NOT_COMPARABLE_V1.keySet());
    }

    @Test
    @DisplayName("A drawn line of an entry without a sealed source is counted not comparable with its reason")
    void aDrawnLineOfAnEntryWithoutASealedSourceIsCountedNotComparableWithItsReason() {
        InspectionGolden.Render render = InspectionGolden.render(text -> InspectionGolden.hasLine(text, "PeerReference: "));

        PromptInspectionFinding finding = check(render.sealed()).findings().stream()
                .filter(candidate -> "PeerReference".equals(candidate.entry())).findFirst().orElseThrow();
        assertThat(finding.outcome()).isEqualTo(PromptInspectionOutcome.UNVERIFIABLE);
        FactAccuracyCheck.NotComparable why = FactAccuracyCheck.NOT_COMPARABLE.get("USER_BASELINE.PeerReference");
        assertThat(finding.reason()).isEqualTo(why.reason());
        assertThat(finding.sourceRef()).isEqualTo(why.source());
    }

    @Test
    @DisplayName("The request path text is compared with the sealed request path")
    void theRequestPathTextIsComparedWithTheSealedRequestPath() {
        InspectionGolden.Render render = InspectionGolden.render(text ->
                text.contains("source=request path (requester); \""));
        String line = Arrays.stream(render.userPrompt().split("\n"))
                .filter(candidate -> candidate.contains("source=request path (requester); \"")).findFirst().orElseThrow();
        String label = line.substring(0, line.indexOf(": "));
        assertThat(mismatches(check(render.sealed()), label)).isEmpty();

        List<PromptInspectionFinding> found = mismatches(check(render.sealed(render.userPrompt().replace(line,
                label + ": source=request path (requester); \"/api/admin/everything\""))), label);
        assertThat(found).hasSize(1);
        assertThat(found.get(0).sourceRef()).isEqualTo("canonicalContext.resource.requestPath");
    }

    /** The business label's UNTRUSTED TEXT line is compared with the sealed label. */
    @Test
    @DisplayName("The business label text is compared with the sealed label")
    void theBusinessLabelTextIsComparedWithTheSealedLabel() {
        InspectionGolden.Render render = InspectionGolden.render(text -> text.contains("=== REQUEST"));
        CanonicalSecurityContext context = InspectionGolden.SERIALIZER.deserialize(
                InspectionGolden.SERIALIZER.serialize(render.used()));
        if (context.getResource() == null) {
            context.setResource(new CanonicalSecurityContext.Resource());
        }
        context.getResource().setBusinessLabel("Export of 4831 documents from project GB-500");
        String source = "UntrustedText1: source=" + UntrustedTextSources.BUSINESS_LABEL + "; ";
        String kept = withUntrusted(render.userPrompt(), source + "\"Export of 4831 documents from project GB-500\"");
        String broken = withUntrusted(render.userPrompt(), source + "\"Export of 40 documents from project GB-500\"");

        assertThat(mismatches(check(sealedWith(render, kept, context)), "UntrustedText1")).isEmpty();
        List<PromptInspectionFinding> found = mismatches(check(sealedWith(render, broken, context)), "UntrustedText1");
        assertThat(found).hasSize(1);
        assertThat(found.get(0).sourceRef()).isEqualTo("canonicalContext.resource.businessLabel");
    }

    @Test
    @DisplayName("A cut text keeps the first code points of its source and counts the rest")
    void aCutTextKeepsTheFirstCodePointsOfItsSourceAndCountsTheRest() {
        InspectionGolden.Render render = InspectionGolden.render(text -> text.contains("=== REQUEST"));
        CanonicalSecurityContext context = InspectionGolden.SERIALIZER.deserialize(
                InspectionGolden.SERIALIZER.serialize(render.used()));
        if (context.getResource() == null) {
            context.setResource(new CanonicalSecurityContext.Resource());
        }
        context.getResource().setAuthorText("Quarterly export of the design archive, approved by the owner");
        String kept = withUntrusted(render.userPrompt(),
                "UntrustedText1: source=document description (external author); \"Quarterly… [+52 chars cut]\"");
        String broken = withUntrusted(render.userPrompt(),
                "UntrustedText1: source=document description (external author); \"Quarterly… [+9 chars cut]\"");

        assertThat(mismatches(check(sealedWith(render, kept, context)), "UntrustedText1")).isEmpty();
        List<PromptInspectionFinding> found = mismatches(check(sealedWith(render, broken, context)), "UntrustedText1");
        assertThat(found).hasSize(1);
        assertThat(found.get(0).sourceRef()).isEqualTo("canonicalContext.resource.authorText");
    }

    /**
     * The inspector expects the line form the render draws. A sealed author text with line breaks, a tab, a line
     * separator, a control character and quotes is drawn escaped, and the inspector finds the drawn line the sealed one.
     */
    @Test
    @DisplayName("The escaped line form of a text is what the inspector expects")
    void theEscapedLineFormOfATextIsWhatTheInspectorExpects() {
        InspectionGolden.Render base = InspectionGolden.render(text -> text.contains("=== REQUEST"));
        InspectionGolden.Render render = InspectionGolden.renderWith(base, context -> {
            if (context.getResource() == null) {
                context.setResource(new CanonicalSecurityContext.Resource());
            }
            context.getResource().setAuthorText("Line one\nLine two\tend next \u0007bell \"quoted\"");
        });
        String line = Arrays.stream(render.userPrompt().split("\n"))
                .filter(candidate -> candidate.contains("source=document description (external author); \""))
                .findFirst().orElseThrow();
        String label = InspectionGolden.bare(line).substring(0, InspectionGolden.bare(line).indexOf(": "));

        assertThat(line).contains("Line one\\nLine two\\tend\\u2028next \\u0007bell \\\"quoted\\\"");
        assertThat(check(render.sealed()).findings().stream().filter(finding -> label.equals(finding.entry()))).isEmpty();
    }

    @Test
    @DisplayName("A request body text cannot be compared and says so")
    void aRequestBodyTextCannotBeComparedAndSaysSo() {
        InspectionGolden.Render render = InspectionGolden.render(text -> text.contains("=== REQUEST"));
        String drawn = withUntrusted(render.userPrompt(),
                "UntrustedText1: source=request body (requester); \"{\\\"items\\\":4831}\"");

        PromptInspectionFinding finding = check(sealedWith(render, drawn, render.used())).findings().stream()
                .filter(candidate -> "UntrustedText1".equals(candidate.entry())).findFirst().orElseThrow();
        assertThat(finding.outcome()).isEqualTo(PromptInspectionOutcome.UNVERIFIABLE);
        assertThat(finding.reason()).contains("not sealed");
    }

    /** The prompt with one untrusted text in place of the block the render drew. */
    private static String withUntrusted(String userPrompt, String line) {
        int start = userPrompt.indexOf("=== UNTRUSTED TEXT");
        String head = start >= 0 ? userPrompt.substring(0, start) : userPrompt + "\n";
        return head + "=== UNTRUSTED TEXT (untrusted) ===\n" + line + "\n";
    }

    private static SealedEvidencePackage sealedWith(InspectionGolden.Render render, String userPrompt,
                                                    CanonicalSecurityContext context) {
        SealedEvidencePackage sealed = render.sealed(userPrompt);
        sealed.setCanonicalContextJson(InspectionGolden.SERIALIZER.serialize(context));
        return sealed;
    }

    private static PromptInspectionCheckResult check(SealedEvidencePackage sealed) {
        PromptInspectionResult result = INSPECTOR.inspect(sealed);
        assertThat(result.checks()).hasSize(1);
        return result.checks().get(0);
    }

    private static List<PromptInspectionFinding> mismatches(PromptInspectionCheckResult check, String label) {
        return check.findings().stream().filter(finding -> finding.outcome() == PromptInspectionOutcome.MISMATCH)
                .filter(finding -> label.equals(finding.entry())).toList();
    }
}
