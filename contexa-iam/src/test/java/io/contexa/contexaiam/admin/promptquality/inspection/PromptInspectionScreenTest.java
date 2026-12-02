package io.contexa.contexaiam.admin.promptquality.inspection;

import io.contexa.contexacore.verification.inspection.PromptInspectionCheck;
import io.contexa.contexacore.verification.inspection.PromptInspector;
import io.contexa.contexacore.verification.inspection.PromptInspectionVerdict;
import io.contexa.contexacore.verification.inspection.SealIntegrityCheck;
import io.contexa.contexacore.verification.inspection.SourceTruthCheck;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The inspection screens' lists and defaults in one place: every verdict once with what needs work first, one
 * chip tone per verdict, the codes of the checks, the last seven days and twenty packages a page. The sealed evidence
 * and its API read them; the sealed prompt screens that drew them are gone.
 */
class PromptInspectionScreenTest {

    @Test
    @DisplayName("The screens offer every verdict once, what needs work first")
    void theScreensOfferEveryVerdictOnceWhatNeedsWorkFirst() {
        List<String> expected = new ArrayList<>(Arrays.stream(PromptInspectionVerdict.values()).map(Enum::name).toList());
        expected.add(JdbcPromptInspectionQueries.NOT_INSPECTED);

        assertThat(PromptInspectionScreen.VERDICTS).containsExactlyInAnyOrderElementsOf(expected)
                .startsWith(PromptInspectionVerdict.FAIL.name(), PromptInspectionVerdict.INCOMPLETE.name());
    }

    @Test
    @DisplayName("Every verdict has one chip tone")
    void everyVerdictHasOneChipTone() {
        assertThat(PromptInspectionScreen.TONES).containsOnlyKeys(PromptInspectionScreen.VERDICTS)
                .containsEntry("PASS", "matched").containsEntry("FAIL", "mismatch")
                .containsEntry("INCOMPLETE", "unverifiable").containsEntry("ERROR", "error")
                .containsEntry("NOT_APPLICABLE", "neutral").containsEntry(JdbcPromptInspectionQueries.NOT_INSPECTED, "neutral");
    }

    /**
     * The screens offer the codes of the checks the inspector runs, in its order: the core checks with the bundle trace
     * second and the source comparison last (PromptInspectionAutoConfiguration), then the evidence audit. A check
     * added to the inspector shows on the screens with its name (a check once added without one showed its message
     * key on the detail screen). The checks the inspector no longer runs keep their names for the stored results.
     */
    @Test
    @DisplayName("The screens offer the codes the checks declare")
    void theScreensOfferTheCodesTheChecksDeclare() {
        List<String> run = new ArrayList<>(PromptInspector.coreChecks().stream()
                .map(PromptInspectionCheck::code).toList());
        run.add(1, BundleTraceCheck.CODE);
        run.add(SourceTruthCheck.CODE);
        assertThat(PromptInspectionScreen.CHECKS).containsExactlyElementsOf(run)
                .containsExactly(SealIntegrityCheck.CODE, BundleTraceCheck.CODE, SourceTruthCheck.CODE);
        assertThat(PromptInspectionScreen.RETIRED_CHECKS).doesNotContainAnyElementsOf(PromptInspectionScreen.CHECKS)
                .containsExactly("DICTIONARY_CONTRACT", "DECISION_FACT_MATCH", "FACT_ACCURACY", "UNKNOWN_DECLARED",
                        "PAST_RECORD_NOTATION", "SAME_FACT", "REASON_MATCH");
    }

    @Test
    @DisplayName("The default period is the last seven days and a page holds twenty packages")
    void theDefaultPeriodIsTheLastSevenDaysAndAPageHoldsTwentyPackages() {
        assertThat(PromptInspectionScreen.DEFAULT_PERIOD).isEqualTo(Duration.ofDays(7));
        assertThat(Integer.parseInt(PromptInspectionScreen.DEFAULT_PAGE_SIZE)).isEqualTo(20);
    }

}
