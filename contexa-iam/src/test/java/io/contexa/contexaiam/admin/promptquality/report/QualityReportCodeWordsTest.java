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
package io.contexa.contexaiam.admin.promptquality.report;

import io.contexa.contexacore.monitoring.zerotrust.ZeroTrustDecisionOutcomes;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelectionSource;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleState;
import io.contexa.contexacore.std.components.prompt.governance.PromptGovernanceReleaseGateService;
import io.contexa.contexacore.std.components.prompt.quality.QualityAction;
import io.contexa.contexacore.std.components.prompt.quality.QualityCaseClass;
import io.contexa.contexacore.std.components.prompt.quality.QualityCaseGrade;
import io.contexa.contexacore.std.components.prompt.quality.QualityCaseKind;
import io.contexa.contexacore.std.components.prompt.quality.QualityCaseOrigin;
import io.contexa.contexacore.std.components.prompt.quality.QualityGateCondition;
import io.contexa.contexacore.std.components.prompt.quality.QualityGateMode;
import io.contexa.contexacore.std.components.prompt.quality.QualityMeasurementState;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionCatalog;
import io.contexa.contexaiam.admin.promptquality.governance.PromptBundleRollbackService;
import io.contexa.contexaiam.admin.promptquality.measure.PromptQualityMeasurements;
import io.contexa.contexaiam.admin.promptquality.measure.QualityAutoMeasurement;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionAudit;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionRecord;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The report for a person to read names its codes in words: each kind of code the console and the release gate keep has
 * the words of all its codes in both languages, and the reasons the release gate writes itself read in the words of the
 * report. A code without words is shown as it is, so nothing but this test tells of one.
 */
class QualityReportCodeWordsTest {

    private static final Path RELEASE_GATE = Path.of("..", "contexa-core", "src", "main", "java", "io", "contexa",
            "contexacore", "std", "components", "prompt", "governance", "PromptGovernanceReleaseGateService.java");
    private static final Pattern GATE_STATE = Pattern.compile(
            "\"((?:READY_FOR|BLOCKED_BY|DEGRADED_TO|RELEASE_STATE)_[A-Z_]+|SUPERSEDED|QUALITY_GATE_OVERRIDDEN)\"");

    @Test
    @DisplayName("Every code the report reads has its words in both languages")
    void everyCodeTheReportReadsHasItsWordsInBothLanguages() throws Exception {
        Map<String, Set<String>> codes = new LinkedHashMap<>();
        codes.put(QualityReportBundle.SCOPE, Set.of(PromptVersionCatalog.PLATFORM_SCOPE));
        codes.put(QualityReportBundle.GATE_MODE, names(QualityGateMode.values()));
        codes.put(QualityReportBundle.VERSION_SOURCE, names(PromptBundleSelectionSource.values()));
        codes.put(QualityReportBundle.PROVIDER, Set.of(PromptVersionRecord.CONTEXA, PromptVersionRecord.ORGANIZATION));
        codes.put(QualityReportBundle.VERSION_ORIGIN, Set.of(PromptVersionRecord.PRODUCT, PromptVersionRecord.SCREEN,
                PromptVersionRecord.IMPORT, PromptVersionRecord.FOLDER));
        codes.put(QualityReportBundle.RUN_STATUS, Set.of(PromptQualityMeasurements.QUEUED, PromptQualityMeasurements.DONE));
        codes.put(QualityReportBundle.START_REASON, names(QualityAutoMeasurement.Reason.values()));
        codes.put(QualityReportBundle.CASE_ORIGIN, names(QualityCaseOrigin.values()));
        codes.put(QualityReportBundle.CASE_GRADE, names(QualityCaseGrade.values()));
        codes.put(QualityReportBundle.CASE_CLASS, names(QualityCaseClass.values()));
        codes.put(QualityReportBundle.CASE_KIND, names(QualityCaseKind.values()));
        codes.put(QualityReportBundle.ACTION, names(QualityAction.values()));
        codes.put(QualityReportBundle.EVALUATION_REASON, names(ZeroTrustDecisionOutcomes.EvaluationReason.values()));
        codes.put(QualityReportBundle.AUDIT_ACTION, audited());
        codes.put(QualityReportBundle.RELEASE_STATE, names(PromptBundleState.values()));
        codes.put(QualityReportBundle.GATE_STATE, gateStates());
        codes.put(QualityReportBundle.ROLLBACK_STATUS, Set.of(PromptBundleRollbackService.EXECUTED,
                PromptBundleRollbackService.AWAITING_APPROVAL, PromptBundleRollbackService.APPROVED,
                PromptBundleRollbackService.REFUSED));
        codes.put("pqa.report.state.", names(QualityMeasurementState.values()));
        codes.put("pqa.report.condition.", names(QualityGateCondition.values()));

        for (String path : List.of("contexa/i18n/messages.properties", "contexa/i18n/messages_ko.properties")) {
            Properties words = words(path);
            codes.forEach((group, held) -> assertThat(held).as(group).isNotEmpty().allSatisfy(code ->
                    assertThat(words.getProperty(group + code)).as(path + " " + group + code).isNotBlank()));
        }
    }

    @Test
    @DisplayName("The reasons the release gate writes read in words, a person's reason as it was written")
    void theReasonsTheReleaseGateWritesReadInWords() {
        QualityReportBundle.Text korean = new QualityReportBundle.Text(I18nTestSupport.englishMessageSource(), Locale.KOREAN);
        QualityReportBundle.Text english = new QualityReportBundle.Text(I18nTestSupport.englishMessageSource(), Locale.ENGLISH);
        String superseded = String.format(Locale.ROOT, PromptGovernanceReleaseGateService.SUPERSEDED_RATIONALE, "v2.0");
        String overridden = String.format(Locale.ROOT, PromptGovernanceReleaseGateService.OVERRIDE_RATIONALE,
                QualityMeasurementState.MISSING, List.of("COMPARABLE_MEASUREMENTS", "ENOUGH_CASES"), "an urgent fix");

        assertThat(rationale(korean, superseded)).isEqualTo("`v2.0` 사용 시작으로 대체됨");
        assertThat(rationale(english, superseded)).isEqualTo("Replaced when `v2.0` was put to use for decisions");
        assertThat(rationale(korean, overridden)).startsWith("측정 상태: 측정 없음, 넘긴 조건: ")
                .endsWith("사유: an urgent fix").doesNotContainPattern("[A-Z]{2,}_");
        assertThat(rationale(english, overridden)).endsWith("reason: an urgent fix").doesNotContainPattern("[A-Z]{2,}_");
        assertThat(rationale(korean, "점검 뒤 적용")).isEqualTo("점검 뒤 적용");
        // Without a reason the console keeps the state the version came to.
        assertThat(rationale(korean, "ACTIVE")).isEqualTo("-");
        assertThat(rationale(korean, null)).isEqualTo("-");
    }

    private static String rationale(QualityReportBundle.Text out, String rationale) {
        return QualityReportBundle.rationale(out, new QualityReport.Transition("2026-12-30T00:00:00Z", "v6.0", "AVAILABLE",
                "ACTIVE", "APPROVED_AND_APPLIED", "READY_FOR_PRODUCTION", false, "PROMPT_VERSION_CONSOLE", "admin", rationale,
                null));
    }

    private static Set<String> names(Enum<?>[] values) {
        return new TreeSet<>(Arrays.stream(values).map(Enum::name).toList());
    }

    /** What the console records of a version or a case: the constants of the audit, without the names of its actors. */
    private static Set<String> audited() throws IllegalAccessException {
        Set<String> actions = new TreeSet<>();
        for (Field field : PromptVersionAudit.class.getFields()) {
            if (field.get(null) instanceof String action && action.startsWith("PROMPT_")) {
                actions.add(action);
            }
        }
        assertThat(actions).hasSizeGreaterThan(15);
        return actions;
    }

    /** The states the release gate gives a transition it keeps. */
    private static Set<String> gateStates() throws IOException {
        Set<String> states = new TreeSet<>();
        Matcher found = GATE_STATE.matcher(Files.readString(RELEASE_GATE, StandardCharsets.UTF_8));
        while (found.find()) {
            states.add(found.group(1));
        }
        assertThat(states).hasSizeGreaterThan(12);
        return states;
    }

    private static Properties words(String path) throws IOException {
        Properties words = new Properties();
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            words.load(new InputStreamReader(in, StandardCharsets.UTF_8));
        }
        return words;
    }
}
