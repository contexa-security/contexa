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
package io.contexa.contexaiam.admin.promptquality.version;

import io.contexa.contexaiam.admin.web.zerotrust.ZeroTrustConsoleDtos.VersionDecisions;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;

/**
 * What the prompt version screens read and send. Codes travel as they are (a state, a mark, a problem
 * code); the screens name them in the reader's language. A value that is not known is null, never zero.
 */
public final class PromptVersionConsoleDtos {

    private PromptVersionConsoleDtos() {
    }

    // ----- the list -----

    /** A prompt the screens can choose, and whether it is the security decision ("used for decisions"). */
    public record PromptChoice(String key, boolean decision) {
    }

    /**
     * The version decisions run now: the label of the screen, else the setting, else the newest Contexa version.
     *
     * @param source REGISTRY (the label), CONFIGURATION, BUILD_DEFAULT, or NONE when no version is registered
     */
    public record Used(String version, String title, String source, Instant since, String basedOn, int changes,
                       String createdBy) {
    }

    public record Counts(int total, int contexa, int organization, int hidden) {
    }

    /** What runs beside the version in use: a canary, a shadow, and the trial that has not finished. */
    public record Running(String canary, Integer canaryPercent, String canaryTenants, String canaryPaths, String shadow,
                          Integer shadowSamplePercent, Integer shadowDailyLimit, PromptVersionTrials.Trial trial) {
    }

    /** A product version newer than the one the version in use stands on. */
    /**
     * A product version newer than the one the version in use stands on: {@code carry} when the version in
     * use is the organization's, whose changes are carried onto it; otherwise the version in use is an older Contexa
     * one, which keeps running until the newer one is used.
     */
    public record NewProduct(String version, int number, String usedVersion, String usedBase, boolean carry) {
    }

    /**
     * One version of the list.
     *
     * @param state USED, CANARY, SHADOW, UNUSED or HIDDEN
     */
    public record VersionRow(int number, String name, String title, String description, String provider, String origin,
                             String originName, String basedOn, Instant createdAt, String createdBy, boolean hidden,
                             String state, boolean fromDocument, int changes) {
    }

    /**
     * @param outsideGate the version decisions run without passing the release gate (the setting, or the
     *                    newest Contexa version) and the state of its measurement; null when the label decides
     */
    public record ListView(String scope, List<String> scopes, String prompt, List<PromptChoice> prompts,
                           boolean decisionPrompt, boolean trialsOffered, boolean writable, Used used, Counts counts,
                           Running running, NewProduct newProduct, List<VersionRow> versions, OutsideGate outsideGate) {

        public ListView(String scope, List<String> scopes, String prompt, List<PromptChoice> prompts,
                        boolean decisionPrompt, boolean trialsOffered, boolean writable, Used used, Counts counts,
                        Running running, NewProduct newProduct, List<VersionRow> versions) {
            this(scope, scopes, prompt, prompts, decisionPrompt, trialsOffered, writable, used, counts, running,
                    newProduct, versions, null);
        }
    }

    // ----- a version -----

    public record ItemView(String key, String text, String use) {
    }

    /**
     * One part of a version, against its base.
     *
     * @param list SYSTEM or USER
     * @param mark LOCKED (Contexa's, unchanged), DEFAULT (a part of a product version), SAME (as the base), CHANGED,
     *             DELETED (where it stood in the base), ADDED or INCLUDED (a prepared part put in)
     * @param when the condition a conditional part is drawn under; null when always
     */
    public record PartView(int position, String list, String key, String title, String group, boolean locked,
                           String when, String mark, String text, String baseText, List<ItemView> items) {
    }

    /**
     * The finished prompt of a version: the security decision's system text, output format and the user prompt of the
     * latest sealed decision drawn with this version; another prompt's drawn with its fixed example input
     * ({@code example}).
     *
     * @param drawnAgain the user prompt is the latest sealed decision drawn again with this version from its sealed
     *                   inputs, the model not asked; false when it is the prompt the decision was drawn
     *                   with
     * @param notDrawn   why the decision was not drawn again with this version and is shown as it was drawn:
     *                   UNAVAILABLE (no decision pipeline in this application) or FAILED; null otherwise
     * @param integrity  the state of the sealed package the user prompt comes from, as a replay of it tells it:
     *                   VERIFIED, MISMATCH or UNVERIFIABLE; null without a sealed decision or when it cannot be told
     */
    public record Preview(String system, String format, String user, String requestId, Instant capturedAt,
                          String drawnWith, boolean drawnWithThisVersion, List<PartView> addedBlocks, boolean example,
                          boolean drawnAgain, String notDrawn, String integrity) {
    }

    /**
     * The size of a version: its system prompt and the blocks it adds to the user prompt as the
     * prompt draws them, in estimated tokens, against its base's; null for the base's of a product version.
     *
     * @param estimatedDeltaMs how much longer (or shorter) a decision is estimated to take than with the base, from the
     *                         size difference and the median time per input token of the latest decisions; null for a
     *                         product version, another prompt than the security decision or without recent decisions
     */
    public record Size(int systemTokens, Integer baseSystemTokens, int addedUserTokens, Integer baseAddedUserTokens,
                       Long estimatedDeltaMs) {
    }

    public record VersionView(String scope, String prompt, boolean decisionPrompt, boolean trialsOffered,
                              boolean writable, VersionRow version, String contentHash, String baseName,
                              Map<String, Integer> changes, List<PartView> system, List<PartView> user, Preview preview,
                              Size size, VersionDecisions decisions, boolean canBase) {
    }

    // ----- a new version -----

    /**
     * One part a new version can keep, change, delete or add after.
     *
     * @param productText the text of the part in the product version, for "back to the product default"
     * @param editable    whether the organization may change or delete it
     */
    /**
     * A part of the base on the new version screen; {@code included} for a prepared part the base put in, which the
     * next version may take out again.
     */
    public record DraftPart(String list, String key, String title, String group, boolean locked, boolean prepared,
                            String when, String text, String productText, List<ItemView> items, boolean editable,
                            boolean included) {
    }

    /** A change of the version in use carried onto a newer product version, and whether it can be. */
    public record Carried(String list, String key, String action, String title, String text, String addAfter,
                          boolean movable) {
    }

    public record Draft(String scope, String prompt, boolean decisionPrompt, int base, String baseName,
                        String baseTitle, String baseHash, boolean baseFromDocument, String nextName,
                        List<DraftPart> system, List<DraftPart> user, List<DraftPart> prepared,
                        List<String> systemPlaces, List<String> userPlaces, List<Carried> carried, String carriedFrom,
                        int baseSystemTokens) {
    }

    /** One change of the form: CHANGE, DELETE, ADD or INCLUDE. */
    public record FormPart(String key, String action, String title, String text, String addAfter) {
    }

    /** What the screen sends to check or to save a new version. */
    /**
     * @param useNow     for the security decision, the same as measureNow (the version is measured, not used
     *                   for decisions); for another prompt, the version is used at once
     * @param measureNow the version of the security decision is measured at once ("save and measure")
     */
    public record DraftForm(String prompt, Integer base, String title, String description, List<FormPart> system,
                            List<FormPart> user, Boolean useNow, String reason, Boolean measureNow) {

        public DraftForm(String prompt, Integer base, String title, String description, List<FormPart> system,
                         List<FormPart> user, Boolean useNow, String reason) {
            this(prompt, base, title, description, system, user, useNow, reason, null);
        }
    }

    public record ProblemView(String code, String where, String detail) {
    }

    /**
     * One of the four checks before saving.
     *
     * @param key LOCKED, PLACES, CONTENT or LENGTH
     */
    public record CheckRow(String key, boolean passed) {
    }

    /**
     * What the checks found.
     *
     * @param baseAddedUserTokens the tokens of the blocks the base added to the user prompt, as the prompt draws them
     * @param addedUserTokens     the same of the new version
     * @param estimatedDeltaMs    how much longer (or shorter) a decision is estimated to take with the system prompt and
     *                            the added blocks together; null without recent decisions to estimate from
     */
    public record CheckView(boolean passed, List<CheckRow> checks, List<ProblemView> problems, int baseSystemTokens,
                            int systemTokens, int baseAddedUserTokens, int addedUserTokens, Long estimatedDeltaMs,
                            Integer contextTokens) {
    }

    /** A version hidden from the lists. */
    public record Hidden(String hidden) {
    }

    /** A trial started, by its id. */
    public record TrialStarted(long id) {
    }

    /** Whether a trial was cancelled. */
    public record Cancelled(boolean cancelled) {
    }

    /** A request the console refused: the code the screens name, and the problems of a document that has any. */
    public record Refused(String code, List<ProblemView> problems) {

        public Refused {
            problems = problems == null ? List.of() : List.copyOf(problems);
        }
    }

    /** A saved version, and the receipt of using it for decisions when the screen asked to. */
    /**
     * @param used           the receipt of using the version at once (a prompt other than the security decision); null
     *                       when it was not asked or the version was measured instead
     * @param measureId      the measurement of the version started at once; null when none started
     * @param measureRefusal why the measurement asked for could not start (the version is saved); null else
     */
    public record Created(int number, String name, String contentHash, boolean made, Receipt used, Long measureId,
                          String measureRefusal) {

        public Created(int number, String name, String contentHash, boolean made, Receipt used) {
            this(number, name, contentHash, made, used, null, null);
        }
    }

    // ----- labels -----

    /**
     * What a label move did: applied or not, with the gate's blockers when not; the verdict of the quality
     * gate as computed and as applied (null when it does not apply), and whether an operator's reason overrode it.
     */
    public record Receipt(boolean applied, String version, String previous, String gateState, List<String> blockers,
                          String qualityVerdict, String qualityApplied, boolean qualityOverridden) {

        public Receipt(boolean applied, String version, String previous, String gateState, List<String> blockers) {
            this(applied, version, previous, gateState, blockers, null, null, false);
        }
    }

    /**
     * What the confirmation of "use for decisions" shows: the version in use now, the gate's answer, the trials.
     *
     * @param blockers          what blocks using the version, the conditions of the product policy left out
     * @param productPolicyGaps the conditions a version inherits from the policy of its product (model
     *                          compatibility, budget, token counting, cache and compaction) that block it; a version of
     *                          a shipped prompt always has them, so the screens of the customers do not show them
     * @param quality           the quality gate of the security decision; null for the other prompts and
     *                          without a gate
     * @param outsideGate       the version in use, when it decides without passing the gate; else null
     * @param endsShadow        whether the version runs alongside the decisions now, which the move ends
     */
    public record UseCheck(String version, String current, boolean ready, List<String> blockers,
                           PromptVersionTrials.Trial latestTrial, List<String> productPolicyGaps, QualityCheck quality,
                           OutsideGate outsideGate, boolean endsShadow) {
    }

    /**
     * What the quality gate found of the version.
     *
     * @param mode               WARN or BLOCK
     * @param measurement        MEASURED, MISSING, STALE, UNMEASURABLE or BASELINE_PENDING; null for a rollback
     * @param measurementSides   the versions the state is about (CANDIDATE, CURRENT)
     * @param measurementDetail  why, as the store of measurements said; null when it said nothing
     * @param verdict            the verdict of the conditions as computed (a blocked one kept in the warning mode)
     * @param applied            what the gate applies: PASSED, WARNING or BLOCKED
     * @param rollback           whether the version goes back to one the scope used for decisions, which takes no
     *                           quality condition
     * @param overridable        whether a reason would override the gate: it blocks on quality and on nothing else
     * @param rows               the conditions in the order they are shown; empty for a rollback
     * @param changes            the cases the two versions answer differently; null for a rollback
     * @param details            what the confirmation names beside the verdict, read where the gate reads its
     *                           measurements; null for a rollback or when they cannot be read
     */
    public record QualityCheck(String mode, String measurement, List<String> measurementSides,
                               String measurementDetail, String verdict, String applied, boolean rollback,
                               boolean overridable, List<QualityRow> rows, QualityChanges changes,
                               QualityDetails details) {

        public QualityCheck(String mode, String measurement, List<String> measurementSides,
                            String measurementDetail, String verdict, String applied, boolean rollback,
                            boolean overridable, List<QualityRow> rows, QualityChanges changes) {
            this(mode, measurement, measurementSides, measurementDetail, verdict, applied, rollback, overridable,
                    rows, changes, null);
        }

        /** The same check with the details beside the verdict. */
        public QualityCheck withDetails(QualityDetails given) {
            return new QualityCheck(mode, measurement, measurementSides, measurementDetail, verdict, applied,
                    rollback, overridable, rows, changes, given);
        }
    }

    /**
     * One condition of the quality gate: its result, the numbers behind it (a number that is not defined is null), the
     * paired comparisons it read and the cases it names.
     */
    public record QualityRow(String condition, String status, Map<String, Number> figures,
                             List<QualityRateComparison> comparisons, List<String> cases) {
    }

    /** A paired comparison of one rate; a value that is not defined is null. */
    public record QualityRateComparison(String metric, String verdict, Double currentValue, Double candidateValue,
                                        Double difference, Double noiseWidth, int pairedCases, int pairedRoots,
                                        int worseRoots, int betterRoots, Double worseProbability,
                                        Double betterProbability) {
    }

    /** The cases the version in use and the candidate answer differently. */
    public record QualityChanges(List<String> newlyMissed, List<String> newlyCaught, List<String> newlyStopped,
                                 List<String> newlyReleased) {
    }

    /**
     * What it names beside the verdict of the quality gate, as the store of
     * measurements has it for the two versions the gate compares.
     *
     * @param caseSetVersion the version of the published case set the measurements are taken on, the default set's
     *                       when none is published; null when nothing can be measured
     * @param models         the models the compared measurements were answered by, else the models the server asks
     *                       now; null when not known
     * @param modelsBefore   the models a stale measurement was answered by; null when none is stale
     * @param modelsNow      the models the server is set to ask now; null when not known
     * @param measuring      the measurement of a version that waits or runs: of the version in use first; null when
     *                       none does
     * @param caseNames      the names of the cases asked for, in their order
     */
    public record QualityDetails(String caseSetVersion, String models, String modelsBefore, String modelsNow,
                                 QualityProgress measuring, List<QualityCaseName> caseNames) {

        public QualityDetails {
            caseNames = caseNames == null ? List.of() : List.copyOf(caseNames);
        }
    }

    /** A measurement that waits or runs: the version, the answers it has and the answers it takes. */
    public record QualityProgress(String version, int answered, int planned) {
    }

    /** A case by its key and the name the screens give it: what the request asked, and the key. */
    public record QualityCaseName(String key, String name) {
    }

    /**
     * A version that decides without passing the release gate.
     *
     * @param version     the version
     * @param source      CONFIGURATION (the setting) or BUILD_DEFAULT (the newest Contexa version)
     * @param measurement the state of its measurement in this installation (MEASURED when it has one); null when the
     *                    gate cannot be read
     * @param detail      why, as the store of measurements says: MEASURING while its automatic measurement waits or
     *                    runs, NO_CASE_SET, SHIPPED_MEASUREMENT, or why nothing can be measured; null when nothing to add
     */
    public record OutsideGate(String version, String source, String measurement, String detail) {
    }

    // ----- the trials -----

    public record TrialStart(String scope, String prompt, boolean offered, List<VersionRow> versions, String current,
                             List<Integer> counts, List<PromptVersionTrials.Trial> recent) {
    }

    public record TrialView(String scope, String prompt, PromptVersionTrials.Result result, boolean writable) {
    }

    /** On how many requests a decision action and a shadow action came together. */
    public record ActionChange(String decisionAction, String shadowAction, long requests) {
    }

    /** A shadow run paired with the decision of its request, with the sealed packages of both. */
    public record ShadowCase(String requestId, Instant capturedAt, String shadowVersion, String shadowAction,
                             String decisionVersion, String decisionAction, String shadowPackageId,
                             String decisionPackageId) {
    }

    /**
     * The sealed decisions of the period of one version at one stage (the applied decision or a shadow run)
     * with one action, and how their latest inspection came out.
     */
    public record StageOutcome(String version, String stage, String action, long packages, long failed, long passed,
                               long notInspected) {
    }

    /** The shadow runs of the period paired with their decisions ("results of running alongside"). */
    public record ShadowResults(String shadow, Instant from, Instant to, long shadows, long paired, long changed,
                                List<ActionChange> changes, List<ShadowCase> cases, List<StageOutcome> outcomes) {
    }

    // ----- advanced -----

    public record ScanRow(String node, String folder, Instant scannedAt, int documents, int registered,
                          List<PromptVersionFolderScanner.Unregistered> errors) {
    }

    /** The document folder: its setting, whether it is read, the latest reads per node, and its latest version. */
    public record FolderView(String setting, boolean enabled, List<ScanRow> scans, VersionRow lastRegistered) {
    }

    public record HistoryRow(Instant at, String actor, String action, String version, String reason) {
    }

    public record RollbackRow(String executionKey, String from, String to, String actor, String reason,
                              boolean emergency, String status, LocalDateTime executedAt, String approvedBy,
                              LocalDateTime approvedAt) {
    }

    /**
     * The advanced screen.
     *
     * @param rollbackTargets the numbers of the versions an emergency rollback may go to now, the newest first
     * @param rollbackRefusal why there is no emergency rollback now, whatever the target; null when there can be one
     */
    public record AdvancedView(String scope, String prompt, boolean decisionPrompt, boolean writable, FolderView folder,
                               Running running, String current, List<VersionRow> versions, List<HistoryRow> history,
                               List<RollbackRow> rollbacks, List<Integer> rollbackTargets, String rollbackRefusal,
                               List<Integer> canaryPercents, List<Integer> shadowPercents) {
    }
}
