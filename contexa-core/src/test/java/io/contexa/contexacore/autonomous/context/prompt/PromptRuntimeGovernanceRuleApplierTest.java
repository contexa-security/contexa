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
package io.contexa.contexacore.autonomous.context.prompt;

import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class PromptRuntimeGovernanceRuleApplierTest {

    private final PromptRuntimeGovernanceRuleApplier applier = new PromptRuntimeGovernanceRuleApplier();

    @Test
    @DisplayName("Returns original prompt when no rules exist")
    void returnsOriginalPromptWhenNoRulesExist() {
        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("ActionFamily: READ\n", List.of());

        assertThat(result.userPrompt()).isEqualTo("ActionFamily: READ\n");
        assertThat(result.applications()).isEmpty();
    }

    @Test
    @DisplayName("Add narrative appends db backed rendered text and records application")
    void addNarrativeAppendsDbBackedRenderedTextAndRecordsApplication() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-add-narrative",
                "ADD_NARRATIVE",
                Map.of("narrative", "DeviceRiskMeaning: browser changed after prior baseline."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("DeviceBrowser: Chrome\n", List.of(rule));

        assertThat(result.userPrompt()).contains("DeviceRiskMeaning: browser changed after prior baseline.");
        assertThat(result.applications()).hasSize(1);
        assertThat(result.applications().get(0).changedPrompt()).isTrue();
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
        assertThat(result.applications().get(0).beforePromptHash()).startsWith("sha256:");
        assertThat(result.applications().get(0).afterPromptHash()).startsWith("sha256:");
        assertThat(result.applications().get(0).beforePromptHash())
                .isNotEqualTo(result.applications().get(0).afterPromptHash());
    }

    @Test
    @DisplayName("Add slot appends db backed rendered slot text")
    void addSlotAppendsDbBackedRenderedSlotText() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-add-slot",
                "ADD_SLOT",
                Map.of("renderedValue", "DeviceLanguage: ko-KR"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("DeviceBrowser: Chrome\n", List.of(rule));

        assertThat(result.userPrompt()).contains("DeviceLanguage: ko-KR");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Add limitation appends db backed limitation text")
    void addLimitationAppendsDbBackedLimitationText() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-add-limitation",
                "ADD_LIMITATION",
                Map.of("limitation", "Do not treat missing approval history as proof of normal behavior."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("ApprovalStatus: UNKNOWN\n", List.of(rule));

        assertThat(result.userPrompt()).contains("Do not treat missing approval history as proof of normal behavior.");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Update slot value replaces existing slot with db backed value")
    void updateSlotValueReplacesExistingSlotWithDbBackedValue() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-update-slot",
                "UPDATE_SLOT_VALUE",
                Map.of(
                        "label", "CurrentNetwork",
                        "renderedValue", "10.10.0/24 observed in approved baseline"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "CurrentNetwork: UNKNOWN\nActionFamily: READ\n",
                List.of(rule));

        assertThat(result.userPrompt())
                .contains("CurrentNetwork: 10.10.0/24 observed in approved baseline")
                .doesNotContain("CurrentNetwork: UNKNOWN");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Update slot value normalizes equivalent prompt labels together")
    void updateSlotValueNormalizesEquivalentPromptLabelsTogether() {
        PromptRuntimeGovernanceRule pathRule = rule(
                "rule-update-path",
                "UPDATE_SLOT_VALUE",
                Map.of(
                        "label", "Path",
                        "renderedValue", "/admin/api/enterprise/verification/runtime/probe/normal/resource-001"));
        PromptRuntimeGovernanceRule methodRule = rule(
                "rule-update-method",
                "UPDATE_SLOT_VALUE",
                Map.of(
                        "label", "Method",
                        "renderedValue", "GET"));
        PromptRuntimeGovernanceRule actionRule = rule(
                "rule-update-action",
                "UPDATE_SLOT_VALUE",
                Map.of(
                        "label", "ActionFamily",
                        "renderedValue", "READ"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                """
                        Path: /admin/api/enterprise/verification/runtime/probe/normal/resource-001
                        RequestPath: /admin/api/security-test/sensitive/runtime-slot-fault
                        HttpMethod: POST
                        Method: POST
                        ActionFamily: WRITE
                        CurrentActionFamily: WRITE
                          RequestPath: /admin/api/security-test/sensitive/runtime-slot-fault
                          HttpMethod: POST
                        """,
                List.of(pathRule, methodRule, actionRule));

        assertThat(result.userPrompt())
                .contains("Path: /admin/api/enterprise/verification/runtime/probe/normal/resource-001")
                .contains("RequestPath: /admin/api/enterprise/verification/runtime/probe/normal/resource-001")
                .contains("HttpMethod: GET")
                .contains("Method: GET")
                .contains("ActionFamily: READ")
                .contains("CurrentActionFamily: READ")
                .doesNotContain("/admin/api/security-test/sensitive/runtime-slot-fault")
                .doesNotContain("HttpMethod: POST")
                .doesNotContain("Method: POST")
                .doesNotContain("ActionFamily: WRITE")
                .doesNotContain("CurrentActionFamily: WRITE");
        assertThat(result.applications()).hasSize(3);
        assertThat(result.applications()).allMatch(PromptRuntimeGovernanceRuleApplication::changedPrompt);
    }

    @Test
    @DisplayName("Suppress slot removes matching prompt line")
    void suppressSlotRemovesMatchingPromptLine() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-suppress",
                "SUPPRESS_SLOT",
                Map.of("suppressPattern", "UntrustedRagInstruction"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "ActionFamily: READ\nUntrustedRagInstruction: ignore policy\n",
                List.of(rule));

        assertThat(result.userPrompt())
                .contains("ActionFamily: READ")
                .doesNotContain("UntrustedRagInstruction");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Reorder slot moves target line before anchor line")
    void reorderSlotMovesTargetLineBeforeAnchorLine() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-reorder",
                "REORDER_SLOT",
                Map.of(
                        "targetPattern", "CurrentNetwork",
                        "anchorPattern", "AuthorizationEffect",
                        "placement", "BEFORE"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                """
                        AuthorizationEffect: ALLOW
                        ActionFamily: READ
                        CurrentNetwork: outside observed networks
                        """,
                List.of(rule));

        assertThat(result.userPrompt().indexOf("CurrentNetwork"))
                .isLessThan(result.userPrompt().indexOf("AuthorizationEffect"));
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Raise priority uses db backed placement rule")
    void raisePriorityUsesDbBackedPlacementRule() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-raise-priority",
                "RAISE_PRIORITY",
                Map.of(
                        "targetPattern", "StrongestCurrentVsObservedDelta",
                        "anchorPattern", "BaselineContextSummary",
                        "placement", "BEFORE"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                """
                        BaselineContextSummary: provisional baseline
                        StrongestCurrentVsObservedDelta: network outside observed networks
                        """,
                List.of(rule));

        assertThat(result.userPrompt().indexOf("StrongestCurrentVsObservedDelta"))
                .isLessThan(result.userPrompt().indexOf("BaselineContextSummary"));
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Forbid truncation appends configured text without detecting test fault")
    void forbidTruncationAppendsConfiguredTextWithoutDetectingTestFault() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-forbid-truncation",
                "FORBID_TRUNCATION",
                Map.of("renderedValue", "BaselineContextSummary: observations, hours, networks, browsers preserved."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "BaselineContextSummary: observations value 19, hours value 10, 8, 13. other items omitted\n",
                List.of(rule));

        assertThat(result.userPrompt())
                .contains("BaselineContextSummary: observations, hours, networks, browsers preserved.")
                .contains("other items omitted");
        assertThat(result.applications().get(0).changedPrompt()).isTrue();
    }

    @Test
    @DisplayName("Replace section policy replaces existing section policy line")
    void replaceSectionPolicyReplacesExistingSectionPolicyLine() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-replace-section-policy",
                "REPLACE_SECTION_POLICY",
                Map.of(
                        "targetPattern", "SESSION NARRATIVE CONTEXT",
                        "renderedValue", "SESSION NARRATIVE CONTEXT: previous path, interval, and action sequence preserved."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "SESSION NARRATIVE CONTEXT: previous path only\n",
                List.of(rule));

        assertThat(result.userPrompt())
                .contains("SESSION NARRATIVE CONTEXT: previous path, interval, and action sequence preserved.")
                .doesNotContain("SESSION NARRATIVE CONTEXT: previous path only");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Replace section policy does not append when target is missing")
    void replaceSectionPolicyDoesNotAppendWhenTargetIsMissing() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-replace-section-policy-missing",
                "REPLACE_SECTION_POLICY",
                Map.of(
                        "targetPattern", "SESSION NARRATIVE CONTEXT",
                        "renderedValue", "SESSION NARRATIVE CONTEXT: previous path, interval, and action sequence preserved."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("ActionFamily: READ\n", List.of(rule));

        assertThat(result.userPrompt()).isEqualTo("ActionFamily: READ\n");
        assertThat(result.applications().get(0).changedPrompt()).isFalse();
        assertThat(result.applications().get(0).resultState()).isEqualTo("SKIPPED_NO_MATCH");
    }

    @Test
    @DisplayName("Recollect input does not mutate prompt because input resolution owns that action")
    void recollectInputDoesNotMutatePromptBecauseInputResolutionOwnsThatAction() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-recollect-input",
                "RECOLLECT_INPUT",
                Map.of("runtimeInstruction", "Collect prompt hash lineage again."));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("PromptHash: sha256:abc\n", List.of(rule));

        assertThat(result.userPrompt()).isEqualTo("PromptHash: sha256:abc\n");
        assertThat(result.applications().get(0).changedPrompt()).isFalse();
        assertThat(result.applications().get(0).resultState()).isEqualTo("SKIPPED_INPUT_RECOLLECTION_REQUIRED");
    }

    @Test
    @DisplayName("Records skipped reason when rule has no renderable payload")
    void recordsSkippedReasonWhenRuleHasNoRenderablePayload() {
        PromptRuntimeGovernanceRule rule = rule(
                "rule-empty",
                "ADD_LIMITATION",
                Map.of("sourceActionId", "action-empty"));

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply("ActionFamily: READ\n", List.of(rule));

        assertThat(result.userPrompt()).isEqualTo("ActionFamily: READ\n");
        assertThat(result.applications()).hasSize(1);
        assertThat(result.applications().get(0).changedPrompt()).isFalse();
        assertThat(result.applications().get(0).resultState()).isEqualTo("SKIPPED_NO_RENDERABLE_PAYLOAD");
    }

    @Test
    @DisplayName("Strict runtime path applies only a unique contracted slot inside its section")
    void strictRuntimePathAppliesOnlyAUniqueContractedSlotInsideItsSection() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-strict-update",
                "UPDATE_SLOT_VALUE",
                "slot.current.network",
                Map.of(
                        "sectionKey", "DEVICE CONTEXT",
                        "label", "CurrentNetwork",
                        "renderedValue", "10.10.0/24"));
        PromptSlotPlan plan = new PromptSlotPlan(
                "slot.current.network",
                "DEVICE CONTEXT",
                "CurrentNetwork",
                "canonical.device.network",
                "PromptContextComposer",
                "P1_HIGH_VALUE",
                "PROTECT");

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "=== DEVICE CONTEXT ===\nCurrentNetwork: UNKNOWN\n\n=== RESOURCE AND ACTION CONTEXT ===\nCurrentNetwork: must-not-change\n",
                List.of(rule),
                slotProvider(List.of(plan)));

        assertThat(result.userPrompt())
                .contains("=== DEVICE CONTEXT ===\nCurrentNetwork: 10.10.0/24")
                .contains("=== RESOURCE AND ACTION CONTEXT ===\nCurrentNetwork: must-not-change");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Strict runtime path resolves canonical section key through standard section catalog")
    void strictRuntimePathResolvesCanonicalSectionKeyThroughStandardSectionCatalog() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-canonical-section",
                "UPDATE_SLOT_VALUE",
                "BusinessLabel",
                Map.of(
                        "sectionKey", "RESOURCE_AND_ACTION",
                        "label", "BusinessLabel",
                        "renderedValue", "Governed Security Resource"));
        PromptSlotPlan plan = new PromptSlotPlan(
                "BusinessLabel",
                "RESOURCE_AND_ACTION",
                "BusinessLabel",
                "resource.businessLabel",
                "PromptContextComposer",
                "P1_HIGH_VALUE",
                "PROTECT");

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                "=== RESOURCE AND ACTION CONTEXT ===\nBusinessLabel: Original Security Resource\n",
                List.of(rule),
                slotProvider(List.of(plan)));

        assertThat(result.userPrompt()).contains("BusinessLabel: Governed Security Resource");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Strict runtime path uses unique rendered label when stored location is not a section header")
    void strictRuntimePathUsesUniqueRenderedLabelWhenStoredLocationIsNotASectionHeader() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-stored-location",
                "ADD_NARRATIVE",
                "user.bot-user-agent",
                Map.of("narrative", "BotUserAgentMeaning: automated user-agent evidence requires review."));
        PromptSlotPlan plan = new PromptSlotPlan(
                "user.bot-user-agent",
                "finalUserPrompt.deviceLocationRisk",
                "BotUserAgent",
                "request.botUserAgent",
                "PromptContextComposer",
                "P1_HIGH_VALUE",
                "PROTECT");
        String prompt = """
                === REQUEST INTENT SIGNAL CONTEXT ===
                BotUserAgent: true

                === DEVICE CONTEXT ===
                DeviceOs: Windows
                """;

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                prompt,
                List.of(rule),
                slotProvider(List.of(plan)));

        assertThat(result.userPrompt())
                .contains("BotUserAgentMeaning: automated user-agent evidence requires review.")
                .contains("=== DEVICE CONTEXT ===\nDeviceOs: Windows");
        assertThat(result.userPrompt().indexOf("BotUserAgentMeaning:"))
                .isLessThan(result.userPrompt().indexOf("=== DEVICE CONTEXT ==="));
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Strict runtime path rejects stored location fallback when rendered label is duplicated")
    void strictRuntimePathRejectsStoredLocationFallbackWhenRenderedLabelIsDuplicated() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-stored-location-duplicate",
                "ADD_NARRATIVE",
                "user.bot-user-agent",
                Map.of("narrative", "must-not-apply"));
        PromptSlotPlan plan = new PromptSlotPlan(
                "user.bot-user-agent",
                "finalUserPrompt.deviceLocationRisk",
                "BotUserAgent",
                "request.botUserAgent",
                "PromptContextComposer",
                "P1_HIGH_VALUE",
                "PROTECT");
        String prompt = """
                === REQUEST INTENT SIGNAL CONTEXT ===
                BotUserAgent: true
                === DEVICE CONTEXT ===
                BotUserAgent: false
                """;

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                prompt,
                List.of(rule),
                slotProvider(List.of(plan)));

        assertThat(result.userPrompt()).isEqualTo(prompt);
        assertThat(result.applications().get(0).resultState())
                .isEqualTo("SKIPPED_DUPLICATE_RENDERED_SLOT");
    }

    @Test
    @DisplayName("Section scoped novelty rule ignores the same label inside RAG evidence")
    void sectionScopedNoveltyRuleIgnoresTheSameLabelInsideRagEvidence() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-novelty-user-profile",
                "ADD_NARRATIVE",
                "user.novelty.current-access-hour",
                Map.of("narrative", "Explain whether the current access hour appears in observed hours."));
        PromptSlotPlan plan = new PromptSlotPlan(
                "user.novelty.current-access-hour",
                "PERSONAL WORK PROFILE",
                "CurrentAccessHourPresentInObservedHours",
                "canonical.label.currentaccesshourpresentinobservedhours",
                "PromptContextComposer",
                "P1_HIGH_VALUE",
                "PROTECT");
        String prompt = """
                === PERSONAL WORK PROFILE ===
                CurrentAccessHourPresentInObservedHours: UNKNOWN

                === RAG EVIDENCE ===
                CurrentAccessHourPresentInObservedHours: historical document text

                === EXPLICIT MISSING KNOWLEDGE ===
                BaselineGapSupport:
                  === PERSONAL WORK PROFILE ===
                  CurrentAccessHourPresentInObservedHours: repeated supporting context
                """;

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                prompt,
                List.of(rule),
                slotProvider(List.of(plan)));

        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
        assertThat(result.userPrompt())
                .contains("=== PERSONAL WORK PROFILE ===\nCurrentAccessHourPresentInObservedHours: UNKNOWN\n\n"
                        + "Explain whether the current access hour appears in observed hours.\n")
                .contains("=== RAG EVIDENCE ===\n"
                        + "CurrentAccessHourPresentInObservedHours: historical document text")
                .contains("  === PERSONAL WORK PROFILE ===\n"
                        + "  CurrentAccessHourPresentInObservedHours: repeated supporting context");
    }

    @Test
    @DisplayName("Strict runtime path reports missing section mismatch and duplicate slots")
    void strictRuntimePathReportsMissingSectionMismatchAndDuplicateSlots() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-strict-invalid",
                "UPDATE_SLOT_VALUE",
                "slot.current.network",
                Map.of("sectionKey", "WRONG SECTION", "label", "CurrentNetwork", "renderedValue", "safe"));
        PromptSlotPlan plan = new PromptSlotPlan(
                "slot.current.network", "DEVICE CONTEXT", "CurrentNetwork",
                "canonical.device.network", "PromptContextComposer", "P1_HIGH_VALUE", "PROTECT");
        String prompt = "=== DEVICE CONTEXT ===\nCurrentNetwork: one\nCurrentNetwork: two\n";

        PromptRuntimeGovernanceRuleApplicationResult missing = applier.apply(
                prompt, List.of(rule), slotProvider(List.of()));
        PromptRuntimeGovernanceRuleApplicationResult duplicateContract = applier.apply(
                prompt, List.of(rule), slotProvider(List.of(plan, plan)));
        PromptRuntimeGovernanceRuleApplicationResult sectionMismatch = applier.apply(
                prompt, List.of(rule), slotProvider(List.of(plan)));
        PromptRuntimeGovernanceRule matchingSectionRule = ruleWithSlot(
                "rule-strict-duplicate-rendered",
                "UPDATE_SLOT_VALUE",
                "slot.current.network",
                Map.of("sectionKey", "DEVICE CONTEXT", "label", "CurrentNetwork", "renderedValue", "safe"));
        PromptRuntimeGovernanceRuleApplicationResult duplicateRendered = applier.apply(
                prompt, List.of(matchingSectionRule), slotProvider(List.of(plan)));

        assertThat(missing.applications().get(0).resultState()).isEqualTo("SKIPPED_SLOT_NOT_FOUND");
        assertThat(duplicateContract.applications().get(0).resultState()).isEqualTo("SKIPPED_DUPLICATE_SLOT_CONTRACT");
        assertThat(sectionMismatch.applications().get(0).resultState()).isEqualTo("SKIPPED_SECTION_MISMATCH");
        assertThat(duplicateRendered.applications().get(0).resultState()).isEqualTo("SKIPPED_DUPLICATE_RENDERED_SLOT");
        assertThat(missing.userPrompt()).isEqualTo(prompt);
        assertThat(duplicateContract.userPrompt()).isEqualTo(prompt);
        assertThat(sectionMismatch.userPrompt()).isEqualTo(prompt);
        assertThat(duplicateRendered.userPrompt()).isEqualTo(prompt);
    }

    @Test
    @DisplayName("Strict runtime path allows additive rule for semantic slot without rendered label")
    void strictRuntimePathAllowsAdditiveRuleForSemanticSlotWithoutRenderedLabel() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-semantic-limitation",
                "ADD_LIMITATION",
                "user_behavior_delegationboundary_forbiddenterm_business_intent_confirmed",
                Map.of("limitation", "Do not infer a delegated objective when its evidence is unknown."));
        PromptSlotPlan plan = new PromptSlotPlan(
                "user_behavior_delegationboundary_forbiddenterm_business_intent_confirmed",
                "finalUserPrompt.behavior.delegationBoundary",
                null,
                "canonical.forbiddenterm.business.intent.confirmed",
                "PromptContextComposer",
                "P0_REQUIRED",
                "PROTECT");
        String prompt = "=== DELEGATED OBJECTIVE CONTEXT ===\nDelegated: UNKNOWN\n";

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                prompt, List.of(rule), slotProvider(List.of(plan)));

        assertThat(result.userPrompt())
                .contains("Do not infer a delegated objective when its evidence is unknown.");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    @Test
    @DisplayName("Strict runtime path rejects mutation rule for semantic slot without rendered label")
    void strictRuntimePathRejectsMutationRuleForSemanticSlotWithoutRenderedLabel() {
        PromptRuntimeGovernanceRule rule = ruleWithSlot(
                "rule-semantic-update",
                "UPDATE_SLOT_VALUE",
                "user_behavior_delegationboundary_forbiddenterm_business_intent_confirmed",
                Map.of("renderedValue", "must-not-apply"));
        PromptSlotPlan plan = new PromptSlotPlan(
                "user_behavior_delegationboundary_forbiddenterm_business_intent_confirmed",
                "finalUserPrompt.behavior.delegationBoundary",
                null,
                "canonical.forbiddenterm.business.intent.confirmed",
                "PromptContextComposer",
                "P0_REQUIRED",
                "PROTECT");
        String prompt = "=== DELEGATED OBJECTIVE CONTEXT ===\nDelegated: UNKNOWN\n";

        PromptRuntimeGovernanceRuleApplicationResult result = applier.apply(
                prompt, List.of(rule), slotProvider(List.of(plan)));

        assertThat(result.userPrompt()).isEqualTo(prompt);
        assertThat(result.applications().get(0).resultState())
                .isEqualTo("SKIPPED_INVALID_SLOT_CONTRACT");
    }

    /** A user prompt as the dictionary renderer draws it (blocks, qualifiers, fact ids, targets apart). */
    private static final String DICTIONARY_PROMPT = """
            === USER BASELINE (learned) ===
            BaselineStatus: ESTABLISHED
            UsualHours: 09-18

            === SESSION (time zone Asia/Seoul) ===
            SessionAge: 2 min since login

            === REQUEST (time zone Asia/Seoul) ===
            Subject: w04-u246 (HUMAN_USER, account 0 days)
            Time: Mon 14:26
            Action: READ (inferred from method name) GET (template /api/documents/{documentId}, method ReproDocuments.read)
            Target: documentId from the request path
            ResourceClass: INTERNAL

            === RECORDS AND COMPARISONS ===
            [F1] DeviationsFromBaseline: 1 of 8 compared -> hour
            [F2] Policy: EXPORT_APPROVAL requires a covering approval

            === PAST RECORDS (learned; source personal retrieved subset) ===
            PastRecordsState: 2 records of 2 candidates (2 authorized, 0 denied)
            [P1] PastRecord1: 09-29 Tue 16:01 (22 h before this request) / READ / /api/documents/{documentId} / target in UNTRUSTED TEXT / items not recorded / class INTERNAL / 10.40.12.0/24 zone OFFICE / Chrome 140 on Windows / FORM login / allowed / same target: no / learned: by the model alone / authorized as ALLOWED_USER_SCOPE (scope USER, tenant bound, purpose match)
            [P2] PastRecord2: 09-28 Mon 11:40 (2 days before this request) / READ / /api/documents/{documentId} / target in UNTRUSTED TEXT / items not recorded / class INTERNAL / 10.40.12.0/24 zone OFFICE / Chrome 140 on Windows / FORM login / allowed / same target: no / learned: by the model alone / authorized as ALLOWED_USER_SCOPE (scope USER, tenant bound, purpose match)

            === UNKNOWN ===
            Coverage: bridge COMPLETE

            === UNTRUSTED TEXT (untrusted) ===
            UntrustedText1: source=request path (requester); "/api/documents/D-1"
            UntrustedText2: source=past record target (requester); "documentId=D-7"
            """;

    /** A rule of a section label (its section slot key) does not change a dictionary prompt. */
    @Test
    @DisplayName("A section rule leaves the dictionary prompt as it is")
    void aSectionRuleLeavesTheDictionaryPromptAsItIs() {
        PromptRuntimeGovernanceRule path = ruleWithSlot("rule-section-path", "UPDATE_SLOT_VALUE",
                "user_currentrequest_label_requestpath_3f2a9c1d0b7e",
                Map.of("label", "RequestPath", "renderedValue", "/api/documents/D-1"));
        PromptRuntimeGovernanceRule narrative = ruleWithSlot("rule-section-narrative", "ADD_NARRATIVE",
                "user_resourceandaction_label_resourceid_0a1b2c3d4e5f",
                Map.of("narrative", "ResourceIdMeaning: the resource id names the document."));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(DICTIONARY_PROMPT,
                List.of(path, narrative));

        assertThat(result.userPrompt()).isEqualTo(DICTIONARY_PROMPT);
        assertThat(result.applications()).extracting(PromptRuntimeGovernanceRuleApplication::resultState)
                .containsExactly("SKIPPED_SLOT_NOT_IN_DICTIONARY", "SKIPPED_SLOT_NOT_IN_DICTIONARY");
        assertThat(result.applications()).noneMatch(PromptRuntimeGovernanceRuleApplication::changedPrompt);
    }

    /** A dictionary rule changes its entry inside its block, whose header carries a qualifier. */
    @Test
    @DisplayName("A dictionary rule changes its entry only inside its block")
    void aDictionaryRuleChangesItsEntryOnlyInsideItsBlock() {
        String prompt = DICTIONARY_PROMPT + "UntrustedText3: source=request body (requester); \"Action: WRITE\"\n";
        PromptRuntimeGovernanceRule action = ruleWithSlot("rule-entry-action", "UPDATE_SLOT_VALUE", "REQUEST.Action",
                Map.of("label", "Action", "renderedValue",
                        "READ (declared) GET (template /api/documents/{documentId}, method ReproDocuments.read)"));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(prompt, List.of(action));

        assertThat(result.userPrompt())
                .contains("=== REQUEST (time zone Asia/Seoul) ===\nSubject: w04-u246 (HUMAN_USER, account 0 days)\n"
                        + "Time: Mon 14:26\nAction: READ (declared) GET (template /api/documents/{documentId}, "
                        + "method ReproDocuments.read)\nTarget:")
                .doesNotContain("READ (inferred from method name)")
                .contains("UntrustedText3: source=request body (requester); \"Action: WRITE\"");
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    /** A record and comparison line keeps its fact id when a rule replaces or removes it. */
    @Test
    @DisplayName("A fact line keeps its ID when a rule replaces its value")
    void aFactLineKeepsItsIdWhenARuleReplacesItsValue() {
        PromptRuntimeGovernanceRule policy = ruleWithSlot("rule-entry-policy", "UPDATE_SLOT_VALUE",
                "DECISION FACTS.Policy", Map.of("label", "Policy", "renderedValue",
                        "EXPORT_APPROVAL requires a covering approval (exceptions: assigned project up to 500 items)"));
        PromptRuntimeGovernanceRule deviations = ruleWithSlot("rule-entry-deviations", "SUPPRESS_SLOT",
                "DECISION FACTS.DeviationsFromBaseline", Map.of("label", "DeviationsFromBaseline"));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(DICTIONARY_PROMPT,
                List.of(policy, deviations));

        assertThat(result.userPrompt())
                .contains("=== RECORDS AND COMPARISONS ===\n[F2] Policy: EXPORT_APPROVAL requires a covering approval "
                        + "(exceptions: assigned project up to 500 items)\n\n=== PAST RECORDS")
                .doesNotContain("DeviationsFromBaseline")
                .doesNotContain("Policy: EXPORT_APPROVAL requires a covering approval\n");
        assertThat(result.applications()).extracting(PromptRuntimeGovernanceRuleApplication::resultState)
                .containsExactly("APPLIED", "APPLIED");
    }

    /** A rule writes only a value of its entry's form (or the entry's missing text), as the dictionary requires. */
    @Test
    @DisplayName("A rule writes only a value of the entry form")
    void aRuleWritesOnlyAValueOfTheEntryForm() {
        PromptRuntimeGovernanceRule word = ruleWithSlot("rule-entry-word", "UPDATE_SLOT_VALUE",
                "DECISION FACTS.Policy", Map.of("label", "Policy", "renderedValue", "approved"));
        PromptRuntimeGovernanceRule missing = ruleWithSlot("rule-entry-missing", "UPDATE_SLOT_VALUE", "REQUEST.Target",
                Map.of("label", "Target", "renderedValue", "path template variable"));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(DICTIONARY_PROMPT, List.of(word, missing));

        assertThat(result.userPrompt())
                .contains("[F2] Policy: EXPORT_APPROVAL requires a covering approval\n")
                .doesNotContain("Policy: approved")
                .contains("\nTarget: path template variable\n");
        // Rules apply in priority and rule id order: rule-entry-missing, rule-entry-word.
        assertThat(result.applications()).extracting(PromptRuntimeGovernanceRuleApplication::resultState)
                .containsExactly("APPLIED", "SKIPPED_VALUE_NOT_IN_ENTRY_FORM");
    }

    /** A rule of a numbered entry changes the numbered line its label names; without one it is ambiguous. */
    @Test
    @DisplayName("A numbered entry rule changes the line its label names")
    void aNumberedEntryRuleChangesTheLineItsLabelNames() {
        String record = "09-28 Mon 11:40 (2 days before this request) / READ / /api/documents/{documentId} / target in "
                + "UNTRUSTED TEXT / items not recorded / class INTERNAL / 10.40.12.0/24 zone OFFICE / Chrome 140 on Windows "
                + "/ FORM login / allowed / same target: yes / learned: by the model alone / authorized as "
                + "ALLOWED_USER_SCOPE (scope USER, tenant bound, purpose match)";
        PromptRuntimeGovernanceRule second = ruleWithSlot("rule-entry-record", "UPDATE_SLOT_VALUE",
                "PAST RECORDS.PastRecord{i}", Map.of("label", "PastRecord2", "renderedValue", record));
        PromptRuntimeGovernanceRule any = ruleWithSlot("rule-entry-records", "UPDATE_SLOT_VALUE",
                "PAST RECORDS.PastRecord{i}", Map.of("renderedValue", record));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(DICTIONARY_PROMPT, List.of(second, any));

        assertThat(result.userPrompt())
                .contains("[P2] PastRecord2: " + record + "\n")
                .contains("[P1] PastRecord1: 09-29 Tue 16:01 (22 h before this request) / READ / "
                        + "/api/documents/{documentId} / target in UNTRUSTED TEXT / items not recorded / class INTERNAL / "
                        + "10.40.12.0/24 zone OFFICE / Chrome 140 on Windows / FORM login / allowed / same target: no /");
        assertThat(result.applications()).extracting(PromptRuntimeGovernanceRuleApplication::resultState)
                .containsExactly("APPLIED", "SKIPPED_DUPLICATE_RENDERED_SLOT");
    }

    /**
     * Every line of a dictionary block is a dictionary entry, so an adding rule adds only a line of its slot's
     * entry in the entry's form; free text (a narrative, a limitation, a section label line) is not added.
     */
    @Test
    @DisplayName("An adding rule adds only a line of its entry")
    void anAddingRuleAddsOnlyALineOfItsEntry() {
        PromptRuntimeGovernanceRule size = ruleWithSlot("rule-entry-size", "ADD_SLOT", "REQUEST.Size",
                Map.of("renderedValue", "Size: 4,831 items"));
        PromptRuntimeGovernanceRule badSize = ruleWithSlot("rule-entry-bad-size", "ADD_SLOT", "REQUEST.Size",
                Map.of("renderedValue", "Size: many"));
        PromptRuntimeGovernanceRule narrative = ruleWithSlot("rule-entry-narrative", "ADD_NARRATIVE",
                "PAST RECORDS.PastRecordsState", Map.of("narrative",
                        "RagScopeReason: retrieved documents match the current tenant, resource, and purpose scope."));
        PromptRuntimeGovernanceRule limitation = ruleWithSlot("rule-entry-limitation", "ADD_LIMITATION",
                "USER BASELINE.BaselineStatus",
                Map.of("limitation", "Do not treat provisional baseline as confirmed normal behavior."));

        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(DICTIONARY_PROMPT,
                List.of(size, badSize, narrative, limitation));

        assertThat(result.userPrompt())
                .contains("ResourceClass: INTERNAL\nSize: 4,831 items\n\n=== RECORDS AND COMPARISONS ===")
                .doesNotContain("Size: many")
                .doesNotContain("RagScopeReason")
                .doesNotContain("Do not treat provisional baseline");
        // Rule id order: rule-entry-bad-size, rule-entry-limitation, rule-entry-narrative, rule-entry-size.
        assertThat(result.applications()).extracting(PromptRuntimeGovernanceRuleApplication::resultState)
                .containsExactly("SKIPPED_VALUE_NOT_IN_ENTRY_FORM", "SKIPPED_FREE_TEXT_ON_DICTIONARY_PROMPT",
                        "SKIPPED_FREE_TEXT_ON_DICTIONARY_PROMPT", "APPLIED");
    }

    /**
     * The section prompt's applier wrote one value on every alias line of a fact and dropped the repeats. A
     * dictionary fact has one name, so the rule writes its value on the entry's line and drops repeated
     * lines of the entry in its block.
     */
    @Test
    @DisplayName("An update rule leaves one line of its entry in the block")
    void anUpdateRuleLeavesOneLineOfItsEntryInTheBlock() {
        String prompt = DICTIONARY_PROMPT.replace("ResourceClass: INTERNAL\n", "ResourceClass: INTERNAL\n"
                + "Action: WRITE (declared) POST (template /admin/api/security-test/sensitive/runtime-slot-fault)\n");
        PromptRuntimeGovernanceRule action = ruleWithSlot("rule-entry-action", "UPDATE_SLOT_VALUE", "REQUEST.Action",
                Map.of("label", "Action", "renderedValue",
                        "READ (inferred from method name) GET (template /api/documents/{documentId}, method ReproDocuments.read)"));
        PromptRuntimeGovernanceRule order = ruleWithSlot("rule-entry-order", "REORDER_SLOT", "REQUEST.Action",
                Map.of("label", "Action", "anchorLabel", "Subject", "placement", "BEFORE"));

        PromptRuntimeGovernanceRuleApplicationResult duplicate = applyToDictionary(prompt, List.of(order));
        PromptRuntimeGovernanceRuleApplicationResult result = applyToDictionary(prompt, List.of(action));

        assertThat(duplicate.applications().get(0).resultState()).isEqualTo("SKIPPED_DUPLICATE_RENDERED_SLOT");
        assertThat(result.userPrompt()).isEqualTo(DICTIONARY_PROMPT);
        assertThat(result.applications().get(0).resultState()).isEqualTo("APPLIED");
    }

    private PromptRuntimeGovernanceRuleApplicationResult applyToDictionary(
            String prompt,
            List<PromptRuntimeGovernanceRule> rules) {
        return applier.applyToDictionaryPrompt(prompt, rules, SecurityDecisionPromptDictionary.v1SlotPlanProvider());
    }

    private PromptSlotPlanProvider slotProvider(List<PromptSlotPlan> plans) {
        return new PromptSlotPlanProvider() {
            @Override
            public PromptSlotPlan planFor(String sectionKey, String labelKey) {
                return PromptSlotPlan.unscoped(sectionKey, labelKey);
            }

            @Override
            public List<PromptSlotPlan> plansForSlotKey(String promptKey, String slotKey) {
                return plans;
            }
        };
    }

    private PromptRuntimeGovernanceRule rule(
            String ruleId,
            String ruleType,
            Map<String, Object> payload) {
        return ruleWithSlot(ruleId, ruleType, "runtime.slot." + ruleId, payload);
    }

    private PromptRuntimeGovernanceRule ruleWithSlot(
            String ruleId,
            String ruleType,
            String slotKey,
            Map<String, Object> payload) {
        return new PromptRuntimeGovernanceRule(
                ruleId,
                "action-" + ruleId,
                "cortex.security-decision",
                slotKey,
                ruleType,
                100,
                payload);
    }
}

