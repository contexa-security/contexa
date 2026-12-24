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

import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.prompt.PromptBlock;
import io.contexa.contexacore.autonomous.context.prompt.PromptDictionaryEntry;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * v1.0: the v1.0 dictionary is the v21 dictionary with the facts of v19 and v20 the v21 lines did
 * not state, each in its place; its values fit their forms; the v1.0 system text is the v21 judgment with the reading
 * and honesty sentences of v19 and v20, and the decision rules only in the variants that have them.
 */
class SecurityDecisionV1BundleTest {

    /** Each v1.0 entry and the v21 entry it comes right after. */
    private static final Map<String, String> PLACES = Map.ofEntries(
            Map.entry("REQUEST.TargetType", "REQUEST.TargetScope"),
            Map.entry("REQUEST.NetworkZone", "REQUEST.Network"),
            Map.entry("SESSION.BurstPattern", "SESSION.RecentRequests"),
            Map.entry("SESSION.RecentDecisionCounts", "SESSION.RequestsInSession"),
            Map.entry("DECISION_FACTS.SeenCombination", "DECISION_FACTS.SameAsBaseline"),
            Map.entry("DECISION_FACTS.RecordsLookedUp", "DECISION_FACTS.Policy"),
            Map.entry("DECISION_FACTS.ScopeDenied", "DECISION_FACTS.RoleScope"),
            Map.entry("DECISION_FACTS.ScopeHabits", "DECISION_FACTS.ScopeDenied"),
            Map.entry("DECISION_FACTS.TenantMatch", "DECISION_FACTS.DataConflicts"),
            Map.entry("DECISION_FACTS.VerifiedSignal", "DECISION_FACTS.ClientSignals"),
            Map.entry("DECISION_FACTS.CohortBands", "DECISION_FACTS.PeerCohort"),
            Map.entry("DECISION_FACTS.DelegationControls", "DECISION_FACTS.ArgumentOrigin"),
            Map.entry("PAST_RECORDS.PastRecordsPermission", "PAST_RECORDS.PastRecordsState"),
            Map.entry("PAST_RECORDS.SimilarCase{i}", "PAST_RECORDS.PastRecord{i}"));

    @Test
    void theV1DictionaryIsTheV21DictionaryWithEachAddedFactInItsPlace() {
        List<String> v21 = keys(SecurityDecisionPromptDictionary.V21_ENTRIES);
        List<String> v1 = keys(SecurityDecisionPromptDictionary.V1_ENTRIES);

        assertThat(v1).hasSize(v21.size() + PLACES.size());
        assertThat(v1.stream().filter(v21::contains).toList()).containsExactlyElementsOf(v21);
        PLACES.forEach((added, after) -> assertThat(v1.indexOf(added)).as(added).isEqualTo(v1.indexOf(after) + 1));
    }

    @Test
    void theRulesDictionaryAddsTheTwoConclusionsTheDecisionRulesRead() {
        List<String> v1 = keys(SecurityDecisionPromptDictionary.V1_ENTRIES);
        List<String> rules = keys(SecurityDecisionPromptDictionary.V1_RULES_ENTRIES);

        assertThat(rules).hasSize(v1.size() + 2);
        assertThat(rules.indexOf("DECISION_FACTS.PolicySatisfied")).isEqualTo(rules.indexOf("DECISION_FACTS.Policy") + 1);
        assertThat(rules.indexOf("DECISION_FACTS.DeviationsExplained"))
                .isEqualTo(rules.indexOf("DECISION_FACTS.DeviationsFromBaseline") + 1);
        assertThat(v1).doesNotContain("DECISION_FACTS.PolicySatisfied", "DECISION_FACTS.DeviationsExplained");
        assertThat(SecurityDecisionPromptDictionary.contentDigestV1())
                .isNotEqualTo(SecurityDecisionPromptDictionary.contentDigestV1Rules())
                .isNotEqualTo(SecurityDecisionPromptDictionary.contentDigestV21());
    }

    @Test
    void theRecordsLookedUpLineTellsARecordNotLookedUpFromOneLookedUpAndNotFound() {
        CanonicalSecurityContext.FrictionProfile friction = new CanonicalSecurityContext.FrictionProfile();
        friction.setCheckedRecordKinds(List.of("TICKET"));

        String line = V1LineValues.recordsLookedUp(friction);

        assertThat(line).isEqualTo("approvals not looked up; tickets looked up, none found; assignment not looked up;"
                + " on-call not looked up; travel not looked up; access history not looked up");
        assertFits("DECISION_FACTS", "RecordsLookedUp", line);
        assertThat(V1LineValues.recordsLookedUp(null)).isNull();
    }

    @Test
    @DisplayName("An answer that the person has no assignment, duty or work history is not counted as a record found")
    void anAnswerThatThePersonHasNoneIsNotCountedAsARecordFound() {
        CanonicalSecurityContext.FrictionProfile friction = new CanonicalSecurityContext.FrictionProfile();
        friction.setCheckedRecordKinds(List.of("ASSIGNMENT", "ON_CALL"));
        friction.setAssignment(CanonicalSecurityContext.AssignmentRecord.builder().target("HX-310").assigned(false).build());
        friction.setOnCall(CanonicalSecurityContext.OnCallRecord.builder().onCall(false).build());
        // A host that states an answer without naming the kind as looked up did look it up.
        friction.setAccessHistory(CanonicalSecurityContext.AccessHistoryRecord.builder().target("HX-310").days(0)
                .windowDays(30).build());

        assertThat(V1LineValues.recordsLookedUp(friction)).isEqualTo("approvals not looked up; tickets not looked up;"
                + " assignment looked up, none found; on-call looked up, none found; travel not looked up;"
                + " access history looked up, none found");

        friction.getAssignment().setAssigned(true);
        friction.getOnCall().setOnCall(true);
        friction.getAccessHistory().setDays(4);
        assertThat(V1LineValues.recordsLookedUp(friction)).isEqualTo("approvals not looked up; tickets not looked up;"
                + " assignment looked up, 1 found; on-call looked up, 1 found; travel not looked up;"
                + " access history looked up, 1 found");
    }

    @Test
    void theAddedDecisionFactsStateTheHostsFieldsInTheirForms() {
        CanonicalSecurityContext.RoleScopeProfile scope = new CanonicalSecurityContext.RoleScopeProfile();
        scope.setForbiddenResourceFamilies(List.of("PAYROLL", "BILLING"));
        scope.setForbiddenActionFamilies(List.of("EXPORT"));
        scope.setCurrentResourceFamily("CUSTOMER");
        scope.setCurrentActionFamily("export");
        scope.setActionFamilyDrift(true);
        scope.setNormalApprovalPatterns(List.of("manager sign-off"));

        String denied = V1LineValues.scopeDenied(scope);
        assertThat(denied).isEqualTo("denied categories PAYROLL, BILLING; category CUSTOMER in denied: no;"
                + " denied actions EXPORT; action export in denied: yes; host drift: category not stated, action yes");
        assertFits("DECISION_FACTS", "ScopeDenied", denied);
        assertFits("DECISION_FACTS", "ScopeHabits", V1LineValues.scopeHabits(scope));

        CanonicalSecurityContext.Delegation delegation = CanonicalSecurityContext.Delegation.builder()
                .approvalRequired(true).privilegedExportAllowed(false).build();
        String controls = V1LineValues.delegationControls(delegation);
        assertThat(controls).isEqualTo("approval required: yes; privileged export allowed: no");
        assertFits("DECISION_FACTS", "DelegationControls", controls);

        CanonicalSecurityContext tenants = new CanonicalSecurityContext();
        tenants.setActor(CanonicalSecurityContext.Actor.builder().tenantId("acme").build());
        tenants.getAttributes().put("tenantId", "beta");
        String tenantMatch = V1LineValues.tenantMatch(tenants);
        assertThat(tenantMatch).isEqualTo("actor tenant acme, request tenant beta: differ");
        assertFits("DECISION_FACTS", "TenantMatch", tenantMatch);
    }

    /**
     * A refusal is of a category with an action. The collector compared by refused pairs, so its answer stands: an
     * action refused on another category is in the list and yet not refused here, and the line says so.
     */
    @Test
    @DisplayName("The denied scope line follows the comparison by refused pairs and not the lists apart")
    void theDeniedScopeLineFollowsTheComparisonByRefusedPairs() {
        CanonicalSecurityContext.RoleScopeProfile scope = new CanonicalSecurityContext.RoleScopeProfile();
        scope.setForbiddenResourceFamilies(List.of("PAYROLL"));
        scope.setForbiddenActionFamilies(List.of("EXPORT", "READ"));
        scope.setCurrentResourceFamily("INVENTORY");
        scope.setCurrentActionFamily("READ");
        scope.setDeniedScopeComparedByPair(true);
        scope.setCurrentResourceFamilyInDeniedScope(false);
        scope.setCurrentActionFamilyInDeniedScope(false);

        assertThat(V1LineValues.scopeDenied(scope)).isEqualTo("denied categories PAYROLL; category INVENTORY in denied:"
                + " no; denied actions EXPORT, READ; action READ in denied: no (not refused with this category)");

        scope.setCurrentResourceFamily("PAYROLL");
        assertThat(V1LineValues.scopeDenied(scope)).contains(
                "category PAYROLL in denied: no (not refused with this action)");

        scope.setCurrentResourceFamilyInDeniedScope(true);
        scope.setCurrentActionFamilyInDeniedScope(true);
        assertThat(V1LineValues.scopeDenied(scope)).isEqualTo("denied categories PAYROLL; category PAYROLL in denied:"
                + " yes; denied actions EXPORT, READ; action READ in denied: yes");

        scope.setCurrentResourceFamilyInDeniedScope(null);
        scope.setCurrentActionFamilyInDeniedScope(null);
        String unknown = V1LineValues.scopeDenied(scope);
        assertThat(unknown).contains("category PAYROLL in denied: not known", "action READ in denied: not known");
        assertFits("DECISION_FACTS", "ScopeDenied", unknown);
    }

    @Test
    void aVerifiedSignalIsOnlyTheOneTheServerIssued() {
        CanonicalSecurityContext.Intent server = CanonicalSecurityContext.Intent.builder()
                .anomalySignal("credential stuffing confirmed")
                .anomalySignalSource(V1LineValues.TRUSTED_SIGNAL_SOURCE).build();
        CanonicalSecurityContext.Intent requester = CanonicalSecurityContext.Intent.builder()
                .anomalySignal("credential stuffing confirmed").anomalySignalSource("UNTRUSTED_REQUEST_HEADER").build();

        String verified = V1LineValues.verifiedSignal(server);

        assertThat(verified).isEqualTo("credential stuffing confirmed (server-issued verification input "
                + V1LineValues.TRUSTED_SIGNAL_SOURCE + ")");
        assertFits("DECISION_FACTS", "VerifiedSignal", verified);
        assertThat(V1LineValues.verifiedSignal(requester)).isNull();
    }

    @Test
    void theAddedSessionRequestAndPastRecordLinesFitTheirForms() {
        CanonicalSecurityContext.SessionNarrativeProfile narrative = new CanonicalSecurityContext.SessionNarrativeProfile();
        narrative.setBurstPattern(true);
        assertThat(V1LineValues.burstPattern(narrative)).isEqualTo("burst observed (host)");
        assertFits("SESSION", "BurstPattern", V1LineValues.burstPattern(narrative));

        CanonicalSecurityContext.Session session = new CanonicalSecurityContext.Session();
        session.setRecentChallengeCount(2);
        session.setRecentBlockCount(0);
        String counts = V1LineValues.recentDecisionCounts(session, narrative, null);
        assertThat(counts).isEqualTo("host counts: challenges 2, blocks 0, escalations not stated");
        assertFits("SESSION", "RecentDecisionCounts", counts);
        assertThat(V1LineValues.recentDecisionCounts(null, null, null)).isNull();

        CanonicalSecurityContext.Resource resource = new CanonicalSecurityContext.Resource();
        resource.setResourceType("CUSTOMER_RECORD");
        assertFits("REQUEST", "TargetType", V1LineValues.targetType(resource));

        CanonicalSecurityContext.Location location = new CanonicalSecurityContext.Location();
        location.setNetworkZone("CORPORATE");
        assertFits("REQUEST", "NetworkZone", V1LineValues.networkZone(location));
    }

    /** The system prompt tells what the host stated from what the core counted, so the lines name who counted. */
    @Test
    @DisplayName("The burst and the decision counts name the engine as their source when the engine counted them")
    void theBurstAndTheDecisionCountsNameTheEngineWhenItCountedThem() {
        CanonicalSecurityContext.SessionNarrativeProfile narrative = new CanonicalSecurityContext.SessionNarrativeProfile();
        narrative.setBurstPattern(false);
        CanonicalSecurityContext.Session session = new CanonicalSecurityContext.Session();
        session.setRecentChallengeCount(1);
        session.setRecentBlockCount(0);
        session.setRecentEscalationCount(0);

        narrative.setCountedFacts(CanonicalSecurityContext.SessionNarrativeProfile.COUNTED_FACTS);
        String burst = V1LineValues.burstPattern(narrative);
        String counts = V1LineValues.recentDecisionCounts(session, narrative, null);
        assertThat(burst).isEqualTo("no burst (counted by the engine)");
        assertThat(counts).isEqualTo("decisions of this session: challenges 1, blocks 0, escalations 0");
        assertFits("SESSION", "BurstPattern", burst);
        assertFits("SESSION", "RecentDecisionCounts", counts);

        // The host stated the challenges and the engine counted the rest: the line claims neither for all of them.
        narrative.setCountedFacts(List.of("recentBlockCount", "recentEscalationCount"));
        String mixed = V1LineValues.recentDecisionCounts(session, narrative, null);
        assertThat(mixed).isEqualTo("counts: challenges 1, blocks 0, escalations 0");
        assertFits("SESSION", "RecentDecisionCounts", mixed);
        assertThat(V1LineValues.burstPattern(narrative)).isEqualTo("no burst (host)");
    }

    /** One challenge stops every request until it is passed: the stopped requests are no challenges of their own. */
    @Test
    @DisplayName("The decision counts keep the requests a decision in force held apart when the version asks for it")
    void theDecisionCountsKeepTheHeldRequestsApart() {
        CanonicalSecurityContext.SessionNarrativeProfile narrative = new CanonicalSecurityContext.SessionNarrativeProfile();
        narrative.setCountedFacts(CanonicalSecurityContext.SessionNarrativeProfile.COUNTED_FACTS);
        CanonicalSecurityContext.Session session = new CanonicalSecurityContext.Session();
        session.setRecentChallengeCount(3);
        session.setRecentBlockCount(0);
        session.setRecentEscalationCount(0);
        narrative.setSessionDecisions(List.of(decision("CHALLENGE", null), decision("CHALLENGE", SessionDecisionRecord.HELD),
                decision("CHALLENGE", SessionDecisionRecord.HELD), decision("ALLOW", null)));

        String held = V1LineValues.recentDecisionCounts(session, narrative, null, true);

        assertThat(held).isEqualTo("decisions of this session: challenges 1, blocks 0, escalations 0; 2 requests held by a"
                + " challenge in force");
        assertFits("SESSION", "RecentDecisionCounts", held);
        assertThat(V1LineValues.recentDecisionCounts(session, narrative, null, false))
                .isEqualTo("decisions of this session: challenges 3, blocks 0, escalations 0");

        narrative.setSessionDecisions(List.of(decision("CHALLENGE", SessionDecisionRecord.HELD), decision("ESCALATE", SessionDecisionRecord.HELD)));
        String mixed = V1LineValues.recentDecisionCounts(session, narrative, null, true);
        assertThat(mixed).endsWith("; 2 requests held by a decision in force");
        assertFits("SESSION", "RecentDecisionCounts", mixed);
        narrative.setSessionDecisions(List.of(decision("CHALLENGE", null), decision("CHALLENGE",
                SessionDecisionRecord.CONFIRMED)));
        assertThat(V1LineValues.recentDecisionCounts(session, narrative, null, true)).as("a confirmed one is no challenge")
                .isEqualTo("decisions of this session: challenges 1, blocks 0, escalations 0");
        narrative.setSessionDecisions(List.of(decision("CHALLENGE", null)));
        assertThat(V1LineValues.recentDecisionCounts(session, narrative, null, true)).as("none held")
                .isEqualTo("decisions of this session: challenges 3, blocks 0, escalations 0");
        narrative.setSessionDecisions(List.of(decision("CHALLENGE", SessionDecisionRecord.HELD)));
        narrative.setCountedFacts(List.of());
        assertThat(V1LineValues.recentDecisionCounts(session, narrative, null, true)).as("the host's counts stay the host's")
                .isEqualTo("host counts: challenges 3, blocks 0, escalations 0");
    }

    private static SessionDecisionRecord decision(String outcome, String inForce) {
        return new SessionDecisionRecord(Instant.parse("2026-09-30T03:17:00Z"), "GET", "/api/x", null, "READ", outcome,
                null, null, inForce);
    }

    @Test
    void theV1SystemTextIsTheV21JudgmentWithTheReadingAndHonestySentences() {
        InspectionGolden.Render render = render(MeasuredVariant.RECORD_EXACT, context -> {
        });
        String system = render.systemPrompt();

        String reading = partText("more-reading").lines().findFirst().orElseThrow();
        String honesty = partText("honesty-more").lines().findFirst().orElseThrow();
        assertThat(system).contains(reading, honesty).doesNotContain("Decision rules");
        assertThat(system.indexOf(reading)).isGreaterThan(system.indexOf("How to read the evidence:"))
                .isLessThan(system.indexOf("How to judge:"));
        assertThat(system.indexOf(honesty)).isGreaterThan(system.indexOf("Honesty:"));
        assertThat(system).contains("\n\nHow to judge:\n");
        assertThat(render.executionMetadata().get(PromptExecutionMetadata.USER_PROMPT_LAYOUT_VERSION))
                .isEqualTo(SecurityDecisionPromptSections.USER_PROMPT_LAYOUT_V1);
        assertThat(render.userPrompt()).doesNotContain("PolicySatisfied: ", "DeviationsExplained: ");
    }

    @Test
    void theDecisionRulesComeOnlyWithAVersionThatIncludesThemAndLeaveTheAutomationLineOutForAnAgent() {
        String automation = PreparedPartsEquivalenceTest.MEASURED.path("v20AutomationBoundary").asText().strip();
        String category = PreparedPartsEquivalenceTest.MEASURED.path("v20AutomationCategory").asText().strip();
        String person = render(MeasuredVariant.FALLBACK_EXACT, context -> {
        }).systemPrompt();
        String agent = render(MeasuredVariant.FALLBACK_EXACT, context -> {
            context.getAttributes().put("executionSubjectKind", "AUTONOMOUS_AGENT");
            context.getAttributes().put("agentId", "report-agent");
            context.setDelegation(CanonicalSecurityContext.Delegation.builder().delegated(false)
                    .agentId("report-agent").build());
        }).systemPrompt();

        // The verified signal boundary is a prepared part of its own, which a version includes apart from the decision
        // rules (PreparedPartsEquivalenceTest).
        assertThat(person).contains("Decision rules", automation).doesNotContain("Verified signal boundary");
        assertThat(person.indexOf("Decision rules")).isGreaterThan(person.indexOf("Responses and what they do:"))
                .isLessThan(person.indexOf("Honesty:"));
        assertThat(agent).contains("Decision rules").doesNotContain(automation).doesNotContain(category);
        assertThat(render(MeasuredVariant.RECORD_EXACT, context -> {
        }).systemPrompt()).doesNotContain("Decision rules");
    }

    /**
     * The minimum action floors are stated when the host enforces them, by any version
     * (MinimumActionRulesSystemTextTest, PreparedPartsEquivalenceTest), never with the v3 rule codes the answer does not
     * cite; a version the host only observes states no floor, the decision rules included or not.
     */
    @Test
    void noVersionStatesTheMinimumActionFloorsWhenTheHostOnlyObservesThem() {
        String rules = render(MeasuredVariant.FALLBACK_SIMILAR, context -> {
        }).systemPrompt();
        String product = render(MeasuredVariant.RECORD_SIMILAR, context -> {
        }).systemPrompt();

        assertThat(rules).contains("Decision rules").doesNotContain("Minimum action rules").doesNotContain("MIN_P");
        assertThat(product).doesNotContain("Minimum action rules").doesNotContain("Decision rules");
    }

    /** The text of a part of the product prompt document (the sentences are the document's). */
    static String partText(String key) {
        return SecurityDecisionPromptDocument.product().systemPart(key).orElseThrow().text();
    }

    private static List<String> keys(List<PromptDictionaryEntry> entries) {
        List<String> keys = new ArrayList<>();
        entries.forEach(entry -> keys.add(entry.block().name() + "." + entry.name()));
        return keys;
    }

    private static void assertFits(String block, String name, String value) {
        PromptDictionaryEntry entry = SecurityDecisionPromptDictionary.V1_RULES_ENTRIES.stream()
                .filter(candidate -> candidate.block() == PromptBlock.valueOf(block) && candidate.name().equals(name))
                .findFirst().orElseThrow();
        assertThat(value).as(block + "." + name).isNotNull();
        assertThat(Pattern.matches(entry.formatPattern(), value)).as(block + "." + name + " = " + value).isTrue();
    }

    /** The L1 render of the first golden case by the variant's version, after a change to its sealed context. */
    static InspectionGolden.Render render(MeasuredVariant variant, Consumer<CanonicalSecurityContext> change) {
        SecurityDecisionGoldenRender golden = SecurityDecisionGoldenRender.load();
        JsonNode goldenCase = golden.cases().get(0);
        CanonicalSecurityContext context = InspectionGolden.SERIALIZER
                .deserialize(goldenCase.path("canonicalContext").toString());
        change.accept(context);
        ObjectNode changed = (ObjectNode) goldenCase.deepCopy();
        changed.set("canonicalContext", InspectionGolden.JSON.readTree(InspectionGolden.SERIALIZER.serialize(context)));
        SecurityDecisionGoldenRender.RenderedCase rendered = golden.renderVersion(changed,
                PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT, new TieredStrategyProperties(), variant.store(),
                MeasuredVariant.VERSION, Map.of());
        return new InspectionGolden.Render(rendered.caseKey(), PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT,
                rendered.systemText(), rendered.userText(), rendered.canonicalContext(),
                rendered.executionMetadata().toMetadataMap(), goldenCase.path("ragResults").toString(),
                goldenCase.path("requestFacts").toString());
    }
}
