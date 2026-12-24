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

import io.contexa.contexacore.autonomous.company.CompanyRecordsContextProvider;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext.CompanyPolicy;
import io.contexa.contexacore.autonomous.store.SessionDecisionRecord;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.version.AssembledPrompt;
import io.contexa.contexacore.std.components.prompt.version.PromptAssembler;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionDocumentReader;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The two readings release v1.2.0 adds go with what they read: the version that says how to read a company rule draws the
 * rule in the company's own words, and the one that says how to read a passed check says from where it was passed, names
 * the request it answered and says how the session's earlier requests ended. A version without a reading, an earlier release or an organization's version that deletes the part, draws the
 * line as it was, so moving a label back brings back the prompt of then.
 */
class SecurityDecisionReadingPartsTest {

    private static final String VERSION = "v2.0";
    private static final PromptBudgetProfile L1 = PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT;
    private static final SecurityDecisionGoldenRender GOLDEN = SecurityDecisionGoldenRender.load();
    private static final AssembledPrompt PRODUCT = SecurityDecisionPromptDocument.product();
    private static final AssembledPrompt BEFORE = new PromptAssembler().product(
            SecurityDecisionPromptDocument.productDocument("v1.1.0"));
    private static final String CHECKED_REQUEST = "; the check the [A-Z]+( of (this|another) target)? at \\d{2}:\\d{2}"
            + " \\(\\d+ (min|h) before this request\\) asked for";
    /** How the earlier requests of the repeat line ended. */
    private static final String OUTCOMES = " \\((earlier: )?(ALLOW|CHALLENGE|ESCALATE|BLOCK|refused) \\d+(, (CHALLENGE|"
            + "ESCALATE|BLOCK|refused) \\d+)*\\)";
    private static final String POLICY_READING = "* A policy line names what a request needs and the exceptions under which"
            + " it needs nothing.";
    private static final String CHECK_READING = "* When the ChallengeVerified line states a time, the account owner has"
            + " passed an extra check in this session";

    @Test
    @DisplayName("The product version draws every rule in the company's own words and says how to read it")
    void theProductVersionDrawsEveryRuleInTheCompanysOwnWords() {
        for (JsonNode goldenCase : GOLDEN.cases()) {
            String key = goldenCase.path("caseKey").asText();
            CanonicalSecurityContext context = context(goldenCase);
            SecurityDecisionGoldenRender.RenderedCase now = render(goldenCase, PRODUCT);
            SecurityDecisionGoldenRender.RenderedCase before = render(goldenCase, BEFORE);

            List<CompanyPolicy> policies = context.getFrictionProfile().getPolicies();
            assertThat(policies).as(key).isNotEmpty();
            for (CompanyPolicy policy : policies) {
                String words = "; as the company wrote it: \"" + policy.getStatement().trim() + "\"";
                assertThat(value(now.userText(), "Policy")).as(key).contains(words);
                // Nothing else changed, but the request a passed check answered in the one case that holds a check, and
                // how the earlier requests of a session ended.
                assertThat(now.userText().replace(words, "").replaceFirst(CHECKED_REQUEST, "")
                        .replaceFirst("(\\] RepeatInSession: [^\n(]*)" + OUTCOMES, "$1")).as(key)
                        .isEqualTo(before.userText());
            }
            assertThat(now.systemText()).as(key).contains(POLICY_READING, CHECK_READING);
            assertThat(before.systemText()).as(key).doesNotContain(POLICY_READING, CHECK_READING);
        }
    }

    @Test
    @DisplayName("The product version names the request a passed check answered, the last challenged one before it")
    void theProductVersionNamesTheRequestAPassedCheckAnswered() {
        JsonNode passed = withPassedCheck();

        String line = value(render(passed, PRODUCT).userText(), "ChallengeVerified");

        assertThat(line).matches("at \\d{2}:\\d{2} \\(5 min before this request\\); the check the EXPORT at \\d{2}:\\d{2}"
                + " \\(9 min before this request\\) asked for");
        assertThat(value(render(passed, BEFORE).userText(), "ChallengeVerified"))
                .matches("at \\d{2}:\\d{2} \\(5 min before this request\\)");

        JsonNode unasked = changed(passed, context -> context.getSessionNarrativeProfile().getSessionDecisions()
                .removeIf(decision -> "CHALLENGE".equals(decision.outcome())));
        assertThat(value(render(unasked, PRODUCT).userText(), "ChallengeVerified"))
                .as("no challenged request in the session").matches("at \\d{2}:\\d{2} \\(5 min before this request\\)");
    }

    /** The sign-in may keep a check passed from somewhere else; the engine keeps one for the address and client too. */
    @Test
    @DisplayName("The product version says that a check was passed from here when the engine kept it for this context")
    void theProductVersionSaysThatACheckWasPassedFromHereWhenTheEngineKeptIt() {
        JsonNode here = changed(withPassedCheck(), context -> context.getSession().setChallengeVerifiedInContextAt(
                context.getRequestObservedAt().minus(Duration.ofMinutes(7)).toString()));

        assertThat(value(render(here, PRODUCT).userText(), "ChallengeVerified"))
                .matches("at \\d{2}:\\d{2} \\(7 min before this request\\), passed in this session from the network address"
                        + " and device of this request; the check the EXPORT at \\d{2}:\\d{2} \\(9 min before this request\\)"
                        + " asked for");
        for (AssembledPrompt version : List.of(BEFORE, without("passed-check-reading"))) {
            assertThat(value(render(here, version).userText(), "ChallengeVerified")).as("%s", version.title())
                    .matches("at \\d{2}:\\d{2} \\(5 min before this request\\)");
        }
    }

    /**
     * The challenge of one request stops the next until it is passed: the stopped one is no second challenge, and sent
     * again after the check it is no repeated action.
     */
    @Test
    @DisplayName("The product version tells a request a challenge held from one that was challenged")
    void theProductVersionTellsAHeldRequestFromAChallengedOne() {
        String action = value(render(GOLDEN.cases().get(0), PRODUCT).userText(), "Action").split(" ")[0];
        JsonNode session = changed(withPassedCheck(), context -> {
            Instant at = context.getRequestObservedAt();
            String path = context.getResource().getRequestPath();
            context.getSession().setRecentChallengeCount(2);
            context.getSession().setRecentBlockCount(0);
            context.getSession().setRecentEscalationCount(0);
            context.getSessionNarrativeProfile().setCountedFacts(
                    CanonicalSecurityContext.SessionNarrativeProfile.COUNTED_FACTS);
            context.getSessionNarrativeProfile().setSessionDecisions(new ArrayList<>(List.of(
                    new SessionDecisionRecord(at.minus(Duration.ofMinutes(9)), "GET", "/api/documents/D-1", null, "READ",
                            "CHALLENGE", "documentKey=D-1", null),
                    new SessionDecisionRecord(at.minus(Duration.ofMinutes(6)), "POST", path, null, action, "CHALLENGE",
                            null, null, SessionDecisionRecord.HELD))));
        });

        String now = render(session, PRODUCT).userText();

        assertThat(value(now, "RequestsInSession")).matches("2 so far: \\d{2}:\\d{2} \\(9 min before this request\\) READ"
                + " another target -> CHALLENGE; \\d{2}:\\d{2} \\(6 min before this request\\) [A-Z]+ this target -> held by"
                + " the CHALLENGE in force");
        assertThat(value(now, "RecentDecisionCounts")).isEqualTo("decisions of this session: challenges 1, blocks 0,"
                + " escalations 0; 1 request held by a challenge in force");
        assertThat(value(now, "RepeatInSession")).endsWith(" in this session, 1 earlier of the same target (held 1)");
        assertThat(value(now, "ChallengeVerified")).contains("; the check the ").contains(" of this target at ");
        for (AssembledPrompt version : List.of(BEFORE, without("passed-check-reading"))) {
            String before = render(session, version).userText();
            assertThat(before).as("%s", version.title()).doesNotContain("held ", "(earlier: ");
            assertThat(value(before, "RecentDecisionCounts")).as("%s", version.title())
                    .isEqualTo("decisions of this session: challenges 2, blocks 0, escalations 0");
        }
    }

    /** An agent's request its accountable person confirmed ran: it is neither a challenge of its own nor a refused one. */
    @Test
    @DisplayName("The product version tells a request the accountable person confirmed from one that was challenged")
    void theProductVersionTellsAConfirmedRequestFromAChallengedOne() {
        JsonNode session = changed(GOLDEN.cases().get(0), context -> {
            Instant at = context.getRequestObservedAt();
            context.getSession().setRecentChallengeCount(2);
            context.getSession().setRecentBlockCount(0);
            context.getSession().setRecentEscalationCount(0);
            context.getSessionNarrativeProfile().setCountedFacts(
                    CanonicalSecurityContext.SessionNarrativeProfile.COUNTED_FACTS);
            context.getSessionNarrativeProfile().setSessionDecisions(new ArrayList<>(List.of(
                    new SessionDecisionRecord(at.minus(Duration.ofMinutes(9)), "GET", "/api/documents/D-1", null, "READ",
                            "CHALLENGE", "documentKey=D-1", null),
                    new SessionDecisionRecord(at.minus(Duration.ofMinutes(6)), "GET", "/api/documents/D-1", null, "READ",
                            "CHALLENGE", "documentKey=D-1", null, SessionDecisionRecord.CONFIRMED))));
        });

        String now = render(session, PRODUCT).userText();

        assertThat(value(now, "RequestsInSession")).matches("2 so far: \\d{2}:\\d{2} \\(9 min before this request\\) READ"
                + " another target -> CHALLENGE; \\d{2}:\\d{2} \\(6 min before this request\\) READ another target -> run,"
                + " confirmed by the accountable person");
        assertThat(value(now, "RecentDecisionCounts"))
                .isEqualTo("decisions of this session: challenges 1, blocks 0, escalations 0");
        for (AssembledPrompt version : List.of(BEFORE, without("passed-check-reading"))) {
            String before = render(session, version).userText();
            assertThat(before).as("%s", version.title()).doesNotContain("confirmed by the accountable person");
            assertThat(value(before, "RecentDecisionCounts")).as("%s", version.title())
                    .isEqualTo("decisions of this session: challenges 2, blocks 0, escalations 0");
        }
    }

    /**
     * The company's rules were read and none is about the request: the version that reads the rules says that no approval
     * or ticket is required, and where the request's network belongs. Without that reading, and in the releases before
     * it, the prompt is drawn as it was: the policy unknown and the network without its zone.
     */
    @Test
    @DisplayName("The product version says that no approval or ticket is required when no rule is about the request")
    void theProductVersionSaysThatNoApprovalOrTicketIsRequiredWhenNoRuleIsAboutTheRequest() {
        JsonNode free = changed(GOLDEN.cases().get(0), context -> {
            context.getFrictionProfile().setPolicies(new ArrayList<>());
            context.getFrictionProfile().setCheckedRecordKinds(new ArrayList<>());
            context.getFrictionProfile().setApprovalRecords(new ArrayList<>());
            context.getFrictionProfile().setTicketRecords(new ArrayList<>());
            context.getFrictionProfile().setAssignment(null);
            context.getFrictionProfile().setAccessHistory(null);
            context.getFrictionProfile().setOnCall(null);
            context.getFrictionProfile().setTravel(null);
            context.getLocation().setNetworkZone(null);
            context.getAttributes().put(CompanyRecordsContextProvider.RULES_ABOUT_OTHER_WORK, 6);
            context.getAttributes().put(CompanyRecordsContextProvider.RULES_READ_FOR, "READ of PROJECT_LIST");
            context.getAttributes().put(CompanyRecordsContextProvider.NETWORK_ZONE, "EXTERNAL");
        });

        String now = render(free, PRODUCT).userText();

        assertThat(value(now, "Policy")).isEqualTo("no approval or ticket is required for this request; none of the"
                + " company's 6 rules is about READ of PROJECT_LIST");
        assertThat(value(now, "Unknown")).doesNotContain("] Policy");
        assertThat(value(now, "Network")).contains(", zone EXTERNAL");
        assertThat(value(now, "NetworkZone")).startsWith("EXTERNAL - ");
        // No rule asked for a record: the line says so, and the kinds are not named as sources the deployment lacks.
        assertThat(value(now, "RecordsLookedUp")).isEqualTo("approvals, tickets, assignment, on-call duty, trips and access"
                + " history not looked up: no company rule asks for them for this request");
        assertThat(value(now, "Unknown")).doesNotContain("] Assignment", "] Ticket", "] OnCall", "] Travel");
        for (AssembledPrompt version : List.of(BEFORE, without("policy-reading"))) {
            String before = render(free, version).userText();
            assertThat(before).as("%s", version.title()).doesNotContain("no approval or ticket is required", "zone EXTERNAL",
                    "\nNetworkZone: ");
            assertThat(value(before, "Unknown")).as("%s", version.title()).contains("] Policy", "] Assignment", "] Ticket");
            assertThat(value(before, "RecordsLookedUp")).as("%s", version.title()).startsWith("approvals not looked up; ");
        }
    }

    /**
     * The person's own records are read with the rules. For sensitive data no rule is about, the version that says so also
     * says whether the person is assigned to the target, when the network and the device are the usual ones; from a new
     * network or device, for ordinary data and in the versions before it, the line is not there.
     */
    @Test
    @DisplayName("The product version states the assignment of a request no rule is about, from the usual network and device")
    void theProductVersionStatesTheAssignmentOfARequestNoRuleIsAbout() {
        JsonNode usual = withoutARule("S01", true);

        String now = render(usual, PRODUCT).userText();

        assertThat(value(now, "Assignment")).isEqualTo("assigned to HX-310 (DESIGN)");
        assertThat(value(now, "RecordsLookedUp")).isEqualTo("assignment looked up, 1 found; approvals, tickets, on-call"
                + " duty, trips and access history not looked up: no company rule asks for them for this request");
        assertThat(value(now, "Unknown")).doesNotContain("] Assignment", "] Ticket", "] OnCall", "] Travel");
        String none = render(withoutARule("S01", false), PRODUCT).userText();
        assertThat(value(none, "Assignment")).isEqualTo("not assigned to HX-310");
        assertThat(value(none, "RecordsLookedUp")).startsWith("assignment looked up, none found; approvals, ");
        for (JsonNode silent : List.of(withoutARule("A1", true), withoutARule("TPL-ADM-C-50", true))) {
            String other = render(silent, PRODUCT).userText();
            assertThat(other).doesNotContain("] Assignment: ");
            assertThat(value(other, "RecordsLookedUp")).startsWith("approvals, tickets, assignment, on-call duty, ");
        }
        for (AssembledPrompt version : List.of(BEFORE, without("policy-reading"))) {
            assertThat(render(usual, version).userText()).as("%s", version.title()).doesNotContain("] Assignment: ");
        }
    }

    /** A golden case as a request none of the company's rules is about, whose person is or is not assigned to it. */
    private static JsonNode withoutARule(String caseKey, boolean assigned) {
        for (JsonNode goldenCase : GOLDEN.cases()) {
            if (!caseKey.equals(goldenCase.path("caseKey").asText())) {
                continue;
            }
            return changed(goldenCase, context -> {
                context.setFrictionProfile(new CanonicalSecurityContext.FrictionProfile());
                context.getAttributes().put(CompanyRecordsContextProvider.RULES_ABOUT_OTHER_WORK, 6);
                context.getAttributes().put(CompanyRecordsContextProvider.RULES_READ_FOR, "READ of DESIGN_REVIEW");
                context.getAttributes().put(CompanyRecordsContextProvider.TARGET_ASSIGNMENT, assigned
                        ? Map.of("target", "HX-310", "assigned", true, "responsibility", "DESIGN")
                        : Map.of("target", "HX-310", "assigned", false));
            });
        }
        throw new AssertionError("no golden case " + caseKey);
    }

    @Test
    @DisplayName("An organization's version that deletes a reading draws its line without what the reading reads")
    void aVersionWithoutAReadingDrawsItsLineAsItWas() {
        JsonNode passed = withPassedCheck();
        String withoutPolicy = render(passed, without("policy-reading")).userText();
        String withoutCheck = render(passed, without("passed-check-reading")).userText();

        assertThat(withoutPolicy).doesNotContain("as the company wrote it").contains("; the check the EXPORT at ");
        assertThat(withoutCheck).contains("as the company wrote it").doesNotContain("the check the EXPORT at ");
        assertThat(render(passed, without("policy-reading")).systemText()).doesNotContain(POLICY_READING)
                .contains(CHECK_READING);
    }

    /** The first golden case with a check passed five minutes before it, after two challenged requests and before one. */
    private static JsonNode withPassedCheck() {
        JsonNode goldenCase = GOLDEN.cases().get(0);
        return changed(goldenCase, context -> {
            Instant at = context.getRequestObservedAt();
            context.getSession().setChallengeVerifiedAt(at.minus(Duration.ofMinutes(5)).toString());
            context.getSessionNarrativeProfile().setSessionDecisions(new ArrayList<>(List.of(
                    decision(at.minus(Duration.ofMinutes(40)), "READ", "CHALLENGE"),
                    decision(at.minus(Duration.ofMinutes(9)), "EXPORT", "CHALLENGE"),
                    decision(at.minus(Duration.ofMinutes(8)), "READ", "ALLOW"),
                    decision(at.minus(Duration.ofMinutes(2)), "DELETE", "CHALLENGE"))));
        });
    }

    private static SessionDecisionRecord decision(Instant at, String action, String outcome) {
        return new SessionDecisionRecord(at, "GET", "/api/documents/D-1", null, action, outcome);
    }

    private static AssembledPrompt without(String part) {
        return new PromptAssembler().apply(PRODUCT, new PromptVersionDocumentReader().read(
                "prompt: cortex.security-decision\nbasedOn: v1.0\ntitle: Without a reading\nsystem:\n  - key: " + part
                        + "\n    delete: true\n"));
    }

    private static CanonicalSecurityContext context(JsonNode goldenCase) {
        return InspectionGolden.SERIALIZER.deserialize(goldenCase.path("canonicalContext").toString());
    }

    private static JsonNode changed(JsonNode goldenCase, Consumer<CanonicalSecurityContext> change) {
        CanonicalSecurityContext context = context(goldenCase);
        change.accept(context);
        ObjectNode changed = (ObjectNode) goldenCase.deepCopy();
        changed.set("canonicalContext", InspectionGolden.JSON.readTree(InspectionGolden.SERIALIZER.serialize(context)));
        return changed;
    }

    private static SecurityDecisionGoldenRender.RenderedCase render(JsonNode goldenCase, AssembledPrompt version) {
        return GOLDEN.renderVersion(goldenCase, L1, new TieredStrategyProperties(),
                (prompt, name) -> VERSION.equals(name) ? Optional.of(version) : Optional.empty(), VERSION, Map.of());
    }

    /** The value of the line of the prompt with the label, with or without a fact id before it. */
    private static String value(String prompt, String label) {
        return prompt.lines().map(line -> line.replaceFirst("^\\[[A-Z]\\d+] ", ""))
                .filter(line -> line.startsWith(label + ": ")).findFirst()
                .orElseThrow(() -> new AssertionError("no line " + label)).substring(label.length() + 2);
    }
}
