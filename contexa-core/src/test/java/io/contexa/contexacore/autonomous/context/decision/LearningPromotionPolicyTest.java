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
package io.contexa.contexacore.autonomous.context.decision;

import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.baseline.AgentBaselineView;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * An allowed request on a resource of at least the configured class waits for promotion when its facts
 * name a time, day, network or device difference no record explains; the identity dimensions and the class order are
 * the ones the minimum action rule P1 counts.
 */
class LearningPromotionPolicyTest {

    private static final LearningPromotionPolicy.Settings DEFAULTS = LearningPromotionPolicy.Settings.DEFAULTS;

    @Test
    @DisplayName("an unexplained identity difference on a sensitive resource holds the request back")
    void anUnexplainedIdentityDifferenceOnASensitiveResourceIsHeld() {
        CanonicalSecurityContext context = context("SENSITIVE", unexplained(DeviationDimension.DEVICE, "Safari/18 on MAC"),
                unexplained(DeviationDimension.TARGET, "projectKey"), unexplained(DeviationDimension.TIME, "03"));

        assertThat(LearningPromotionPolicy.heldDifferences(context, DEFAULTS))
                .extracting(Deviation::dimension, Deviation::current)
                .containsExactly(tuple(DeviationDimension.DEVICE, "Safari/18 on MAC"),
                        tuple(DeviationDimension.TIME, "03"));
        assertThat(LearningPromotionPolicy.heldDifferences(event(context), DEFAULTS)).hasSize(2);
    }

    @Test
    @DisplayName("a public resource, an explained or not established difference and a non-identity difference hold nothing")
    void otherRequestsAreLearnedAtOnce() {
        Deviation network = unexplained(DeviationDimension.NETWORK, "203.0.113.0/24");

        assertThat(LearningPromotionPolicy.heldDifferences(context("PUBLIC", network), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("NORMAL",
                deviation(DeviationDimension.NETWORK, Deviation.Explanation.NOT_ESTABLISHED)), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL",
                deviation(DeviationDimension.NETWORK, Deviation.Explanation.EXPLAINED)), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL",
                deviation(DeviationDimension.DEVICE, Deviation.Explanation.NOT_ESTABLISHED)), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL",
                unexplained(DeviationDimension.SIZE, "4,831 items")), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL", network), DEFAULTS)).hasSize(1);
    }

    /**
     * One allowed request for ordinary data may not make a new network or device usual, or the next request for sensitive
     * data would read as the same as the baseline. A new hour or day of ordinary work is learned at once.
     */
    @Test
    @DisplayName("a new network or device is held from an ordinary resource on, a new hour or day from a sensitive one on")
    void aNewNetworkOrDeviceIsHeldFromAnOrdinaryResourceOn() {
        Deviation[] differences = {unexplained(DeviationDimension.TIME, "22"), unexplained(DeviationDimension.DAY, "Sat"),
                unexplained(DeviationDimension.NETWORK, "203.0.113.0/24"),
                unexplained(DeviationDimension.DEVICE, "Safari/18 on MAC")};

        assertThat(LearningPromotionPolicy.heldDifferences(context("NORMAL", differences), DEFAULTS))
                .extracting(Deviation::dimension).containsExactly(DeviationDimension.NETWORK, DeviationDimension.DEVICE);
        assertThat(LearningPromotionPolicy.heldDifferences(context("SENSITIVE", differences), DEFAULTS)).hasSize(4);
        assertThat(LearningPromotionPolicy.heldDifferences(context("NORMAL", differences),
                new LearningPromotionPolicy.Settings(true, "SENSITIVE", 2, 2, true, true, "SENSITIVE"))).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL", differences),
                new LearningPromotionPolicy.Settings(true, "CRITICAL", 2, 2, true, true, "PUBLIC"))).hasSize(4);
    }

    /**
     * A step-up passed from this address and client says the user is the one who comes from there. It says nothing of the
     * hour or the day of a request that was not the one it answered, nor of what an agent does.
     */
    @Test
    @DisplayName("a step-up passed from the new network and device lets them be learned at once")
    void aStepUpPassedFromTheNewNetworkAndDeviceLetsThemBeLearnedAtOnce() {
        Deviation[] differences = {unexplained(DeviationDimension.TIME, "22"), unexplained(DeviationDimension.DAY, "Sat"),
                unexplained(DeviationDimension.NETWORK, "203.0.113.0/24"),
                unexplained(DeviationDimension.DEVICE, "Safari/18 on MAC")};
        CanonicalSecurityContext.Session verified = new CanonicalSecurityContext.Session();
        verified.setChallengeVerifiedInContextAt("2026-12-01T09:00:00Z");
        CanonicalSecurityContext ordinary = context("NORMAL", differences);
        ordinary.setSession(verified);
        CanonicalSecurityContext sensitive = context("SENSITIVE", differences);
        sensitive.setSession(verified);
        CanonicalSecurityContext agent = context("SENSITIVE", differences);
        agent.setSession(verified);
        agent.getAttributes().put("executionSubjectKind", "AUTONOMOUS_AGENT");

        assertThat(LearningPromotionPolicy.heldDifferences(ordinary, DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(sensitive, DEFAULTS)).extracting(Deviation::dimension)
                .containsExactly(DeviationDimension.TIME, DeviationDimension.DAY);
        assertThat(LearningPromotionPolicy.heldDifferences(agent, DEFAULTS)).extracting(Deviation::dimension)
                .containsExactly(DeviationDimension.NETWORK, DeviationDimension.DEVICE);
        assertThat(LearningPromotionPolicy.heldDifferences(ordinary,
                new LearningPromotionPolicy.Settings(true, "SENSITIVE", 2, 2, false))).hasSize(2);
    }

    /** The document of a verified request would otherwise be stored held, and nothing would ever promote it. */
    @Test
    @DisplayName("nothing holds back a request that is learned as verified")
    void nothingHoldsBackARequestThatIsLearnedAsVerified() {
        SecurityEvent verified = event(context("CRITICAL", unexplained(DeviationDimension.TIME, "03")));
        assertThat(LearningPromotionPolicy.heldDifferences(verified, DEFAULTS)).hasSize(1);

        verified.addMetadata("verifiedBy", "STEP_UP");

        assertThat(LearningPromotionPolicy.heldDifferences(verified, DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldValues(verified, DEFAULTS)).isEmpty();
    }

    @Test
    @DisplayName("the switch and the least class are the host's settings; without facts nothing is held")
    void theSettingsDecideAndNoFactsHoldNothing() {
        CanonicalSecurityContext sensitive = context("SENSITIVE", unexplained(DeviationDimension.DAY, "Sun"));

        assertThat(LearningPromotionPolicy.heldDifferences(sensitive,
                new LearningPromotionPolicy.Settings(false, "SENSITIVE", 2, 2, true))).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(sensitive,
                new LearningPromotionPolicy.Settings(true, "CRITICAL", 2, 2, true))).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(sensitive,
                new LearningPromotionPolicy.Settings(true, "NORMAL", 2, 2, true))).hasSize(1);
        assertThat(LearningPromotionPolicy.heldDifferences((CanonicalSecurityContext) null, DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(context("CRITICAL"), DEFAULTS)).isEmpty();
        assertThat(LearningPromotionPolicy.heldDifferences(SecurityEvent.builder().eventId("e").build(), DEFAULTS))
                .isEmpty();
    }

    /**
     * An agent's request holds back its first target, action, size, rate, network and device at any
     * resource class (not its time and day); of the same differences a person's request for ordinary data holds back the
     * network only, and the agent rule is the host's switch.
     */
    @Test
    @DisplayName("An agents first values are held back at any resource class")
    void anAgentsFirstValuesAreHeldBackAtAnyResourceClass() {
        Deviation[] differences = {unexplained(DeviationDimension.TARGET, "projectKey=HX-310"),
                unexplained(DeviationDimension.SIZE, "4,831 items"), unexplained(DeviationDimension.NETWORK,
                "10.60.1.0/24"), unexplained(DeviationDimension.TIME, "03"),
                deviation(DeviationDimension.ACTION, Deviation.Explanation.EXPLAINED)};
        CanonicalSecurityContext agent = context("NORMAL", differences);
        agent.getAttributes().put("executionSubjectKind", "AUTONOMOUS_AGENT");

        assertThat(LearningPromotionPolicy.heldDifferences(agent, DEFAULTS)).extracting(Deviation::dimension)
                .containsExactly(DeviationDimension.TARGET, DeviationDimension.SIZE, DeviationDimension.NETWORK);
        assertThat(LearningPromotionPolicy.heldDifferences(context("NORMAL", differences), DEFAULTS))
                .extracting(Deviation::dimension).containsExactly(DeviationDimension.NETWORK);
        assertThat(LearningPromotionPolicy.heldDifferences(agent,
                new LearningPromotionPolicy.Settings(true, "SENSITIVE", 2, 2, true, false, "SENSITIVE"))).isEmpty();
    }

    /**
     * A held target is named by the target the request names, as a digest of the bound values, and a held size or
     * rate by the power-of-two band of its count; every other value is named as before.
     */
    @Test
    @DisplayName("The held values name a target by its digest and a size or rate by its band")
    void theHeldValuesNameATargetByItsDigestAndASizeOrRateByItsBand() {
        CanonicalSecurityContext agent = context("NORMAL", unexplained(DeviationDimension.TARGET, "projectKey"),
                unexplained(DeviationDimension.SIZE, "4,831 items"),
                unexplained(DeviationDimension.RATE, "40 requests in the last 60 min"),
                unexplained(DeviationDimension.NETWORK, "10.60.1.0/24"));
        agent.getAttributes().put("executionSubjectKind", "AUTONOMOUS_AGENT");
        agent.getResource().setPathFamily("/api/projects/{projectKey}/exports");
        agent.getResource().setRequestPath("/api/projects/HX-310/exports");

        assertThat(LearningPromotionPolicy.heldValues(agent, DEFAULTS)).containsExactly(
                "TARGET=projectKey#" + AgentBaselineView.digest("projectKey=HX-310"), "SIZE=4096-8191", "RATE=32-63",
                "NETWORK=10.60.1.0/24");
        assertThat(LearningPromotionPolicy.heldValues(context("SENSITIVE",
                unexplained(DeviationDimension.DEVICE, "Safari/18 on MAC"),
                unexplained(DeviationDimension.TIME, "03")), DEFAULTS))
                .containsExactly("DEVICE=Safari/18 on MAC", "TIME=03");
    }

    /**
     * The policy holds what the minimum action rule P1 counts (the rule source belongs to the prompt bundle, so the
     * policy keeps its own copy): for every class and dimension, the held dimensions are the ones P1 counts when a new
     * network or device has the same least class as the rest.
     */
    @Test
    @DisplayName("The held dimensions are the ones the minimum action rule P1 counts")
    void theHeldDimensionsAreTheOnesTheMinimumActionRuleP1Counts() {
        MinimumActionRules.Settings p1Only = new MinimumActionRules.Settings(true, 1, "SENSITIVE", false, false, "ESCALATE");
        LearningPromotionPolicy.Settings oneClass = new LearningPromotionPolicy.Settings(true, "SENSITIVE", 2, 2, true,
                true, "SENSITIVE");
        for (String resourceClass : List.of("PUBLIC", "NORMAL", "SENSITIVE", "CRITICAL")) {
            for (DeviationDimension dimension : DeviationDimension.values()) {
                Deviation difference = unexplained(dimension, "x");
                List<DeviationDimension> counted = MinimumActionRules.evaluate(new DecisionFacts(List.of(),
                                List.of(difference), PolicySatisfaction.UNKNOWN, List.of()), resourceClass, "READ", p1Only)
                        .stream().flatMap(hit -> hit.dimensions().stream()).toList();

                assertThat(LearningPromotionPolicy.heldDifferences(context(resourceClass, difference), oneClass))
                        .as(resourceClass + " " + dimension)
                        .extracting(Deviation::dimension).containsExactlyElementsOf(counted);
            }
        }
    }

    private static CanonicalSecurityContext context(String resourceClass, Deviation... deviations) {
        CanonicalSecurityContext.Resource resource = new CanonicalSecurityContext.Resource();
        resource.setResourceClass(resourceClass);
        CanonicalSecurityContext context = new CanonicalSecurityContext();
        context.setResource(resource);
        if (deviations.length > 0) {
            context.setDecisionFacts(new DecisionFacts(List.of(), List.of(deviations), PolicySatisfaction.UNKNOWN,
                    List.of()));
        }
        return context;
    }

    private static SecurityEvent event(CanonicalSecurityContext context) {
        SecurityEvent event = SecurityEvent.builder().eventId("e-1").userId("alice").build();
        event.addMetadata(LearningPromotionPolicy.DECIDED_CONTEXT, context);
        return event;
    }

    private static Deviation unexplained(DeviationDimension dimension, String current) {
        return new Deviation(dimension, current, true, true, 0, 25, null, Deviation.Explanation.UNEXPLAINED, null);
    }

    private static Deviation deviation(DeviationDimension dimension, Deviation.Explanation explanation) {
        return new Deviation(dimension, "x", true, true, 0, 25, null, explanation,
                explanation == Deviation.Explanation.EXPLAINED ? "TRAVEL-1" : null);
    }
}
