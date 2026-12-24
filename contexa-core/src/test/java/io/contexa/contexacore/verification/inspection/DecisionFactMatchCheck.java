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
package io.contexa.contexacore.verification.inspection;

import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.decision.DecisionFact;
import io.contexa.contexacore.autonomous.context.decision.DecisionFacts;
import io.contexa.contexacore.autonomous.context.decision.DecisionFactsResolver;
import io.contexa.contexacore.autonomous.context.prompt.PromptBlock;
import io.contexa.contexacore.autonomous.context.prompt.PromptDictionaryEntry;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;

import java.time.ZoneId;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Whether the decision fact lines of the resolver's facts say what the sealed decision facts say: for every sealed
 * fact with a value that the dictionary draws, the DECISION FACTS block has its line, its value letter for letter and
 * the fact id sealed with it. A fact the render took out to fit its budget is recorded as such and counts as
 * matching. The sealed facts in turn are what the resolver computes from the sealed context, but for the two that
 * read the learning evidence the package does not seal. Lines the block draws from other sources than the resolver are
 * the fact accuracy check's.
 */
public final class DecisionFactMatchCheck implements PromptInspectionCheck {

    public static final String CODE = "DECISION_FACT_MATCH";

    private static final String SOURCE = "canonicalContext.decisionFacts";
    private static final String RECOMPUTED = "canonicalContext";
    private static final String LEARNING_EVIDENCE = "learningContextEvidence";
    private static final String NO_FACT = "no fact";
    /** What stands before the company's own words of a rule on the Policy line. */
    private static final String POLICY_STATEMENT = "; as the company wrote it: \"";
    private static final PromptBlock BLOCK = PromptBlock.DECISION_FACTS;
    private static final Set<String> LEARNED_BASELINE_FACTS = Set.of(
            DecisionFactsResolver.DEVIATIONS_FROM_BASELINE, DecisionFactsResolver.SAME_AS_BASELINE);

    /**
     * v1.0 with the decision rules: the conclusion lines its dictionary adds, each with the fact it draws in the
     * conclusions notation, which the package does not seal (the context keeps the records it states).
     */
    private static final List<Map.Entry<String, String>> CONCLUSION_LINES = List.of(
            Map.entry(DecisionFactsResolver.POLICY_SATISFIED, "PolicySatisfied"),
            Map.entry(DecisionFactsResolver.DEVIATIONS_FROM_BASELINE, "DeviationsExplained"));

    private final List<PromptDictionaryEntry> entries;
    private final DecisionFactsResolver.Notation notation;
    /** Whether the dictionary draws the conclusion lines (a v1.0 variant with the decision rules). */
    private final boolean conclusions;

    public DecisionFactMatchCheck() {
        this(SecurityDecisionPromptDictionary.ENTRIES, DecisionFactsResolver.Notation.CONCLUSIONS, false);
    }

    private DecisionFactMatchCheck(List<PromptDictionaryEntry> entries, DecisionFactsResolver.Notation notation,
                                   boolean conclusions) {
        this.entries = entries;
        this.notation = notation;
        this.conclusions = conclusions;
    }

    /** The decision facts of a v21 package: its dictionary, and computed again in the records notation. */
    @Override
    public PromptInspectionCheck forV21() {
        return new DecisionFactMatchCheck(SecurityDecisionPromptDictionary.V21_ENTRIES,
                DecisionFactsResolver.Notation.RECORDS, false);
    }

    /**
     * The decision facts of a v1.0 package: its variant's dictionary and the records notation, and the conclusion lines
     * of a variant with the decision rules, computed again in the conclusions notation.
     */
    @Override
    public PromptInspectionCheck forV1(List<PromptDictionaryEntry> dictionary) {
        boolean drawsConclusions = dictionary.stream().anyMatch(entry -> entry.block() == BLOCK
                && CONCLUSION_LINES.stream().anyMatch(line -> line.getValue().equals(entry.name())));
        return new DecisionFactMatchCheck(dictionary, DecisionFactsResolver.Notation.RECORDS, drawsConclusions);
    }

    @Override
    public String code() {
        return CODE;
    }

    @Override
    public boolean dictionaryPromptOnly() {
        return true;
    }

    @Override
    public void inspect(PromptInspectionTally tally) {
        PromptInspectionSubject subject = tally.subject();
        CanonicalSecurityContext context = subject.canonicalContext();
        DecisionFacts facts = context != null ? context.getDecisionFacts() : null;
        if (facts == null) {
            tally.unverifiable(tally.unverifiableFinding().block(BLOCK.title()).sourceRef(SOURCE)
                    .reason(subject.canonicalContextSealed() && context == null
                            ? "the sealed canonical context does not read"
                            : "the decision facts are not sealed")
                    .build());
            return;
        }
        Map<String, InspectedPrompt.Line> lines = blockLines(subject.prompt());
        Set<String> omitted = Set.copyOf(subject.budgetOmittedEntries());
        for (DecisionFact fact : facts.facts()) {
            if (fact.name() == null || !drawn(fact.name()) || fact.value() == null || fact.value().isBlank()) {
                continue;
            }
            String expected = fact.value().trim();
            String source = SOURCE + "." + fact.name();
            InspectedPrompt.Line line = lines.get(fact.name());
            if (line == null) {
                if (omitted.contains(BLOCK.name() + "." + fact.name())) {
                    tally.matched();
                    continue;
                }
                tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(fact.name()).factId(fact.id())
                        .expected(expected).sourceRef(source)
                        .reason("the sealed decision fact is not in the prompt").build());
                continue;
            }
            String actual = line.entryLine().value();
            if (!expected.equals(actual)) {
                tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(fact.name()).factId(line.factId())
                        .lineNumber(line.number()).expected(expected).actual(actual).sourceRef(source)
                        .reason("the line says other than the sealed decision fact").build());
                continue;
            }
            if (!Objects.equals(fact.id(), line.factId())) {
                tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(fact.name()).factId(line.factId())
                        .lineNumber(line.number()).expected(fact.id()).actual(line.factId()).sourceRef(source + ".id")
                        .reason("the line carries another fact id than the sealed one").build());
                continue;
            }
            tally.matched(line);
        }
        recompute(tally, context, facts, notation);
        if (conclusions) {
            conclusions(tally, context, lines, omitted);
        }
    }

    /**
     * v1.0 with the decision rules: each conclusion line says what the resolver concludes from the sealed context; the
     * difference line reads the learned baseline, which the package does not seal.
     */
    private static void conclusions(PromptInspectionTally tally, CanonicalSecurityContext context,
                                    Map<String, InspectedPrompt.Line> lines, Set<String> omitted) {
        ZoneId zone = tally.subject().eventZone();
        DecisionFacts computed = zone != null
                ? DecisionFactsResolver.resolve(context, null, zone, DecisionFactsResolver.Notation.CONCLUSIONS) : null;
        for (Map.Entry<String, String> conclusion : CONCLUSION_LINES) {
            String entry = conclusion.getValue();
            InspectedPrompt.Line line = lines.get(entry);
            if (LEARNED_BASELINE_FACTS.contains(conclusion.getKey())) {
                if (line != null) {
                    tally.unverifiable(tally.unverifiableFinding().block(BLOCK.title()).entry(entry)
                            .lineNumber(line.number()).sourceRef(LEARNING_EVIDENCE)
                            .reason("the conclusion compares the request with the learned baseline, which is not sealed")
                            .build());
                }
                continue;
            }
            if (computed == null) {
                if (line != null) {
                    tally.unverifiable(tally.unverifiableFinding().block(BLOCK.title()).entry(entry)
                            .lineNumber(line.number()).sourceRef(PromptInspectionSubject.EVENT_TIME_ZONE_REF)
                            .reason("the conclusion cannot be computed again: the event time zone is not sealed").build());
                }
                continue;
            }
            String expected = computed.fact(conclusion.getKey()).map(DecisionFact::value)
                    .filter(value -> !value.isBlank()).map(String::trim).orElse(null);
            String source = RECOMPUTED + ".conclusions." + conclusion.getKey();
            if (line == null) {
                if (expected == null) {
                    continue;
                }
                if (omitted.contains(BLOCK.name() + "." + entry)) {
                    tally.matched();
                    continue;
                }
                tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(entry).expected(expected)
                        .sourceRef(source).reason("the conclusion the decision rules read is not in the prompt").build());
                continue;
            }
            if (expected != null && expected.equals(line.entryLine().value())) {
                tally.matched(line);
                continue;
            }
            tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(entry).factId(line.factId())
                    .lineNumber(line.number()).expected(expected != null ? expected : NO_FACT)
                    .actual(line.entryLine().value()).sourceRef(source)
                    .reason("the line says other than the conclusion the sealed context gives").build());
        }
    }

    /**
     * The sealed facts are what the resolver gives from the sealed context: every fact whose inputs the context seals
     * has the same state when computed again (its value, codes, records and source; or unknown, and why). The facts
     * that compare the request with the learned baseline read the learning evidence, which the package does not seal.
     */
    private static void recompute(PromptInspectionTally tally, CanonicalSecurityContext context, DecisionFacts sealed,
                                  DecisionFactsResolver.Notation notation) {
        ZoneId zone = tally.subject().eventZone();
        if (zone == null) {
            tally.unverifiable(tally.unverifiableFinding().block(BLOCK.title())
                    .sourceRef(PromptInspectionSubject.EVENT_TIME_ZONE_REF)
                    .reason("the decision facts cannot be computed again: the event time zone is not sealed").build());
            return;
        }
        // A version that reads the company's own words of a rule has them on the Policy line; the sealed fact says
        // whether it did.
        boolean policyStatements = sealed.fact(DecisionFactsResolver.POLICY).map(DecisionFact::value)
                .filter(value -> value.contains(POLICY_STATEMENT)).isPresent();
        // A version that reads a passed check says how the earlier requests of the repeat ended; so does the sealed fact.
        boolean sessionOutcomes = sealed.fact(DecisionFactsResolver.REPEAT_IN_SESSION).map(DecisionFact::value)
                .filter(value -> value.contains(" (")).isPresent();
        Map<String, String> expected = states(DecisionFactsResolver.resolve(context, null, zone, notation, true,
                policyStatements, sessionOutcomes));
        Map<String, String> actual = states(sealed);
        Set<String> names = new LinkedHashSet<>(actual.keySet());
        names.addAll(expected.keySet());
        for (String name : names) {
            String factId = sealed.fact(name).map(DecisionFact::id).orElse(null);
            if (LEARNED_BASELINE_FACTS.contains(name)) {
                tally.unverifiable(tally.unverifiableFinding().block(BLOCK.title()).entry(name).factId(factId)
                        .sourceRef(LEARNING_EVIDENCE)
                        .reason("the fact compares the request with the learned baseline, which is not sealed").build());
                continue;
            }
            if (Objects.equals(expected.get(name), actual.get(name))) {
                tally.matched();
                continue;
            }
            tally.mismatch(tally.mismatchFinding().block(BLOCK.title()).entry(name).factId(factId)
                    .expected(expected.getOrDefault(name, NO_FACT)).actual(actual.getOrDefault(name, NO_FACT))
                    .sourceRef(RECOMPUTED)
                    .reason("the sealed decision fact is not what the sealed context gives with this inspector's "
                            + "resolver").build());
        }
    }

    /** Each fact's state by name: a known fact with what it says and rests on, or an unknown one and why. */
    private static Map<String, String> states(DecisionFacts facts) {
        Map<String, String> states = new LinkedHashMap<>();
        for (DecisionFact fact : facts.facts()) {
            if (fact.name() != null) {
                states.put(fact.name(), fact.value() + " (codes " + fact.codes() + ", records " + fact.recordIds()
                        + ", " + fact.source() + ")");
            }
        }
        for (String name : facts.unknown()) {
            String reason = facts.unavailable().get(name);
            states.putIfAbsent(name, reason != null ? "unavailable now (" + reason + ")" : "not integrated");
        }
        return states;
    }

    private boolean drawn(String name) {
        return entries.stream().anyMatch(entry -> entry.block() == BLOCK && entry.matchesLabel(name));
    }

    /** The first line of each label in the DECISION FACTS block. */
    private static Map<String, InspectedPrompt.Line> blockLines(InspectedPrompt prompt) {
        Map<String, InspectedPrompt.Line> lines = new HashMap<>();
        for (InspectedPrompt.Line line : prompt.lines()) {
            if (line.kind() == InspectedPrompt.Kind.ENTRY && line.block() == BLOCK) {
                lines.putIfAbsent(line.entryLine().label(), line);
            }
        }
        return lines;
    }
}
