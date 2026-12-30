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
package io.contexa.contexacore.monitoring.ai;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.baseline.BaselineView;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.decision.DecisionFact;
import io.contexa.contexacore.autonomous.context.decision.DecisionFacts;
import io.contexa.contexacore.autonomous.context.decision.Deviation;
import io.contexa.contexacore.autonomous.context.decision.DeviationDimension;
import io.contexa.contexacore.autonomous.context.support.SecuritySemanticNormalizer;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;
import io.contexa.contexacore.autonomous.tiered.prompt.PromptFactLines;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionCitationCheck;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContract;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionOutputContractV4;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptSections;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport;
import io.contexa.contexacore.std.components.prompt.PromptRuntimeTelemetrySupport.ModelCallTotals;
import io.contexa.contexacore.utils.SensitiveValueSanitizer;

import java.time.DayOfWeek;
import java.time.Instant;
import java.time.format.TextStyle;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The console columns of one decision row, read from what the engine already put on the event and
 * the processing result: the attempt it was, the stage and source of the action, when it takes effect, who acted and
 * on what, the bundle, the most likely explanation, how much context the model had, the tokens and calls, and the
 * summary the decision detail shows. Nothing here changes a decision; a value the engine did not keep stays null.
 */
public final class DecisionConsoleColumns {

    /** The most a decision summary keeps, in characters. */
    static final int SUMMARY_LIMIT = 16_000;

    public static final String ATTEMPT_FIRST = "FIRST";
    public static final String ATTEMPT_RETRY = "RETRY";
    public static final String ATTEMPT_AGAIN = "AGAIN";
    public static final String ATTEMPT_TIMEOUT = "TIMEOUT";
    public static final String ATTEMPT_REJECTED = "REJECTED";

    public static final String SOURCE_MODEL = "MODEL";
    public static final String SOURCE_ENGINE_CHANGED = "ENGINE_CHANGED";
    public static final String SOURCE_MODEL_LESS = "MODEL_LESS";

    /**
     * Whether an attempt that reached an action is a decision of its request, which the console lists and counts: the
     * first analysis, and a later one the model answered. When the model fails, the engine sets an action without it
     * and the request is asked about again; the answer then takes the place of that action, so it is a decision too. A
     * request asked about again without an answer keeps the action it had, and a retry repeats a decision.
     */
    public static boolean isDecision(String attemptKind, String decisionSource) {
        return ATTEMPT_FIRST.equals(attemptKind)
                || ATTEMPT_AGAIN.equals(attemptKind) && !SOURCE_MODEL_LESS.equals(decisionSource);
    }

    /** {@link #isDecision} as a condition on the decision rows of the alias. */
    public static String decisionRows(String alias) {
        return "(" + alias + ".attempt_kind = '" + ATTEMPT_FIRST + "' OR (" + alias + ".attempt_kind = '" + ATTEMPT_AGAIN
                + "' AND COALESCE(" + alias + ".decision_source, '') <> '" + SOURCE_MODEL_LESS + "'))";
    }

    /**
     * The rows of the alias that asked about a request again after a failure and got no answer of the model either:
     * the asking failed as the first one did, or it timed out or was rejected and no later try of it ended. The
     * request keeps the action it had, so it is not one without a decision.
     */
    public static String askedAgainInVain(String alias) {
        return "((" + alias + ".attempt_kind = '" + ATTEMPT_AGAIN + "' AND " + alias + ".decision_source = '"
                + SOURCE_MODEL_LESS + "') OR (" + unfinished(alias) + " AND " + alias
                + ".original_event_id IS NOT NULL AND " + decidedFirst(alias)
                + " AND NOT EXISTS (SELECT 1 FROM ctxa_ai_security_decision_observation again WHERE again.event_id = "
                + alias + ".event_id AND again.attempt_kind = '" + ATTEMPT_AGAIN + "')))";
    }

    /**
     * The rows of the alias whose request got no decision at all, a technical failure: a try that timed out or was
     * rejected, of a request no first analysis decided. A question asked again has an event of its own
     * ({@code original_event_id} names the first one), so the decision is looked for under the first event.
     */
    public static String noDecisionRows(String alias) {
        return "(" + unfinished(alias) + " AND NOT " + decidedFirst(alias) + ")";
    }

    /** The tries of the alias that ended without an action. */
    private static String unfinished(String alias) {
        return alias + ".attempt_kind IN ('" + ATTEMPT_TIMEOUT + "', '" + ATTEMPT_REJECTED + "')";
    }

    /** Whether the first analysis of the request a row of the alias belongs to reached an action. */
    private static String decidedFirst(String alias) {
        return "EXISTS (SELECT 1 FROM ctxa_ai_security_decision_observation decided WHERE decided.event_id = COALESCE("
                + alias + ".original_event_id, " + alias + ".event_id) AND decided.attempt_kind = '" + ATTEMPT_FIRST
                + "' AND decided.final_action IN ('ALLOW', 'CHALLENGE', 'ESCALATE', 'BLOCK'))";
    }

    public static final String TIMING_BEFORE_RESPONSE = "BEFORE_RESPONSE";
    public static final String TIMING_NEXT_REQUEST = "NEXT_REQUEST";

    /** The most usual values of one dimension a summary keeps; it says how many more there were. */
    static final int USUAL_VALUES = 6;

    /**
     * A code in the text of a broken rule ({@code REQUIRED_BLOCK_BOUNDARY_ACTION_MISMATCH}, {@code MIN_P1_...}); the
     * action a floor names ({@code CHALLENGE}) has no underscore and is no code.
     */
    private static final Pattern RULE_CODE = Pattern.compile("\\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\\b");

    /** The decision's console columns, in the order the writer inserts them. */
    public record Values(String attemptKind, String originalEventId, String decisionStage, String analysisDepth,
                         String decisionSource, String decisionChangeCause, String enforcementTiming, String actorKind,
                         String resourceClass, String promptBundleVersion, String promptContentHash,
                         String mostLikelyHypothesis,
                         String contextCoverageLevel, String baselineStatus, Integer unknownFactCount, Long promptTokens,
                         Long cachedPromptTokens, Long outputTokens, Integer modelCallCount, Long userWaitMs,
                         Long providerThrottleWaitMs, Boolean providerThrottleAcquired, String providerThrottleReason,
                         Long providerEstimatedTokens, Map<String, Object> summary, List<Reason> reasons,
                         boolean ruleBroken, SecurityDecisionCitationCheck citationCheck) {
    }

    /**
     * One reason code the model gave, with the fact it cites: the fact's name and value as the prompt stated them.
     *
     * @param factUnknown why the prompt did not know the fact (NOT_INTEGRATED, UNAVAILABLE_NOW), its value the reason
     *                    the prompt gave; null for a fact it stated
     * @param factNotDrawn whether the prompt numbered no fact with the cited ID
     */
    public record Reason(int rank, String code, String group, String factId, String factName, String factValue,
                         String factUnknown, boolean factNotDrawn) {
    }

    /** What a cited ID named in the prompt the model read. */
    public record CitedFact(String name, String value, String unknown, boolean notDrawn) {

        static final CitedFact NOT_KEPT = new CitedFact(null, null, null, false);
    }

    /** The most of a cited fact's value the summary keeps, in characters. */
    static final int FACT_VALUE_LIMIT = 300;

    private DecisionConsoleColumns() {
    }

    public static Values of(Map<String, Object> metadata, ProcessingResult result, ZeroTrustAction finalAction,
                            Instant now) {
        Map<String, Object> meta = metadata == null ? Map.of() : metadata;
        CanonicalSecurityContext context = meta.get("sealedEvidence.canonicalContext")
                instanceof CanonicalSecurityContext decided ? decided : null;
        DecisionFacts facts = context != null ? context.getDecisionFacts() : null;
        String attempt = attemptKind(meta, finalAction);
        String originalEventId = text(meta.get("judgedAgainEvent"));
        String stage = result != null && result.getAnalysisData() != null
                ? text(result.getAnalysisData().get("decisionAppliedStage")) : null;
        String depth = result != null && result.getAiAnalysisLevel() > 0 ? String.valueOf(result.getAiAnalysisLevel()) : null;
        String[] source = decisionSource(meta, result, stage);
        String timing = enforcementTiming(meta);
        // The facts of the prompt the reasons were given on; a result without them names the facts of the context only.
        List<Reason> reasons = reasons(result, facts, result != null && result.getPromptFacts() != null
                ? result.getPromptFacts() : PromptFactLines.read(null));
        // The calls of the whole decision; the single fields hold what the last call reported and stand in for a
        // decision whose calls are not listed.
        ModelCallTotals calls = PromptRuntimeTelemetrySupport.modelCallTotals(
                meta.get(PromptRuntimeTelemetrySupport.MODEL_CALLS));
        Long promptTokens = calls.promptTokens();
        if (promptTokens == null) {
            promptTokens = sum(longValue(meta.get("layer1ActualPromptTokens")),
                    longValue(meta.get("layer2ActualPromptTokens")));
        }
        if (promptTokens == null) {
            promptTokens = longValue(meta.get("actualPromptTokens"));
        }
        Long throttleWait = longValue(meta.get("providerThrottleWaitMs"));
        Boolean throttleEnabled = bool(meta.get("providerThrottleEnabled"));
        Long waited = TIMING_BEFORE_RESPONSE.equals(timing) ? waitedSince(meta.get("ingestAt"), now) : null;
        List<Map<String, Object>> breaches = ruleBreaches(meta);
        return new Values(
                attempt,
                originalEventId,
                stage,
                depth,
                source[0],
                source[1],
                timing,
                actorKind(text(meta.get("executionSubjectKind"))),
                resourceClass(context, meta),
                // The version the decision ran (v2.0) and its content hash, as fixed when it started.
                text(meta.get(SecurityDecisionPromptSections.EVENT_BUNDLE_VERSION)),
                text(meta.get(SecurityDecisionPromptSections.EVENT_BUNDLE_CONTENT_HASH)),
                mostLikely(result),
                context != null && context.getCoverage() != null && context.getCoverage().level() != null
                        ? context.getCoverage().level().name() : null,
                baselineStatus(context, meta),
                facts != null ? Integer.valueOf(facts.unknown().size())
                        : sizeOf(meta.get("promptEvidenceCompletenessReasons")),
                promptTokens,
                calls.cachedPromptTokens() != null ? calls.cachedPromptTokens()
                        : longValue(meta.get("cachedPromptTokens")),
                calls.outputTokens() != null ? calls.outputTokens() : longValue(meta.get("actualCompletionTokens")),
                modelCalls(meta),
                waited,
                throttleWait,
                throttleEnabled == null ? null : Boolean.TRUE.equals(throttleEnabled) && throttleWait != null,
                truncate(text(meta.get("providerThrottleSkippedReason")), 128),
                longValue(meta.get("providerThrottleEstimatedTokens")),
                summary(result, facts, meta, reasons, context, source[0], breaches),
                reasons,
                !breaches.isEmpty(),
                // What the response check found of the reason codes of the answer the decision kept;
                // none for a decision no model answer stands behind.
                result != null ? result.getCitationCheck() : null);
    }

    /**
     * The decision rules the model's answers that were kept break, as the layers kept
     * them on the event; each with the layer, the rule as the response check named it and its codes.
     */
    static List<Map<String, Object>> ruleBreaches(Map<String, Object> meta) {
        List<Map<String, Object>> breaches = new ArrayList<>();
        if (!(meta.get(PromptRuntimeTelemetrySupport.RULE_BREACHES) instanceof List<?> kept)) {
            return breaches;
        }
        for (Object entry : kept) {
            if (entry instanceof Map<?, ?> map && text(map.get("rule")) != null) {
                String rule = text(map.get("rule"));
                Map<String, Object> breach = new LinkedHashMap<>();
                breach.put("layer", truncate(text(map.get("layer")), 32));
                breach.put("rule", truncate(SensitiveValueSanitizer.sanitizeText(rule), 1_000));
                breach.put("codes", ruleCodes(rule));
                breaches.add(breach);
            }
        }
        return breaches;
    }

    /**
     * The codes of a broken rule: a boundary of the decision rules is named by its code, a minimum action floor by
     * {@code MINIMUM_ACTION_VIOLATION} and the codes of its rules ({@code MIN_P1_IDENTITY_DEVIATION}).
     */
    static List<String> ruleCodes(String rule) {
        List<String> codes = new ArrayList<>();
        Matcher matcher = RULE_CODE.matcher(rule);
        while (matcher.find()) {
            String code = matcher.group();
            if (!codes.contains(code)) {
                codes.add(code);
            }
        }
        return codes;
    }

    /**
     * A decision counts once. A row the engine wrote for a timeout or a rejection holds no decision; a
     * re-judgement of a model-less challenge and a retry that writes a kept result again are the same request once more.
     */
    static String attemptKind(Map<String, Object> meta, ZeroTrustAction finalAction) {
        String failure = text(meta.get("decisionFailureCategory"));
        if (finalAction == ZeroTrustAction.PENDING_ANALYSIS || Boolean.TRUE.equals(bool(meta.get("lateProcessingResultDiscarded")))) {
            if ("REJECTED_BACKPRESSURE".equals(failure)) {
                return ATTEMPT_REJECTED;
            }
            return ATTEMPT_TIMEOUT;
        }
        if (text(meta.get("judgedAgainEvent")) != null) {
            return ATTEMPT_AGAIN;
        }
        if (Boolean.TRUE.equals(bool(meta.get("decisionAuditPending")))) {
            return ATTEMPT_RETRY;
        }
        return ATTEMPT_FIRST;
    }

    /**
     * Who set the action: the model; the engine, over the model's answer (the second analysis
     * ended an ESCALATE, the escalation protection); no model (a technical fallback, an answer in no usable form, a
     * contract fallback). A stricter action kept in force is known only after the store and is set then.
     */
    static String[] decisionSource(Map<String, Object> meta, ProcessingResult result, String stage) {
        if (result != null && Boolean.TRUE.equals(result.getTechnicalFallbackApplied())
                || Boolean.FALSE.equals(bool(meta.get("rawExecutionSucceeded")))
                || result != null && Boolean.FALSE.equals(result.getLlmDecisionPresent())) {
            String category = result != null ? text(result.getTechnicalFallbackCategory()) : null;
            return new String[] {SOURCE_MODEL_LESS, truncate(category != null ? category : "TECHNICAL_FALLBACK", 64)};
        }
        if (text(meta.get("securityDecisionContractFallbackAction")) != null) {
            return new String[] {SOURCE_MODEL_LESS, "CONTRACT_FALLBACK"};
        }
        if (result != null && Boolean.TRUE.equals(result.getResponseActionFallbackApplied())) {
            String category = text(result.getResponseActionFallbackCategory());
            return new String[] {SOURCE_MODEL_LESS, truncate(category != null ? category : "RESPONSE_FORMAT", 64)};
        }
        if (result != null && result.getAutonomyConstraintReasons() != null
                && result.getAutonomyConstraintReasons().contains("LAYER2_ESCALATE_TERMINALIZED")) {
            return new String[] {SOURCE_ENGINE_CHANGED, "LAYER2_ESCALATE_TERMINALIZED"};
        }
        if ("ESCALATE_PROTECTION".equals(stage)) {
            return new String[] {SOURCE_ENGINE_CHANGED, "ESCALATE_PROTECTION"};
        }
        if (result != null && Boolean.TRUE.equals(result.getAutonomyConstraintApplied())) {
            return new String[] {SOURCE_ENGINE_CHANGED, "AUTONOMY_CONSTRAINT"};
        }
        return new String[] {SOURCE_MODEL, null};
    }

    /**
     * When the action takes effect: before the response for a synchronous decision, from the next
     * request for an asynchronous one, whose first request has gone by. The queue of the asynchronous analysis leaves
     * its marks; a synchronous decision has none.
     */
    static String enforcementTiming(Map<String, Object> meta) {
        if (Boolean.TRUE.equals(bool(meta.get("protectableSync")))) {
            return TIMING_BEFORE_RESPONSE;
        }
        boolean queued = meta.get("analysisQueuedAt") != null || meta.get("stripeId") != null;
        return queued ? TIMING_NEXT_REQUEST : TIMING_BEFORE_RESPONSE;
    }

    static String actorKind(String subjectKind) {
        if (subjectKind == null) {
            return null;
        }
        return switch (subjectKind.toUpperCase(Locale.ROOT)) {
            case "DELEGATED_AGENT", "AUTONOMOUS_AGENT" -> "AGENT";
            case "SERVICE_CLIENT" -> "SERVICE";
            default -> "HUMAN";
        };
    }

    static String resourceClass(CanonicalSecurityContext context, Map<String, Object> meta) {
        return resourceClass(context != null && context.getResource() != null
                ? context.getResource().getResourceClass() : null, meta.get("isSensitiveResource"));
    }

    /**
     * The resource class of a decision row: the class the canonical context gives the resource, else SENSITIVE when
     * the request marks the resource sensitive, else none. The labelled cases of the quality measurement take the class
     * of their input with this rule, so a case is counted under the class its decisions are.
     *
     * @param declared          the resource class of the canonical context, or null
     * @param sensitiveResource the request's {@code isSensitiveResource}: a flag, its text, or null
     */
    public static String resourceClass(String declared, Object sensitiveResource) {
        if (text(declared) != null) {
            return truncate(declared.toUpperCase(Locale.ROOT), 32);
        }
        if (Boolean.TRUE.equals(bool(sensitiveResource))) {
            return "SENSITIVE";
        }
        return null;
    }

    static String baselineStatus(CanonicalSecurityContext context, Map<String, Object> meta) {
        if (context != null && context.getWorkProfile() != null && context.getWorkProfile().getBaselineView() != null
                && context.getWorkProfile().getBaselineView().state() != null) {
            return context.getWorkProfile().getBaselineView().state().name();
        }
        Boolean established = bool(meta.get("learningPersonalBaselineEstablished"));
        return established == null ? null : established ? "ESTABLISHED" : "NONE";
    }

    /** The hypothesis the model marked most likely (v21 and v1.0); the first when it marked several, null for none. */
    static String mostLikely(ProcessingResult result) {
        if (result == null || result.getHypotheses() == null) {
            return null;
        }
        for (Map<String, Object> hypothesis : result.getHypotheses()) {
            if (hypothesis != null && "MOST_LIKELY".equalsIgnoreCase(text(hypothesis.get("assessment")))) {
                String id = text(hypothesis.get("id"));
                return id != null ? truncate(id.toUpperCase(Locale.ROOT), 16) : null;
            }
        }
        return null;
    }

    /**
     * The model calls of the decision: those listed, at least one per layer and one per corrective retry. A retry cut
     * at its limit is asked once more, a call the list alone holds.
     */
    static Integer modelCalls(Map<String, Object> meta) {
        Integer stages = sizeOf(meta.get("modelCallStages"));
        Integer retries = sizeOf(meta.get("securityDecisionOutputRetries"));
        Integer listed = sizeOf(meta.get(PromptRuntimeTelemetrySupport.MODEL_CALLS));
        if (stages == null && retries == null && listed == null) {
            return null;
        }
        return Math.max(listed == null ? 0 : listed, (stages == null ? 0 : stages) + (retries == null ? 0 : retries));
    }

    static List<Reason> reasons(ProcessingResult result, DecisionFacts facts, PromptFactLines lines) {
        List<Reason> reasons = new ArrayList<>();
        if (result == null || result.getReasonCodes() == null) {
            return reasons;
        }
        int rank = 1;
        for (SecurityDecisionOutputContract.Citation citation : result.getReasonCodes()) {
            if (citation == null || text(citation.code()) == null) {
                continue;
            }
            String code = truncate(citation.code().trim().toUpperCase(Locale.ROOT), 64);
            String factId = truncate(text(citation.fact()), 16);
            CitedFact fact = citedFact(facts, lines, factId);
            reasons.add(new Reason(rank++, code, group(code), factId, truncate(fact.name(), 160), fact.value(),
                    fact.unknown(), fact.notDrawn()));
        }
        return reasons;
    }

    private static String group(String code) {
        return SecurityDecisionOutputContractV4.REASON_CODES.stream()
                .filter(reasonCode -> reasonCode.code().equals(code))
                .map(reasonCode -> reasonCode.group().name())
                .findFirst().orElse(null);
    }

    private static CitedFact citedFact(DecisionFacts facts, PromptFactLines lines, String factId) {
        if (factId == null) {
            return CitedFact.NOT_KEPT;
        }
        Optional<DecisionFact> fact = facts == null ? Optional.empty()
                : facts.facts().stream().filter(found -> factId.equalsIgnoreCase(found.id())).findFirst();
        return fact.map(found -> new CitedFact(found.name(), factValue(found.value()), null, false))
                .orElseGet(() -> citedFact(lines, factId));
    }

    /**
     * What an ID named in the prompt a decision's model read. The facts the engine states of a request carry only the
     * IDs of their own block; the baseline, the session, the request, the past records and the facts the prompt did not
     * know have theirs in the prompt alone.
     */
    public static CitedFact citedFact(PromptFactLines lines, String factId) {
        if (factId == null || lines.isEmpty()) {
            return CitedFact.NOT_KEPT;
        }
        return lines.find(factId)
                .map(line -> new CitedFact(line.name(), factValue(line.value()),
                        line.unknown() != null ? line.unknown().name() : null, false))
                .orElseGet(() -> new CitedFact(null, null, null, true));
    }

    private static String factValue(String value) {
        return truncate(SensitiveValueSanitizer.sanitizeText(value), FACT_VALUE_LIMIT);
    }

    /**
     * What the decision detail shows: the reason codes with the facts they cite, the explanations
     * the model weighed, the differences from the usual, the unknown facts and the model's sentence. Bounded so a row
     * never carries the whole event.
     */
    static Map<String, Object> summary(ProcessingResult result, DecisionFacts facts, Map<String, Object> meta,
                                       List<Reason> reasons) {
        return summary(result, facts, meta, reasons, null, null, List.of());
    }

    /**
     * The summary with the usual values of the baseline view the prompt read, the model's sentence apart from
     * the engine's and the decision rules the model's answers still broke.
     */
    static Map<String, Object> summary(ProcessingResult result, DecisionFacts facts, Map<String, Object> meta,
                                       List<Reason> reasons, CanonicalSecurityContext context, String source,
                                       List<Map<String, Object>> breaches) {
        Map<String, Object> summary = new LinkedHashMap<>();
        List<Map<String, Object>> cited = new ArrayList<>();
        for (Reason reason : reasons) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("code", reason.code());
            item.put("group", reason.group());
            item.put("fact", reason.factId());
            if (reason.factName() != null) {
                item.put("factName", reason.factName());
                item.put("factValue", reason.factValue());
            }
            if (reason.factUnknown() != null) {
                item.put("factUnknown", reason.factUnknown());
            }
            if (reason.factNotDrawn()) {
                item.put("factNotDrawn", true);
            }
            cited.add(item);
        }
        summary.put("reasons", cited);
        if (result != null && result.getHypotheses() != null) {
            List<Map<String, Object>> hypotheses = new ArrayList<>();
            for (Map<String, Object> hypothesis : result.getHypotheses()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("id", hypothesis.get("id"));
                item.put("assessment", hypothesis.get("assessment"));
                item.put("for", hypothesis.get("for"));
                item.put("against", hypothesis.get("against"));
                hypotheses.add(item);
            }
            summary.put("hypotheses", hypotheses);
        }
        if (facts != null) {
            BaselineView view = context != null && context.getWorkProfile() != null
                    ? context.getWorkProfile().getBaselineView() : null;
            List<Map<String, Object>> deviations = new ArrayList<>();
            for (Deviation deviation : facts.deviations()) {
                Map<String, Object> item = new LinkedHashMap<>();
                item.put("dimension", deviation.dimension() != null ? deviation.dimension().name() : null);
                item.put("current", truncate(SensitiveValueSanitizer.sanitizeText(deviation.current()), 200));
                item.put("usual", truncate(SensitiveValueSanitizer.sanitizeText(deviation.usual()), 200));
                item.put("compared", deviation.compared());
                item.put("different", deviation.different());
                item.put("explanation", deviation.explanation() != null ? deviation.explanation().name() : null);
                item.put("explainedBy", deviation.explainedBy());
                // How often the request's value was seen and what the usual values were, as the prompt read them.
                item.put("seen", deviation.seen());
                item.put("of", deviation.of());
                List<String> usual = usualValues(view, deviation.dimension());
                if (!usual.isEmpty()) {
                    item.put("usualValues", usual.size() > USUAL_VALUES ? usual.subList(0, USUAL_VALUES) : usual);
                    if (usual.size() > USUAL_VALUES) {
                        item.put("usualMore", usual.size() - USUAL_VALUES);
                    }
                }
                deviations.add(item);
            }
            summary.put("deviations", deviations);
            // A row stored from here on keeps the usual values; a row without this mark was stored before.
            summary.put("usualKept", true);
            if (view != null) {
                // What the usual behaviour was learned from: the requests and the days it covers.
                summary.put("baselineLearned", view.learnedUpdates());
                summary.put("baselineDays", view.daysCovered());
            }
            Map<String, Object> unknown = new LinkedHashMap<>();
            for (String name : facts.unknown()) {
                unknown.put(name, unknownState(facts, name));
            }
            summary.put("unknown", unknown);
            summary.put("policySatisfied", facts.policy() != null ? facts.policy().satisfied() : null);
        }
        else if (meta.get("promptEvidenceCompletenessReasons") instanceof Collection<?> unknownReasons) {
            summary.put("unknownReasons", List.copyOf(unknownReasons));
        }
        // The model's own sentence and the engine's are kept apart; only the model's is shown as its words.
        String[] sentences = sentences(result, source);
        if (sentences[0] != null) {
            summary.put("modelReason", truncate(SensitiveValueSanitizer.sanitizeText(sentences[0]), 1_000));
        }
        if (sentences[1] != null) {
            summary.put("engineReason", truncate(SensitiveValueSanitizer.sanitizeText(sentences[1]), 1_000));
        }
        if (breaches != null && !breaches.isEmpty()) {
            summary.put("ruleBreaches", breaches);
        }
        return summary;
    }

    /** Nothing gives the fact. */
    public static final String UNKNOWN_NOT_INTEGRATED = "NOT_INTEGRATED";
    /** Its source could not give it for this request, for a reason that has no code of its own. */
    public static final String UNKNOWN_UNAVAILABLE_NOW = "UNAVAILABLE_NOW";

    /** The reasons a fact is unavailable for, by the code the summary keeps of each. */
    private static final Map<String, String> UNAVAILABLE_CODES = Map.of(
            DecisionFacts.NO_LEARNED_BASELINE, "NO_BASELINE",
            DecisionFacts.NO_DIMENSION_COMPARED, "NOTHING_TO_COMPARE",
            DecisionFacts.NOTHING_TO_COMPARE, "NOTHING_TO_COMPARE",
            DecisionFacts.NO_PEERS, "NO_PEERS",
            DecisionFacts.NO_SCOPE_GROUP_LISTS, "NOT_LEARNED_YET",
            DecisionFacts.NO_COHORT_DATA, "NOT_LEARNED_YET");

    /** Why the model was not told a fact: nothing gives it, or the reason its source gave for this request. */
    private static String unknownState(DecisionFacts facts, String name) {
        String reason = facts.unavailable().get(name);
        return reason == null ? UNKNOWN_NOT_INTEGRATED
                : UNAVAILABLE_CODES.getOrDefault(reason, UNKNOWN_UNAVAILABLE_NOW);
    }

    /**
     * The model's own sentence and the engine's, apart. The model's words are the reasoning its answer gave: the
     * one kept before the engine replaced it with a sentence of its own, else the reasoning of a decision the model
     * made, without the sentence the engine added when it changed the action. A decision made without the model, or a
     * reasoning the platform wrote, holds only the engine's sentence.
     *
     * @return the model's sentence and the engine's, each null when there is none
     */
    static String[] sentences(ProcessingResult result, String source) {
        if (result == null) {
            return new String[] {null, null};
        }
        String reasoning = text(result.getReasoning());
        String added = text(result.getAutonomyConstraintSummary());
        String kept = text(result.getLlmReasoning());
        String provenance = result.getFieldProvenance() != null ? text(result.getFieldProvenance().get("reasoning"))
                : null;
        if (kept != null) {
            return new String[] {kept, reasoning != null && !reasoning.equals(kept) ? reasoning : null};
        }
        boolean platform = provenance != null && provenance.toUpperCase(Locale.ROOT).startsWith("PLATFORM");
        if (reasoning == null || platform || SOURCE_MODEL_LESS.equals(source)) {
            return new String[] {null, reasoning};
        }
        if (added != null && reasoning.equals(added)) {
            return new String[] {null, added};
        }
        if (added != null && reasoning.endsWith("\n" + added)) {
            return new String[] {text(reasoning.substring(0, reasoning.length() - added.length() - 1)), added};
        }
        return new String[] {reasoning, null};
    }

    /**
     * The usual values of a dimension in the baseline view the prompt read, in the notation the comparison names
     * the request's value with, the most frequent first where the view counts them; none without a view.
     */
    static List<String> usualValues(BaselineView view, DeviationDimension dimension) {
        List<String> values = new ArrayList<>();
        if (view == null || dimension == null) {
            return values;
        }
        switch (dimension) {
            case TIME -> view.usualHours().forEach(hour -> values.add(String.format(Locale.ROOT, "%02d", hour)));
            case DAY -> view.usualDays().stream().filter(day -> day >= 1 && day <= 7)
                    .forEach(day -> values.add(DayOfWeek.of(day).getDisplayName(TextStyle.SHORT, Locale.ROOT)));
            case NETWORK -> values.addAll(view.usualNetworks());
            case DEVICE -> {
                if (!view.usualDevices().isEmpty()) {
                    values.addAll(view.usualDevices());
                } else {
                    values.addAll(view.usualBrowsers());
                    values.addAll(view.usualOperatingSystems());
                }
            }
            case LOGIN_METHOD -> values.addAll(view.usualLoginMethods());
            case TARGET -> values.addAll(view.usualTargets());
            case ACTION -> view.actionCounts().entrySet().stream()
                    .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
                    .forEach(entry -> values.add(entry.getKey()));
            case RESOURCE_CLASS -> {
                for (String entry : view.resourceClasses()) {
                    int split = entry.lastIndexOf('=');
                    String name = SecuritySemanticNormalizer.normalizeResourceClass(split > 0 ? entry.substring(0, split)
                            : entry);
                    if (name != null && !values.contains(name)) {
                        values.add(name);
                    }
                }
            }
            default -> {
                // The size and the rate say their usual value in the comparison itself.
            }
        }
        List<String> bounded = new ArrayList<>();
        for (String value : values) {
            String text = truncate(SensitiveValueSanitizer.sanitizeText(value), 80);
            if (text != null && !text.isBlank() && !bounded.contains(text)) {
                bounded.add(text);
            }
        }
        return bounded;
    }

    private static Long waitedSince(Object ingestAt, Instant now) {
        Long ingested = longValue(ingestAt);
        if (ingested == null || now == null) {
            return null;
        }
        long waited = now.toEpochMilli() - ingested;
        return waited >= 0 ? waited : null;
    }

    private static Long sum(Long first, Long second) {
        if (first == null && second == null) {
            return null;
        }
        return (first == null ? 0 : first) + (second == null ? 0 : second);
    }

    private static Integer sizeOf(Object value) {
        return value instanceof Collection<?> collection ? collection.size() : null;
    }

    static Long longValue(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value instanceof String text && !text.isBlank()) {
            try {
                return Long.parseLong(text.trim());
            }
            catch (NumberFormatException ignored) {
                return null;
            }
        }
        return null;
    }

    private static Boolean bool(Object value) {
        if (value instanceof Boolean flag) {
            return flag;
        }
        if (value instanceof String text && !text.isBlank()) {
            return Boolean.parseBoolean(text.trim());
        }
        return null;
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String text = value.toString().trim();
        return text.isEmpty() ? null : text;
    }

    private static String truncate(String value, int length) {
        return value == null || value.length() <= length ? value : value.substring(0, length);
    }
}
