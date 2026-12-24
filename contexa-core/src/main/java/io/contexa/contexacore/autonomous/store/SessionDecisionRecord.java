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
package io.contexa.contexacore.autonomous.store;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.baseline.BaselineViewCalculator;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.context.support.ActionFamilyResolver;
import io.contexa.contexacore.autonomous.event.publisher.ZeroTrustEventPublisher;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One decision of a session, kept in the order the session made its requests: when the request was observed, what it
 * asked for and how it ended (a Zero Trust action, or {@link #AUTHORIZATION_DENIED} for a refused authorization),
 * with the request's target and item count so the session's work under an approval can be counted. Stored as
 * one tab-separated line; a line of the six fields written before reads without them.
 *
 * @param target the URL template's variables bound to the path ({@code projectKey=GB-500}), null without a template
 * @param items  how many items the request asked for, null when the host did not say
 * @param ending what the outcome alone does not say of how the request ended: {@link #HELD}, {@link #CONFIRMED} or
 *               {@link #STOPPED}; null when there is nothing to add
 */
public record SessionDecisionRecord(
        Instant at,
        String method,
        String path,
        String query,
        String actionFamily,
        String outcome,
        String target,
        Integer items,
        @JsonInclude(JsonInclude.Include.NON_NULL) String ending) {

    public static final String AUTHORIZATION_DENIED = "AUTHORIZATION_DENIED";

    /** No decision was made on the request: the action already in force stopped it before it reached a protected method. */
    public static final String HELD = "HELD";

    /** No decision was made on the request: it ran because the person accountable for the agent had confirmed it. */
    public static final String CONFIRMED = "CONFIRMED";

    /**
     * The decision came before the method ran and stopped it, so the items the request asked for were not given. Said only
     * of a request with an item count; a decision made after the method ran stopped nothing.
     */
    public static final String STOPPED = "STOPPED";

    /** The event metadata key that says a request ran, confirmed, without a decision on it. */
    public static final String CONFIRMED_RUN_KEY = "agentConfirmedRun";

    /** The context metadata key under which the session's decisions travel as records. */
    public static final String METADATA_KEY = "sessionDecisionRecords";

    private static final int FIELDS_BEFORE_W25 = 6;
    private static final int FIELDS = 8;
    /** A line with an ending has one field more, so a node of an earlier release still reads every other line. */
    private static final int FIELDS_WITH_ENDING = 9;
    private static final Set<String> ENDINGS = Set.of(HELD, CONFIRMED, STOPPED);
    /** The actions that stop a request once they are in force. */
    private static final Set<String> STOPPING = Set.of(ZeroTrustAction.CHALLENGE.name(), ZeroTrustAction.ESCALATE.name(),
            ZeroTrustAction.BLOCK.name());

    /** A decision without a target or an item count. */
    public SessionDecisionRecord(Instant at, String method, String path, String query, String actionFamily,
                                 String outcome) {
        this(at, method, path, query, actionFamily, outcome, null, null);
    }

    /** A decision made on the request. */
    public SessionDecisionRecord(Instant at, String method, String path, String query, String actionFamily,
                                 String outcome, String target, Integer items) {
        this(at, method, path, query, actionFamily, outcome, target, items, null);
    }

    /** The decision of an event's request, with its observed time and request facts. */
    public static SessionDecisionRecord of(SecurityEvent event, String outcome) {
        Map<String, Object> metadata = event.getMetadata() != null ? event.getMetadata() : Map.of();
        String path = text(metadata.get("requestPath") != null ? metadata.get("requestPath") : metadata.get("fullPath"));
        String template = text(metadata.get("protectableResourceUrl") != null
                ? metadata.get("protectableResourceUrl") : metadata.get("resourceUrlTemplate"));
        Integer items = items(metadata.get("requestItems"));
        return new SessionDecisionRecord(
                event.getTimestamp(),
                text(metadata.get("httpMethod")),
                path,
                text(metadata.get("queryString")),
                actionFamilyOf(metadata),
                outcome,
                BaselineViewCalculator.target(template, path),
                items,
                ending(metadata, outcome, items));
    }

    /**
     * An event of a request that was let through carries how its method ended; one that says the method did not run, and
     * ends under an action that stops requests, is of a stopped request. A web filter's stop was checked by the URL alone
     * and is no decision on the request. In the report-only mode nothing is stopped.
     */
    private static String ending(Map<String, Object> metadata, String outcome, Integer items) {
        if (Boolean.TRUE.equals(metadata.get(CONFIRMED_RUN_KEY))) {
            return CONFIRMED;
        }
        if (outcome == null || !STOPPING.contains(outcome)
                || !ZeroTrustEventPublisher.METHOD_NOT_RUN.equals(metadata.get("methodExecutionOutcome"))) {
            return null;
        }
        if ("URL_POLICY".equals(metadata.get("authorizationCheck"))) {
            return HELD;
        }
        return items != null && !"SHADOW".equalsIgnoreCase(String.valueOf(metadata.get("decisionBoundaryMode")))
                ? STOPPED : null;
    }

    /** Whether an action already in force stopped the request, so that its outcome is no decision on it. */
    public boolean heldInForce() {
        return HELD.equals(ending);
    }

    /** Whether the request ran because its accountable person confirmed it, so that its outcome is no decision on it. */
    public boolean confirmedAndRun() {
        return CONFIRMED.equals(ending);
    }

    /** Whether the request is known not to have run. */
    public boolean stoppedBeforeItRan() {
        return HELD.equals(ending) || STOPPED.equals(ending);
    }

    /**
     * The records with the target of each request that has none and whose path another request has too. A request a
     * filter stopped was never matched to its URL template; sent again after the check it was.
     *
     * @param path   the path of the request being decided, null when it has none
     * @param target the target of the request being decided, null when it has none
     */
    public static List<SessionDecisionRecord> withTargets(List<SessionDecisionRecord> records, String path,
                                                          String target) {
        if (records == null) {
            return List.of();
        }
        Map<String, String> targets = new HashMap<>();
        if (path != null && target != null) {
            targets.put(path, target);
        }
        for (SessionDecisionRecord record : records) {
            if (record != null && record.path() != null && record.target() != null) {
                targets.putIfAbsent(record.path(), record.target());
            }
        }
        List<SessionDecisionRecord> known = new ArrayList<>();
        for (SessionDecisionRecord record : records) {
            if (record != null) {
                known.add(record.target() == null && record.path() != null ? record.withTarget(targets.get(record.path()))
                        : record);
            }
        }
        return known;
    }

    private SessionDecisionRecord withTarget(String known) {
        return new SessionDecisionRecord(at, method, path, query, actionFamily, outcome, known, items, ending);
    }

    private static Integer items(Object value) {
        if (value instanceof Number number) {
            return number.intValue() > 0 ? number.intValue() : null;
        }
        String text = text(value);
        if (text == null) {
            return null;
        }
        try {
            int items = Integer.parseInt(text.trim());
            return items > 0 ? items : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }

    /** The request's action family, the one the context gives it; null when no fact of the request names one. */
    private static String actionFamilyOf(Map<String, Object> metadata) {
        ActionFamily family = ActionFamilyResolver.resolve(metadata).family();
        return family != ActionFamily.UNKNOWN ? family.name() : null;
    }

    public String encode() {
        String line = String.join("\t", field(at != null ? at.toString() : null), field(method), field(path), field(query),
                field(actionFamily), field(outcome), field(target), field(items != null ? items.toString() : null));
        return ending != null ? line + "\t" + field(ending) : line;
    }

    /** The records a metadata value holds, in order; anything else in it is not a record. */
    public static List<SessionDecisionRecord> listOf(Object value) {
        List<SessionDecisionRecord> records = new ArrayList<>();
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item instanceof SessionDecisionRecord record) {
                    records.add(record);
                }
            }
        }
        return records;
    }

    /** The record of a stored line; null when the line is not one. */
    public static SessionDecisionRecord decode(String line) {
        if (line == null) {
            return null;
        }
        String[] fields = line.split("\t", -1);
        boolean ended = fields.length == FIELDS_WITH_ENDING && ENDINGS.contains(fields[FIELDS]);
        if (fields.length != FIELDS && fields.length != FIELDS_BEFORE_W25 && !ended) {
            return null;
        }
        Instant at;
        try {
            at = fields[0].isEmpty() ? null : Instant.parse(fields[0]);
        } catch (RuntimeException e) {
            return null;
        }
        // A family stored before the one vocabulary (CREATE, UPDATE) reads as the family it names today.
        boolean full = fields.length >= FIELDS;
        return new SessionDecisionRecord(at, blank(fields[1]), blank(fields[2]), blank(fields[3]),
                ActionFamily.nameOrRaw(blank(fields[4])), blank(fields[5]), full ? blank(fields[6]) : null,
                full ? items(blank(fields[7])) : null, ended ? fields[FIELDS] : null);
    }

    /** The record as a line of facts: "2026-09-30T14:01:00Z | GET /api/x?y | READ | ALLOW". */
    public String describe() {
        String request = (method != null ? method + " " : "") + (path != null ? path : "")
                + (query != null ? "?" + query : "");
        return (at != null ? at.toString() : "-") + " | " + (request.isBlank() ? "-" : request.trim()) + " | "
                + (actionFamily != null ? actionFamily : "-") + " | " + (outcome != null ? outcome : "-");
    }

    private static String text(Object value) {
        return value != null && !value.toString().isBlank() ? value.toString() : null;
    }

    private static String field(String value) {
        return value != null ? value.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ') : "";
    }

    private static String blank(String value) {
        return value.isEmpty() ? null : value;
    }
}
