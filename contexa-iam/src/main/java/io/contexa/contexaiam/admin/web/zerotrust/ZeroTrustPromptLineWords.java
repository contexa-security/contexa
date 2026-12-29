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
package io.contexa.contexaiam.admin.web.zerotrust;

import io.contexa.contexacore.autonomous.context.support.PastDeniedDecisions;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The words of the prompt lines a reason cites beside the engine's comparisons: the baseline's state, the session, the
 * request itself, the records looked up and where they came from, the delegation and the past records. The engine
 * writes each for the model ({@code 1 so far: 16:43 (0 min before this request) READ another target -> ALLOW}); the
 * administrator reads it in the request's language. A line, or a part of one, in a notation this does not know keeps
 * its text; the original stays with the fact on the screen.
 */
final class ZeroTrustPromptLineWords {

    private static final String F = "zt.console.ui.decision.fact.";
    private static final String BASELINE = "zt.console.ui.decision.baseline.";
    private static final String DECIDED = "zt.console.ui.action.";
    private static final String SEPARATOR = " · ";
    private static final String CUT = " …";

    private static final Pattern STATE = Pattern.compile("^([A-Z][A-Z_]*)(?: \\((.*))?$");
    private static final Pattern LEARNED = Pattern.compile("^([0-9]+) learned requests?$");
    private static final Pattern NEEDED = Pattern.compile("^(?:not established: )?([0-9]+) of ([0-9]+) learned requests?$");
    private static final Pattern DATES = Pattern.compile("^(?:not established: )?learned on ([0-9]+) of ([0-9]+) dates?$");
    private static final Pattern STILL_CHANGING = Pattern.compile("^(?:not established: )?only ([0-9]+) learnings? to check"
            + " that new values stopped \\(([0-9]+) needed\\)$");
    private static final Pattern OBSERVED = Pattern.compile("^([0-9]+) observations?$");
    private static final Pattern PAST_RECORDS = Pattern.compile("^([0-9]+) personal past records?$");
    private static final Pattern NOT_COMPARABLE = Pattern.compile("^vocabulary migration: ([0-9]+) observations? not"
            + " comparable$");
    /** What only repeats the state the line begins with. */
    private static final Set<String> RESTATED = Set.of("personal baseline AVAILABLE", "personal baseline NO_DATA");
    /** How a past decision that did not allow ended, by the words the line states it in. */
    private static final Map<String, String> ENDED = Map.of(
            PastDeniedDecisions.VERIFIED_BY_STEP_UP, "verified",
            PastDeniedDecisions.RELEASED_BY_ADMINISTRATOR, "released",
            PastDeniedDecisions.CONFIRMED_BY_ACCOUNTABLE_PERSON, "confirmed",
            PastDeniedDecisions.NOT_VERIFIED, "notVerified",
            PastDeniedDecisions.NOT_ASKED, "notAsked");
    /** The decision of a past record, by the word its line states it with. */
    private static final Map<String, String> RECORDED_DECISION = Map.of("allowed", "ALLOW", "challenged", "CHALLENGE",
            "escalated", "ESCALATE", "blocked", "BLOCK");
    private static final Pattern SUBJECT = Pattern.compile("^agent (\\S+) acting for (\\S+), learned from this agent's own"
            + " requests$");

    private static final Pattern SO_FAR = Pattern.compile("^([0-9]+) so far: (.+)$");
    private static final Pattern EARLIER = Pattern.compile("^(?:([0-9]{2}:[0-9]{2})(?: \\(([^)]+)\\))? )?(\\S+)"
            + "( this target| another target)?(?: ([0-9,]+) items)? -> (.+)$");
    private static final Pattern HELD = Pattern.compile("^held by the ([A-Z_]+) in force$");
    private static final Pattern VERIFIED = Pattern.compile("^at ([0-9]{2}:[0-9]{2})(?: \\(([^)]+)\\))?(.*)$");
    private static final Pattern IN_LAST = Pattern.compile("^([0-9]+) in last ([0-9]+) min$");
    private static final Pattern RATE = Pattern.compile("^([0-9,]+) requests? in last ([0-9]+) min(?: \\(.*\\))?$");

    private static final Pattern LOGIN = Pattern.compile("^(.+?)(?: \\((?!assurance )[^()]+\\))?(?: \\(assurance ([^()]+)\\))?$");
    private static final Pattern DENIED_LATELY = Pattern.compile("^([0-9]+) denied in last ([0-9]+) min \\((.+)\\)$");
    private static final String LAST_MFA = "last MFA ";
    private static final Pattern RELATIVE = Pattern.compile("^[0-9]+ (?:min|h|days) (?:before|after) this request$");
    private static final Pattern TOKEN_PART = Pattern.compile("^(grant|client|issued|expires|actor chain depth) (.+)$");

    private static final Pattern ROLES = Pattern.compile("^(.+?)(?:; source .+)?$");
    private static final Pattern CLOCK = Pattern.compile("^(Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([0-9]{2}:[0-9]{2})(.*)$");
    private static final Pattern REQUEST = Pattern.compile("^([A-Z_]+)(?: \\([a-z ]+\\))? ([A-Z]+)"
            + "(?: \\(template ([^,)]+)(?:, method .+)?\\)?)?$");
    private static final Pattern TARGET = Pattern.compile("^.*\\(business label in UNTRUSTED TEXT\\), category (\\S+)$");
    private static final Pattern SCOPE = Pattern.compile("^(.+?)=(.+) \\(host record of the target\\)$");
    private static final Pattern ITEMS = Pattern.compile("^([0-9,]+) items$");
    private static final Pattern SENSITIVITY = Pattern.compile("^sensitivity ([A-Z_]+)$");
    private static final Pattern ADDRESS = Pattern.compile("^(\\S+) \\((\\S+?)(?:, zone ([A-Z_]+))?\\)$");
    private static final Pattern DEVICE = Pattern.compile("^(.+?) \\((not seen|seen) in past records\\)$");
    private static final Pattern EFFECT = Pattern.compile("^(ALLOW|DENY)(?: \\(.+\\))?$");

    private static final Pattern LOOKED_UP = Pattern.compile("^(approvals|tickets|assignment|on-call|travel|access history)"
            + " (?:looked up, (?:([0-9]+) found|none found)|(not looked up))$");
    private static final String NOT_ASKED = "no company rule asks for them for this request";
    private static final Pattern RECORDED = Pattern.compile("^(approval|ticket|delegation) (.+?) recorded"
            + "(?: by (.+?)(?: \\((this request's agent|the delegator|this request's subject)\\))?|, author not stated,)"
            + " (time not stated|[0-9]+ (?:min|h|days) (?:before|after) this request|[0-9]{4}-\\S+)$");
    private static final Pattern DELEGATED = Pattern.compile("^agent (\\S+) for (\\S+), chain depth [0-9]+, objective .+?,"
            + " allowed (.+?), expires (.+?)(?:, limits (.+?))?, proof (.+?), drift (yes|no|not compared)(?: \\(.*)?$");
    private static final Pattern CONTROL = Pattern.compile(
            "^(approval required|privileged export allowed|containment only): (yes|no)$");
    private static final Pattern CLIENT_NOW = Pattern.compile("^this request (.+) seen ([0-9]+) times? before$");
    private static final Pattern ALLOWED = Pattern.compile("^([A-Z_, |]+) on (.+)$");
    private static final Pattern ITEM_LIMIT = Pattern.compile("^([0-9,]+) items per request$");

    private static final Pattern COUNTS = Pattern.compile("^([A-Z_]+) on this target ([0-9]+)(?: \\(last ([^)]+)\\))?;"
            + " on other targets ([0-9]+)(?: \\(last ([^)]+)\\))?(?:; target not known ([0-9]+))?; entry point (.+?)"
            + " (first used now|used ([0-9]+) times? before)$");
    private static final Pattern DENIED = Pattern.compile("^([0-9]{2}-[0-9]{2} (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun))"
            + "( [0-9]{2}:[0-9]{2})(?: \\(([^)]+)\\))? ([A-Z_]+) .*-> ([A-Z_]+)(?: \\((.+)\\))?$");
    private static final Pattern RECORD = Pattern.compile("^([0-9]{2}-[0-9]{2} (?:Mon|Tue|Wed|Thu|Fri|Sat|Sun))"
            + "( [0-9]{2}:[0-9]{2})(?: \\(([^)]+)\\))? / ([A-Z_]+) / (.+)$");

    private final ZeroTrustFactWords words;

    ZeroTrustPromptLineWords(ZeroTrustFactWords words) {
        this.words = words;
    }

    /** The line's value in words, or null for a line this reads no notation of. */
    String words(String name, String value, boolean cut) {
        return switch (name) {
            case "BaselineStatus" -> baseline(value);
            case "BaselineSubject" -> baselineSubject(value);
            case "RequestsInSession" -> requests(value, cut);
            case "ChallengeVerified" -> verified(value);
            case "LoginMethod" -> login(value);
            case "RecentDenied" -> matched(DENIED_LATELY, value, m -> message("window.denied", value, m.group(1),
                    m.group(2), m.group(3)));
            case "FailedLogins", "MfaFailures" -> matched(IN_LAST, value, m -> message("window.count", value, m.group(1),
                    m.group(2)));
            case "RecentRequests" -> matched(RATE, value, m -> message("window.requests", value, m.group(1), m.group(2)));
            case "Credential" -> credential(value);
            case "Roles", "Permissions" -> matched(ROLES, value, m -> m.group(1));
            case "Time" -> matched(CLOCK, value, m -> message("time", value, words.day(m.group(1)), m.group(2)));
            case "Action" -> matched(REQUEST, value, m -> message("request", value, words.action(m.group(1)), m.group(2),
                    m.group(3) != null ? m.group(3) : ""));
            case "Target" -> matched(TARGET, value, m -> message("target.category", value, words.category(m.group(1))));
            case "TargetScope" -> matched(SCOPE, value, m -> message("target.scope", value, m.group(1), m.group(2)));
            case "Size" -> matched(ITEMS, value, m -> message("items", value, m.group(1)));
            case "ResourceClass" -> resourceClass(value);
            case "Network" -> matched(ADDRESS, value, m -> message(m.group(3) != null ? "address.zoned" : "address", value,
                    m.group(1), m.group(2), m.group(3) != null ? words.zone(m.group(3)) : ""));
            case "Device" -> device(value);
            case "AuthorizationEffect" -> matched(EFFECT, value, m -> message("authorization." + m.group(1), value));
            case "RecordsLookedUp" -> lookedUp(value);
            case "RecordProvenance" -> each(value, cut, this::recorded);
            case "Delegation" -> matched(DELEGATED, value, m -> delegation(m, value));
            case "DelegationControls" -> each(value, cut, part -> matched(CONTROL, part, m -> message("control."
                    + m.group(1).replace(' ', '-') + "." + m.group(2), part)));
            case "UsualClients" -> each(value, cut, part -> matched(CLIENT_NOW, part, m -> message("client.now", part,
                    m.group(1), m.group(2))));
            case "UsualSequence" -> "none learned; this request is its session's first operation".equals(value)
                    ? message("sequence.first", value) : null;
            case "PastRecordCounts" -> matched(COUNTS, value, m -> counts(m, value));
            case "PastDeniedDecision" -> matched(DENIED, value, m -> denied(m, value));
            case "PastRecord", "SimilarCase" -> matched(RECORD, value, m -> past(m, value));
            default -> null;
        };
    }

    /** Why the prompt did not know a fact, as its UNKNOWN line states it. */
    String unknownReason(String reason) {
        return switch (reason) {
            case "no learned baseline" -> message("unknown.noBaseline", reason);
            case "no peers besides the user" -> message("unknown.noPeers", reason);
            default -> words.codes(reason);
        };
    }

    // ----- the baseline

    private String baseline(String value) {
        Matcher m = STATE.matcher(value);
        if (!m.matches()) {
            return null;
        }
        String state = words.message(BASELINE + m.group(1), null);
        if (state == null || state.isEmpty()) {
            state = words.message(BASELINE + "unknown", m.group(1));
        }
        List<String> parts = new ArrayList<>(List.of(state));
        String details = m.group(2) == null ? "" : m.group(2);
        details = details.endsWith(")") ? details.substring(0, details.length() - 1) : details;
        for (String detail : details.split("[,;] ")) {
            String word = baselineDetail(detail.trim());
            if (word != null) {
                parts.add(word);
            }
        }
        return String.join(SEPARATOR, parts);
    }

    /** One part of the state's details in words; null for a part that only repeats the state. */
    private String baselineDetail(String detail) {
        if (detail.isEmpty() || RESTATED.contains(detail)) {
            return null;
        }
        switch (detail) {
            case "no learned requests" -> {
                return message("baseline.noneLearned", detail);
            }
            case "no observations" -> {
                return message("baseline.noObservations", detail);
            }
            case "account flagged new" -> {
                return message("baseline.accountNew", detail);
            }
            case "account not new" -> {
                return message("baseline.accountKnown", detail);
            }
            case "personal baseline SERVICE_UNAVAILABLE" -> {
                return message("baseline.unreadable", detail);
            }
            default -> {
            }
        }
        Matcher observed = OBSERVED.matcher(detail);
        if (observed.matches()) {
            return message("baseline.observations", detail, observed.group(1));
        }
        Matcher records = PAST_RECORDS.matcher(detail);
        if (records.matches()) {
            return message("baseline.records", detail, records.group(1));
        }
        Matcher notComparable = NOT_COMPARABLE.matcher(detail);
        if (notComparable.matches()) {
            return message("baseline.notComparable", detail, notComparable.group(1));
        }
        Matcher needed = NEEDED.matcher(detail);
        if (needed.matches()) {
            return message("baseline.needed", detail, needed.group(1), needed.group(2));
        }
        Matcher dates = DATES.matcher(detail);
        if (dates.matches()) {
            return message("baseline.dates", detail, dates.group(1), dates.group(2));
        }
        Matcher changing = STILL_CHANGING.matcher(detail);
        if (changing.matches()) {
            return message("baseline.stopped", detail, changing.group(1), changing.group(2));
        }
        // The requests learned are the first number of the state; what follows says how many are needed.
        Matcher learned = LEARNED.matcher(detail);
        return learned.matches() ? message("baseline.learned", detail, learned.group(1)) : words.codes(detail);
    }

    private String baselineSubject(String value) {
        return matched(SUBJECT, value, m -> message("baseline.agent", value, m.group(1), m.group(2)));
    }

    // ----- the session

    private String requests(String value, boolean cut) {
        if ("this is the first".equals(value)) {
            return message("session.first", value);
        }
        return matched(SO_FAR, value, m -> message("session.soFar", value, m.group(1), each(m.group(2), cut, this::earlier)));
    }

    /** {@code 16:43 (0 min before this request) READ another target 11 items -> ALLOW}. */
    private String earlier(String part) {
        Matcher m = EARLIER.matcher(part);
        if (!m.matches()) {
            return null;
        }
        List<String> parts = new ArrayList<>();
        if (m.group(1) != null) {
            parts.add(m.group(1));
        }
        parts.add(words.action(m.group(3)));
        if (m.group(4) != null) {
            parts.add(message(" this target".equals(m.group(4)) ? "target.this" : "target.other", m.group(4)));
        }
        if (m.group(5) != null) {
            parts.add(message("items", m.group(5), m.group(5)));
        }
        Matcher held = HELD.matcher(m.group(6));
        String outcome = held.matches() ? message("session.held", m.group(6), decided(held.group(1)))
                : decided(m.group(6));
        return message("session.earlier", part, String.join(" ", parts), outcome);
    }

    private String verified(String value) {
        if ("none".equals(value)) {
            return message("verified.none", value);
        }
        return matched(VERIFIED, value, m -> {
            String at = m.group(2) != null ? message("dated", value, m.group(1), words.relative(m.group(2))) : m.group(1);
            return message(m.group(3).contains("from the network address and device of this request")
                    ? "verified.sameClient" : "verified.at", value, at);
        });
    }

    /** {@code PASSWORD (TOKEN) (assurance AAL2), 2 min before this request, MFA verified; source host}. */
    private String login(String value) {
        String[] pieces = value.split("; source ")[0].split(", ");
        List<String> parts = new ArrayList<>();
        Matcher head = LOGIN.matcher(pieces[0]);
        if (!head.matches()) {
            return null;
        }
        parts.add(words.codes(head.group(1)));
        if (head.group(2) != null) {
            parts.add(message("login.assurance", pieces[0], head.group(2)));
        }
        for (int i = 1; i < pieces.length; i++) {
            String piece = pieces[i];
            parts.add(switch (piece) {
                case "MFA verified" -> message("login.mfa", piece);
                case "MFA not verified" -> message("login.noMfa", piece);
                default -> RELATIVE.matcher(piece).matches() ? message("login.at", piece, words.relative(piece))
                        : piece.startsWith(LAST_MFA) ? message("login.lastMfa", piece,
                        words.relative(piece.substring(LAST_MFA.length()))) : words.codes(piece);
            });
        }
        return String.join(SEPARATOR, parts);
    }

    // ----- the request

    /** {@code delegated access token, grant token-exchange, client agent-1, issued 2 min before this request}. */
    private String credential(String value) {
        List<String> parts = new ArrayList<>();
        for (String piece : value.split(", ")) {
            Matcher m = TOKEN_PART.matcher(piece);
            if (m.matches()) {
                String said = RELATIVE.matcher(m.group(2)).matches() ? words.relative(m.group(2)) : m.group(2);
                parts.add(message("token." + m.group(1).replace(' ', '-'), piece, said));
            } else {
                parts.add(message("token." + piece.replace("'s own", "").replace(' ', '-'), piece));
            }
        }
        return String.join(SEPARATOR, parts);
    }

    private String resourceClass(String value) {
        Matcher m = STATE.matcher(value);
        if (!m.matches()) {
            return null;
        }
        List<String> parts = new ArrayList<>(List.of(words.resourceClass(m.group(1))));
        String details = m.group(2) == null ? "" : m.group(2);
        details = details.endsWith(")") ? details.substring(0, details.length() - 1) : details;
        for (String detail : details.split(", ")) {
            Matcher level = SENSITIVITY.matcher(detail);
            if (level.matches()) {
                parts.add(message("class.sensitivity", detail, message("class.level." + level.group(1), level.group(1))));
            } else if ("sensitive-resource flag".equals(detail)) {
                parts.add(message("class.flag", detail));
            } else if ("export-sensitive".equals(detail)) {
                parts.add(message("class.export", detail));
            } else if (!detail.isBlank()) {
                parts.add(words.codes(detail));
            }
        }
        return String.join(SEPARATOR, parts);
    }

    private String device(String value) {
        if ("unparsed user agent".equals(value)) {
            return message("device.unparsed", value);
        }
        Matcher m = DEVICE.matcher(value);
        return m.matches() ? message("not seen".equals(m.group(2)) ? "device.new" : "device.seen", value,
                "unparsed user agent".equals(m.group(1)) ? message("device.unparsed", m.group(1)) : words.client(m.group(1)))
                : words.client(value);
    }

    // ----- the company's records

    private String lookedUp(String value) {
        if (value.endsWith(NOT_ASKED)) {
            Matcher first = LOOKED_UP.matcher(value.split("; ")[0]);
            String notAsked = message("lookedUp.notAsked", value);
            return first.matches() ? found(first) + SEPARATOR + notAsked : notAsked;
        }
        List<String> parts = new ArrayList<>();
        List<String> skipped = new ArrayList<>();
        for (String part : value.split("; ")) {
            Matcher m = LOOKED_UP.matcher(part);
            if (!m.matches()) {
                return null;
            }
            if (m.group(3) != null) {
                skipped.add(message("lookedUp.kind." + m.group(1).replace(' ', '-'), m.group(1)));
            } else {
                parts.add(found(m));
            }
        }
        if (!skipped.isEmpty()) {
            parts.add(message("lookedUp.skipped", value, String.join(", ", skipped)));
        }
        return String.join(SEPARATOR, parts);
    }

    private String found(Matcher kind) {
        String name = message("lookedUp.kind." + kind.group(1).replace(' ', '-'), kind.group(1));
        return kind.group(2) != null ? message("lookedUp.found", kind.group(), name, kind.group(2))
                : message("lookedUp.none", kind.group(), name);
    }

    /** {@code approval AP-103 recorded by document-host 24 h before this request}. */
    private String recorded(String part) {
        Matcher m = RECORDED.matcher(part);
        if (!m.matches()) {
            return null;
        }
        String kind = message("recorded.kind." + m.group(1), m.group(1));
        String author = m.group(3) == null ? message("recorded.noAuthor", part) : m.group(4) == null ? m.group(3)
                : message("recorded.who", m.group(4), m.group(3), message("recorded.who." + switch (m.group(4)) {
                    case "the delegator" -> "delegator";
                    case "this request's agent" -> "agent";
                    default -> "subject";
                }, m.group(4)));
        String at = "time not stated".equals(m.group(5)) ? message("recorded.noTime", m.group(5))
                : words.relative(m.group(5));
        return message("recorded", part, kind, m.group(2), author, at);
    }

    private String delegation(Matcher m, String value) {
        List<String> parts = new ArrayList<>();
        parts.add(message("delegation.agent", value, m.group(1), m.group(2)));
        Matcher allowed = ALLOWED.matcher(m.group(3));
        parts.add(message("delegation.allowed", value, "any operation on any resource".equals(m.group(3))
                ? message("delegation.any", m.group(3)) : allowed.matches()
                ? message("delegation.allowedOn", m.group(3), words.codes(allowed.group(1)), allowed.group(2)) : m.group(3)));
        parts.add(message("delegation.expires", value, "not stated".equals(m.group(4))
                ? message("delegation.notStated", m.group(4)) : words.relative(m.group(4))));
        if (m.group(5) != null) {
            Matcher limit = ITEM_LIMIT.matcher(m.group(5));
            parts.add(message("delegation.limit", value, limit.matches()
                    ? message("delegation.perRequest", m.group(5), limit.group(1)) : m.group(5)));
        }
        parts.add(message("delegation.drift." + m.group(7).replace(' ', '-'), m.group(7)));
        return String.join(SEPARATOR, parts);
    }

    // ----- the past records

    private String counts(Matcher m, String value) {
        List<String> parts = new ArrayList<>();
        parts.add(message("past.this", value, words.action(m.group(1)), m.group(2)));
        parts.add(message("past.other", value, m.group(4)));
        if (m.group(6) != null) {
            parts.add(message("past.notKnown", value, m.group(6)));
        }
        parts.add(m.group(9) != null ? message("past.entryUsed", value, m.group(7), m.group(9))
                : message("past.entryFirst", value, m.group(7)));
        return String.join(SEPARATOR, parts);
    }

    /** A past decision that did not allow: when, what, the decision and how it ended. */
    private String denied(Matcher m, String value) {
        String when = words.date(m.group(1)) + m.group(2) + " " + words.action(m.group(4));
        if (m.group(6) == null) {
            return message("session.earlier", value, when, decided(m.group(5)));
        }
        String ended = ENDED.get(m.group(6));
        return message("past.denied", value, when, decided(m.group(5)),
                ended != null ? message("past.ended." + ended, m.group(6)) : words.codes(m.group(6)));
    }

    /** A past record: when, what, how it ended and whether it had this target; the parts that state nothing are left out. */
    private String past(Matcher m, String value) {
        List<String> parts = new ArrayList<>();
        parts.add(words.date(m.group(1)) + m.group(2) + " " + words.action(m.group(4)));
        for (String part : m.group(5).split(" / ")) {
            Matcher items = ITEMS.matcher(part);
            if (items.matches()) {
                parts.add(message("items", part, items.group(1)));
            } else if (part.startsWith("same target: ")) {
                parts.add(message("same target: yes".equals(part) ? "target.this" : "same target: no".equals(part)
                        ? "target.other" : "past.targetUnknown", part));
            } else if (RECORDED_DECISION.containsKey(part)) {
                parts.add(decided(RECORDED_DECISION.get(part)));
            } else if ("decision not recorded".equals(part)) {
                parts.add(message("past.decisionUnknown", part));
            } else if (part.startsWith("class ")) {
                parts.add(message("past.class", part, words.resourceClass(part.substring("class ".length()))));
            }
        }
        return String.join(SEPARATOR, parts);
    }

    // ----- helpers

    private String decided(String action) {
        return words.message(DECIDED + action, words.codes(action), new Object[0]);
    }

    /** The parts of a value joined by "; " in words; a part in another notation keeps its text. */
    private String each(String value, boolean cut, Function<String, String> reading) {
        String[] pieces = value.split("; ");
        List<String> parts = new ArrayList<>();
        for (int i = 0; i < pieces.length; i++) {
            String word = reading.apply(pieces[i]);
            // The last part of a value the summary cut short is left out when it no longer reads.
            if (word != null) {
                parts.add(word);
            } else if (!cut || i < pieces.length - 1) {
                parts.add(words.codes(pieces[i]));
            }
        }
        return String.join(SEPARATOR, parts) + (cut ? CUT : "");
    }

    private static String matched(Pattern pattern, String value, Function<Matcher, String> reading) {
        Matcher m = pattern.matcher(value);
        return m.matches() ? reading.apply(m) : null;
    }

    private String message(String key, String fallback, Object... args) {
        return words.message(F + key, fallback, args);
    }
}
