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

import io.contexa.contexacore.autonomous.context.prompt.PromptBlock;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * What the sentence a model wrote beside its decision says of the request and its own prompt denies: that an approval
 * covers the work when the host marks a mismatch on it, that the time is the usual one when this hour was never seen.
 * The decision and the facts it cites can be right all the same. No judgment reads the sentence; an administrator does,
 * in the console and in the audit record, so a sentence the prompt denies is not shown as the reason: the facts the
 * model cited are, as the prompt drew them.
 * <p>
 * Only statements that can be held against a line of the prompt are looked for, so a sentence nothing is found in is not
 * thereby right. The lines of UNTRUSTED TEXT are never read: what somebody else wrote is no measure of the sentence and
 * is not shown as a fact.
 *
 * @param contradictions what the sentence says and the prompt denies, each in a few words; never empty
 * @param citedFacts     the lines of the prompt the decision cites, with their ids, in the order they are cited
 */
public record SecurityDecisionReasonCheck(List<String> contradictions, List<String> citedFacts) {

    /** The pipeline and response metadata key of the check; only present when the sentence is contradicted. */
    public static final String METADATA_KEY = "securityDecisionReasonCheck";

    /** With these bounds what is shown stays within the 1024 characters the audit record keeps of a reason. */
    private static final int MOST_FACTS = 3;
    private static final int LONGEST_FACT = 160;
    private static final int MOST_CONTRADICTIONS = 3;

    private static final Pattern LINE_ID = Pattern.compile("^\\[([A-Z][0-9]+)] ");
    private static final Pattern DEVIATIONS =
            Pattern.compile("] DeviationsFromBaseline: (\\d+) of (\\d+) compared(?: -> (.*))?");
    private static final Pattern SAME_AS_BASELINE = Pattern.compile("] SameAsBaseline: (.*)");
    private static final Pattern END_OF_DEVIATIONS = Pattern.compile("; not compared:|; closest of");
    private static final Pattern SEEN = Pattern.compile(" seen \\d+ of \\d+");

    /** The compared values of a request and the words a sentence calls them by. */
    private static final Map<String, String> NAMES = names();
    private static final String ONE = "(?:" + String.join("|", NAMES.values()) + ")";
    private static final String LIST =
            "\\b" + ONE + "\\b(?:(?:\\s*[,/]\\s*(?:and\\s+)?|\\s+and\\s+)" + ONE + "\\b)*";
    private static final List<Pattern> CALLED_SAME = List.of(
            Pattern.compile("(" + LIST + ")\\s+(?:all\\s+|both\\s+)?(?:match(?:es)?|aligns?|(?:is|are)\\s+(?:consistent|aligned))\\b"
                    + "(?!\\s+(?:the\\s+)?(?:approval|ticket|assignment|policy|role|past))"),
            Pattern.compile("\\b(?:match(?:es|ing)?|aligns?|baseline|patterns?|usual)\\s+(?:the\\s+)?(?:\\w+\\s+){0,3}?"
                    + "(?:on|for|in|of)\\s+(" + LIST + ")"),
            Pattern.compile("\\busual\\s+(" + LIST + ")"));
    private static final List<Pattern> CALLED_NEW = List.of(
            Pattern.compile("\\b(?:first[- ]time|new)\\s+(?:use\\s+of\\s+)?(" + LIST + ")"),
            Pattern.compile("(" + LIST + ")\\s+(?:is|are|both)?\\s*(?:new|first[- ]time|deviat\\w+|not\\s+seen|unseen)\\b"));
    private static final Pattern DENIED_BEFORE = Pattern.compile(
            "\\b(not|no|except|despite|without|only|outside|beyond|unlike)\\s+(\\w+\\s+)?$");

    private static final Pattern DIFFERENCE_TOLD = Pattern.compile("\\b(new|first|deviat\\w*|unusual|rare|despite|differ\\w*"
            + "|mismatch\\w*|travel\\w*|trip|explain\\w*|unfamiliar|never|outside|late|early|except|not (yet )?seen|though"
            + "|although|but|while|most|change\\w*|thin|provisional)\\b");
    private static final Pattern ALL_OTHER_MATCH = Pattern.compile(
            "\\b(all|every) other\\b[^.;]{0,60}\\b(match|matches|align|aligns|fit|fits|consistent|usual|normal)\\b");
    private static final Pattern BASELINE_MATCHES = Pattern.compile("\\bbaseline (?:matches|aligns|holds)\\b");
    private static final Pattern MATCHES_BASELINE = Pattern.compile(
            "\\b(match(?:es|ing)?|aligns?(?: with)?|(?:is |are )?consistent with)\\s+(?:the\\s+|their\\s+|its\\s+|his\\s+|her\\s+)?"
                    + "(?:user's\\s+|owner's\\s+|account's\\s+|usual\\s+|established\\s+|normal\\s+)*"
                    + "(?:baseline|behaviou?rs?|patterns?)(?:\\s+(?:behaviou?rs?|patterns?))?\\b(?!\\s+(?:on|in|for|of)\\b)");
    private static final Pattern NAMED_JUST_BEFORE = Pattern.compile(LIST + "\\s+(?:all\\s+|both\\s+)?$");

    private static final Map<String, Pattern> SAID_TO_COVER = Map.of(
            "Approval", saidToCover("approvals?"), "Ticket", saidToCover("tickets?"));
    private static final Pattern HOLDS_NOT = Pattern.compile("\\b(no|not|without|lacks?|neither|nor|expired|invalid|outside"
            + "|ended|lapsed|another|other|pending|mismatch\\w*|none|never|un\\w+ed|absent|missing|requires?|exceeds?|instead)\\b");
    private static final Pattern CLAUSE_END = Pattern.compile("[.;,]");

    private static final Pattern CLAUSES =
            Pattern.compile("[.;]| but | except | despite | although | though | while ");
    private static final Pattern TIME = Pattern.compile("\\btime\\b");
    private static final Pattern CALLED_USUAL =
            Pattern.compile("(?:within|usual|match\\w*|consistent|normal|typical|expected)");
    private static final Pattern NOT_USUAL =
            Pattern.compile("\\b(?:not|first|new|outside|un\\w+|deviat\\w+|differ\\w*)\\b");
    private static final Pattern HOUR_NEVER_SEEN = Pattern.compile("\\btime \\d+ seen 0 of");
    private static final Pattern APPROVAL = Pattern.compile("\\bapproval\\b");
    private static final Pattern NO_APPROVAL_SAID = Pattern.compile(
            "\\b(?:no|not|without|expired|outside|need\\w*|requir\\w*|invalid|lack\\w*|another)\\b");

    private static final Pattern NO_REFUSAL_SAID = Pattern.compile("\\b(no|without|zero|nor)\\b[^.;]{0,40}\\b(denials?|denied"
            + "|refusals?|refused|blocks?|blocked|prior issues?|past issues?|previous issues?|negative history"
            + "|prior challenges?|past challenges?)\\b");
    private static final Pattern NO_DEVIATION_SAID = Pattern.compile("\\b(no|without|zero|any)\\s+(\\w+\\s+){0,2}"
            + "(deviations?|anomal\\w+)\\b(?! (beyond|other|except|apart|besides|in |on |from the))");
    private static final Pattern NO_OTHER_DEVIATION_SAID = Pattern.compile("\\b(no|without) (other|further|additional|major"
            + "|significant|suspicious|harmful|unexplained|concerning|critical|serious)\\b");
    private static final Pattern ALL_MATCH_SAID = Pattern.compile(
            "\\ball (?!other)(\\w+\\s+){0,3}(match|matches|align|aligns|fit|fits|consistent)\\b");
    private static final Pattern EXCEPT = Pattern.compile("\\bexcept\\b");
    private static final Pattern APPROVAL_SAID = Pattern.compile(
            "\\b(approval|approved)\\b[^.;]{0,30}\\b(covers?|valid|exists?|allows?|authoriz\\w+)\\b");
    private static final Pattern WITHOUT_APPROVAL_SAID =
            Pattern.compile("\\b(no|without|lacks?|neither|nor)\\b[^.;,]{0,30}approv");
    private static final Pattern TICKET_SAID = Pattern.compile(
            "\\bticket\\b[^.;]{0,30}\\b(covers?|valid|exists?|allows?|authoriz\\w+)\\b");
    private static final Pattern WITHOUT_TICKET_SAID =
            Pattern.compile("\\b(no|without|lacks?|neither|nor)\\b[^.;,]{0,30}ticket");
    private static final Pattern CHECK_PASSED_SAID = Pattern.compile("\\b(verified|passed)\\b[^.;]{0,30}\\b(session|check"
            + "|verification|step-up|challenge)\\b|\\b(owner|identity|account|user) (is |was |has )?(been )?verified\\b");
    private static final Pattern CHECK_NOT_PASSED_SAID =
            Pattern.compile("\\b(not|no|never|without|un)\\s*\\w* ?(verified|passed|verification)");
    private static final Pattern ASSIGNED_SAID = Pattern.compile("\\bassigned\\b");
    private static final Pattern NOT_ASSIGNED_SAID =
            Pattern.compile("\\b(not|no|un|never|outside)\\b[^.;]{0,30}assign|unassigned");
    private static final Pattern TRIP_SAID = Pattern.compile("\\b(travel|trip)\\b[^.;]{0,30}\\b(explains?|covers?|matches"
            + "|registered)\\b|explained by (the )?(\\w+ )?(travel|trip)");
    private static final Pattern NO_TRIP_SAID = Pattern.compile("\\bno\\b[^.;]{0,20}(travel|trip)");

    public SecurityDecisionReasonCheck {
        contradictions = List.copyOf(contradictions);
        citedFacts = List.copyOf(citedFacts);
        if (contradictions.isEmpty()) {
            throw new IllegalArgumentException("A reason nothing contradicts has no check");
        }
    }

    /**
     * Holds the sentence of an answer against the prompt it was given.
     *
     * @return what the prompt denies of it with the facts the answer cites, or null when nothing was found or there is
     *         nothing to hold it against
     */
    public static SecurityDecisionReasonCheck of(String userPrompt, SecurityDecisionResponseLite answer) {
        if (userPrompt == null || answer == null || answer.getReasoning() == null || answer.getReasoning().isBlank()) {
            return null;
        }
        String trusted = trustedLines(userPrompt);
        List<String> found = contradictions(trusted, answer.getAction(), answer.getReasoning());
        return found.isEmpty() ? null
                : new SecurityDecisionReasonCheck(found, citedFacts(trusted, answer.getReasonCodes()));
    }

    /** The check a metadata map carries under {@link #METADATA_KEY}, or null. */
    public static SecurityDecisionReasonCheck of(Object value) {
        return value instanceof SecurityDecisionReasonCheck check ? check : null;
    }

    /** The reason that stands in the place of the sentence: the cited facts, and why the sentence is not the reason. */
    public String shownReason() {
        String why = "The model's own sentence is not used as the reason because its input contradicts it ("
                + contradictions.stream().limit(MOST_CONTRADICTIONS).collect(Collectors.joining("; ")) + ").";
        return citedFacts.isEmpty() ? why : "Facts the model cited: " + String.join(" | ", citedFacts) + ". " + why;
    }

    /** The prompt without what somebody else wrote: a line there may look like a fact and is none. */
    private static String trustedLines(String userPrompt) {
        List<String> kept = new ArrayList<>();
        boolean untrusted = false;
        for (String raw : userPrompt.split("\n")) {
            String line = raw.strip();
            if (PromptBlock.isBlockHeaderLine(line)) {
                untrusted = PromptBlock.fromSectionKey(line).orElse(null) == PromptBlock.UNTRUSTED_TEXT;
            }
            if (!untrusted) {
                kept.add(line);
            }
        }
        return String.join("\n", kept);
    }

    private static List<String> citedFacts(String prompt, Collection<SecurityDecisionOutputContract.Citation> citations) {
        Map<String, String> lines = new LinkedHashMap<>();
        for (String line : prompt.split("\n")) {
            Matcher id = LINE_ID.matcher(line);
            if (id.find()) {
                lines.putIfAbsent(id.group(1), line);
            }
        }
        return (citations == null ? List.<SecurityDecisionOutputContract.Citation>of() : citations).stream()
                .filter(Objects::nonNull).map(SecurityDecisionOutputContract.Citation::fact).filter(Objects::nonNull)
                .distinct().map(lines::get).filter(Objects::nonNull).limit(MOST_FACTS)
                .map(line -> line.length() <= LONGEST_FACT ? line : line.substring(0, LONGEST_FACT).strip() + "...")
                .toList();
    }

    /** What the sentence says and the lines deny, in a fixed order. */
    static List<String> contradictions(String prompt, String action, String sentence) {
        String said = sentence.toLowerCase(Locale.ROOT);
        List<String> found = new ArrayList<>();
        Matcher deviations = DEVIATIONS.matcher(prompt);
        boolean deviates = deviations.find() && Integer.parseInt(deviations.group(1)) > 0;
        if (prompt.contains("] PastDeniedDecision1: ") && NO_REFUSAL_SAID.matcher(said).find()) {
            found.add("it names no earlier refusal and one is listed");
        }
        if (deviates && NO_DEVIATION_SAID.matcher(said).find() && !NO_OTHER_DEVIATION_SAID.matcher(said).find()) {
            found.add("it names no deviation and some are listed");
        }
        if (deviates && ALL_MATCH_SAID.matcher(said).find() && !EXCEPT.matcher(said).find()) {
            found.add("it says everything matches the baseline and some values deviate");
        }
        if (APPROVAL_SAID.matcher(said).find() && lines(prompt, "Approval").isEmpty()
                && !prompt.contains("] Policy: no approval") && !WITHOUT_APPROVAL_SAID.matcher(said).find()) {
            found.add("it names an approval and none is listed");
        }
        if (TICKET_SAID.matcher(said).find()
                && lines(prompt, "Ticket").stream().allMatch(line -> line.startsWith("no ticket"))
                && !WITHOUT_TICKET_SAID.matcher(said).find()) {
            found.add("it names a ticket and none is listed");
        }
        if (CHECK_PASSED_SAID.matcher(said).find() && prompt.contains("ChallengeVerified: none")
                && !CHECK_NOT_PASSED_SAID.matcher(said).find() && !prompt.contains("verified by step-up")) {
            found.add("it names a passed check and none is listed");
        }
        if (ASSIGNED_SAID.matcher(said).find() && lines(prompt, "Assignment").isEmpty()
                && !NOT_ASSIGNED_SAID.matcher(said).find()) {
            found.add("it names an assignment and none is listed");
        }
        if (TRIP_SAID.matcher(said).find() && !prompt.contains("zone TRAVEL") && !prompt.contains("NetworkZone: TRAVEL")
                && !NO_TRIP_SAID.matcher(said).find()) {
            found.add("it names a trip and none is listed");
        }
        if (deviates && callsAllUsual(said)) {
            found.add("it calls the request usual and does not name what deviates");
        }
        Set<String> otherwise = saidOtherwise(prompt, action, said);
        if (coversNot(prompt, said, "Approval") || otherwise.contains("approval")) {
            found.add("it rests on an approval that does not cover the request");
        }
        if (coversNot(prompt, said, "Ticket")) {
            found.add("it rests on a ticket that does not cover the request");
        }
        Set<String> differ = new LinkedHashSet<>();
        Set<String> same = new LinkedHashSet<>();
        compared(prompt, differ, same);
        Set<String> calledSame = named(CALLED_SAME, said, minus(differ, same), true);
        if (otherwise.contains("time")) {
            calledSame.add("time");
        }
        if (!calledSame.isEmpty()) {
            found.add("it calls " + inOrder(calledSame) + " usual and the baseline does not");
        }
        Set<String> calledNew = named(CALLED_NEW, said, minus(same, differ), false);
        if (!calledNew.isEmpty()) {
            found.add("it calls " + inOrder(calledNew) + " new and the baseline has it");
        }
        return found;
    }

    /** The values that differ from the usual ones and those that are the same, as the two lines of the prompt list them. */
    private static void compared(String prompt, Set<String> differ, Set<String> same) {
        Matcher deviations = DEVIATIONS.matcher(prompt);
        if (deviations.find()) {
            String listed = deviations.group(3) == null ? "" : deviations.group(3);
            differ.addAll(firstWords(END_OF_DEVIATIONS.split(listed, 2)[0]));
        }
        Matcher equal = SAME_AS_BASELINE.matcher(prompt);
        if (equal.find()) {
            same.addAll(firstWords(equal.group(1)));
        }
    }

    private static Set<String> firstWords(String listed) {
        Set<String> words = new LinkedHashSet<>();
        for (String part : listed.split("; ")) {
            if (!part.isBlank() && SEEN.matcher(part).find()) {
                words.add(part.strip().split("\\s+")[0]);
            }
        }
        return words;
    }

    /** The values the sentence calls the same (or new) of those that are not: only the ones named right beside the words. */
    private static Set<String> named(List<Pattern> wanted, String said, Set<String> wrong, boolean unlessDenied) {
        Set<String> found = new LinkedHashSet<>();
        for (Pattern pattern : wanted) {
            Matcher matcher = pattern.matcher(said);
            while (matcher.find()) {
                if (unlessDenied && DENIED_BEFORE.matcher(said.substring(0, matcher.start())).find()) {
                    continue;
                }
                for (Map.Entry<String, String> name : NAMES.entrySet()) {
                    if (wrong.contains(name.getKey())
                            && Pattern.compile("\\b(?:" + name.getValue() + ")\\b").matcher(matcher.group(1)).find()) {
                        found.add(name.getKey());
                    }
                }
            }
        }
        return found;
    }

    /** The sentence says the request is as usual, without naming which of its values, and says of none that it differs. */
    private static boolean callsAllUsual(String said) {
        if (DIFFERENCE_TOLD.matcher(said).find()) {
            return false;
        }
        if (ALL_OTHER_MATCH.matcher(said).find() || BASELINE_MATCHES.matcher(said).find()) {
            return true;
        }
        Matcher matcher = MATCHES_BASELINE.matcher(said);
        while (matcher.find()) {
            if (!NAMED_JUST_BEFORE.matcher(said.substring(0, matcher.start())).find()) {
                return true;
            }
        }
        return false;
    }

    /** The sentence calls a record covering although the host marks a mismatch on every one the prompt lists. */
    private static boolean coversNot(String prompt, String said, String record) {
        List<String> listed = lines(prompt, record);
        if (listed.stream().noneMatch(line -> line.contains("the host marks:"))
                || listed.stream().anyMatch(line -> line.contains("no mismatch"))) {
            return false;
        }
        Matcher matcher = SAID_TO_COVER.get(record).matcher(said);
        while (matcher.find()) {
            String[] clauses = CLAUSE_END.split(said.substring(0, matcher.start()), -1);
            String before = clauses[clauses.length - 1];
            String around = before.substring(Math.max(0, before.length() - 40)) + matcher.group();
            if (!HOLDS_NOT.matcher(around).find()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Of an answer that lets the request through: the time, when a clause calls it usual and this hour was never seen, and
     * the approval, when a clause rests on one the host marks a mismatch on.
     */
    private static Set<String> saidOtherwise(String prompt, String action, String said) {
        Set<String> found = new LinkedHashSet<>();
        if (action == null || !"ALLOW".equals(action.trim().toUpperCase(Locale.ROOT))) {
            return found;
        }
        boolean hourNeverSeen = HOUR_NEVER_SEEN.matcher(first(prompt, "DeviationsFromBaseline")).find();
        String approval = first(prompt, "Approval");
        for (String clause : CLAUSES.split(said)) {
            if (hourNeverSeen && TIME.matcher(clause).find() && CALLED_USUAL.matcher(clause).find()
                    && !NOT_USUAL.matcher(clause).find()) {
                found.add("time");
            }
            if (!approval.isEmpty() && !approval.contains("marks no mismatch") && APPROVAL.matcher(clause).find()
                    && !NO_APPROVAL_SAID.matcher(clause).find()) {
                found.add("approval");
            }
        }
        return found;
    }

    /** The values of every line of a kind: {@code Approval1}, {@code Approval2} and so on. */
    private static List<String> lines(String prompt, String name) {
        List<String> found = new ArrayList<>();
        Matcher matcher = Pattern.compile("] " + name + "\\d*: (.*)").matcher(prompt);
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        return found;
    }

    private static String first(String prompt, String name) {
        Matcher matcher = Pattern.compile("^(?:\\[\\w+] )?" + name + ": (.*)", Pattern.MULTILINE).matcher(prompt);
        return matcher.find() ? matcher.group(1) : "";
    }

    private static Set<String> minus(Set<String> from, Set<String> without) {
        return from.stream().filter(name -> !without.contains(name)).collect(Collectors.toSet());
    }

    private static String inOrder(Set<String> names) {
        return NAMES.keySet().stream().filter(names::contains).map(name -> "the " + name)
                .collect(Collectors.joining(", "));
    }

    private static Pattern saidToCover(String record) {
        return Pattern.compile("\\b" + record + "\\b[^.;]{0,30}\\b(covers?|covering|valid|allows?|authoriz\\w+|supports?|permits?)\\b"
                + "|\\b(covered|allowed|authorized|supported|permitted)\\b[^.;]{0,40}\\b" + record + "\\b");
    }

    private static Map<String, String> names() {
        Map<String, String> names = new LinkedHashMap<>();
        names.put("time", "times?|hours?|timing");
        names.put("day", "days?|weekdays?");
        names.put("network", "networks?");
        names.put("device", "devices?|browsers?");
        names.put("target", "targets?");
        names.put("action", "action");
        names.put("class", "class|classes|classifications?");
        names.put("size", "sizes?|volumes?|item counts?");
        names.put("login", "login methods?|logins?");
        return names;
    }
}
