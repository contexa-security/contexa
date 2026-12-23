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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexaiam.aiam.interpretation.RequirementText.Span;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Works out what the words of a limit ask for. The kind the model gave them is not used: it takes a branch for a network
 * and a day of the week for an hour. Words are only read when every one of them is known; anything left over leaves the
 * limit unread.
 */
final class LimitReader {

    enum Kind { NETWORK, BUSINESS_HOURS, HOURS, AMOUNT, OWNER, VERDICT, UNSUPPORTED, UNREAD }

    /**
     * A limit as it was read.
     *
     * @param span      the words, with the ones beside them that belong to them: "outside" of "outside the office network"
     * @param negative  whether the rule holds when the limit does not
     * @param addresses the addresses it names; empty for the network of the office
     * @param ranges    the hours, more than one when they can be read in more than one way
     * @param signal    what no policy can check, or what the unread words seem to be about
     * @param problem   the code of why it is left unread; null otherwise
     */
    record Limit(Kind kind, Span span, boolean negative, List<String> addresses, List<TimeRanges.Range> ranges,
                 List<MoneyAmounts.Bound> bounds, RequirementSignals signal, String problem) {

        private static Limit unread(Span span, RequirementSignals signal, String problem) {
            return new Limit(Kind.UNREAD, span, false, List.of(), List.of(), List.of(), signal, problem);
        }

        private static Limit of(Kind kind, Span span, boolean negative) {
            return new Limit(kind, span, negative, List.of(), List.of(), List.of(), null, null);
        }
    }

    private static final Pattern NEGATIVE = Pattern.compile("아니라면|아니면|아니거나|아닐|아닌|아니고|아니|말고|빼고|제외하고는|제외하고|제외한|제외"
            + "|이외에는|이외에|이외의|이외|외에는|외에만|외에|외의|외부|사외|(?<=[시간무사크망역\\s])밖|(?<=시간|시간\\s|시|시\\s|까지|까지\\s)외"
            + "|(?<=하지|지)\\s*않은|(?<=하지|지)\\s*않는|비(?=정상)"
            + "|\\b(?:outside(?: of)?|not|except(?: for| from| during)?|other than|external|off)\\b", Pattern.CASE_INSENSITIVE);
    private static final String PARTICLES = "에서만|에서는|에서의|에서|에게만|에게|까지만|까지는|까지|부터|으로만|으로는|으로|에만|에는|에도|이면|일|인|에|은|는|이|가|을|를|만|도|의|로|때";
    private static final Pattern JOINING = Pattern.compile("(?:" + PARTICLES + ")(?=\\s|$|[(),.])|(?<=\\s|^|\\))(?:" + PARTICLES
            + ")(?=\\s|$)|[(),.]|경우|(?<=\\s|^)(?:때만|때는|때에만|때|중에만|중에|중)(?=\\s|$)|\\b(?:the|our|a|an|only|in|on|at|from|of|if|when|is|are"
            + "|during|by|with|it|that|within)\\b", Pattern.CASE_INSENSITIVE);

    private static final String IPV4 = "\\d{1,3}(?:\\.\\d{1,3}){3}(?:/\\d{1,3})?";
    private static final Pattern ADDRESS = Pattern.compile(IPV4 + "|(?<![\\w:])[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:/\\d{1,3})?(?![\\w:])",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ADDRESS_RANGE = Pattern.compile(IPV4 + "\\s*(?:~|-|–|부터|에서|to)\\s*" + IPV4);
    private static final Pattern INSIDE = Pattern.compile("사내|회사|사무실|오피스|내부|외부|사외|인트라넷"
            + "|\\b(?:office|offices|company|corporate|internal|external|intranet)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern JOINS = Pattern.compile("이나|나(?=\\s)|또는|혹은|하고|[와과](?=\\s)|\\b(?:or|and)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern NETWORK_WORDS = Pattern.compile("사내|회사|사무실|오피스|내부|외부|사외|인트라넷|네트워크|전산망|사설망|망|아이피|(?<![A-Za-z])IP(?![A-Za-z])"
            + "|대역|주소|범위|안|들어오는|들어온|나온|오는|온|접속한|접속하는|접속|접근한|접근하는|연결된|연결한|있는|있을|곳|요청|사람|사용자|직원|이나|또는|혹은|하고|와|과"
            + "|\\b(?:office|offices|company|corporate|internal|external|intranet|networks?|ip|ips|address(?:es)?|ranges?|inside|requests?|coming|come|comes"
            + "|people|anyone|users?|or|and|who|connected)\\b", Pattern.CASE_INSENSITIVE);

    private static final Pattern BUSINESS = Pattern.compile("(?:업무|근무)\\s*시간|\\b(?:business|working|work|office) hours\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern BUSINESS_WORDS = Pattern.compile("시간대|동안|내|평일|weekdays?", Pattern.CASE_INSENSITIVE);

    private static final Pattern VERDICT = Pattern.compile("보안\\s*(?:판정|판단|평가|심사|검사)|(?:AI|인공지능)\\s*(?:보안\\s*)?(?:판정|판단|평가|심사|검사)"
            + "|\\b(?:security|ai)\\s+(?:verdicts?|judg\\w*|decisions?|checks?|analysis)\\b|\\bverdicts?\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern VERDICT_WORDS = Pattern.compile("보안|판정|판단|평가|심사|검사|결과|AI|인공지능|나온|나오면|나올|받은|받으면|이라고|라고|하다고|한|하면|된|되면|하|사람|사용자|직원"
            + "|\\b(?:security|verdicts?|judg\\w*|decisions?|checks?|analysis|results?|users?|people|anyone|whose|who|as|has|have|says|said|found|to|be)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern BLOCKED = Pattern.compile("비정상|위험|차단|\\b(?:risky|dangerous|blocked|block|unsafe|abnormal|malicious)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern PASSED = Pattern.compile("정상|안전|허용|\\b(?:normal|safe|allowed|allow|passed|clean|clear)\\b", Pattern.CASE_INSENSITIVE);

    private static final Pattern GROUP = Pattern.compile("부서|팀|조직|그룹|회사|지점|소속|계열|\\b(?:departments?|teams?|groups?|compan(?:y|ies)|organi[sz]ations?|branch\\w*)\\b",
            Pattern.CASE_INSENSITIVE);

    /** People who are chosen by an owner or look after a record. Only the one a record belongs to can be checked. */
    private static final Pattern NOT_THE_OWNER = Pattern.compile("(?:사람|사용자|직원|팀원|동료|친구|가족)|지정|허락|허용|초대|공유|승인|담당"
            + "|\\b(?:people|persons?|users?|friends?|colleagues?|shared?|invited?|assigned|appointed|approved|chosen|chose)\\b", Pattern.CASE_INSENSITIVE);

    /** Negations that stand before their noun although they are Korean. */
    private static final Set<String> BEFORE_THE_NOUN = Set.of("외부", "사외", "비");
    private static final Pattern KOREAN = Pattern.compile("[가-힣]");

    private final RequirementText text;
    private final List<Span> limits;

    /** @param limits the words of every limit of the rule: what belongs to one is not taken for another */
    LimitReader(RequirementText text, List<Span> limits) {
        this.text = text;
        this.limits = limits;
    }

    Limit read(Span quoted) {
        Span span = wholeWords(quoted);
        String words = text.of(span);
        if (ADDRESS.matcher(words).find()) {
            return address(span);
        }
        if (BUSINESS.matcher(words).find()) {
            return businessHours(span);
        }
        RequirementSignals unsupported = RequirementSignals.unsupported(words);
        if (unsupported != null) {
            return new Limit(Kind.UNSUPPORTED, span, false, List.of(), List.of(), List.of(), unsupported, null);
        }
        if (VERDICT.matcher(words).find()) {
            return verdict(span);
        }
        if (MoneyAmounts.read(positive(words)).named()) {
            return amount(span);
        }
        TimeRanges.Reading hours = TimeRanges.read(positive(words));
        if (!hours.ranges().isEmpty() || hours.openEnd()) {
            return hours(span);
        }
        if (INSIDE.matcher(words).find()) {
            return office(span);
        }
        if (RequirementSignals.OWNER.in(words)) {
            return owner(span);
        }
        for (RequirementSignals signal : List.of(RequirementSignals.HOURS, RequirementSignals.NETWORK, RequirementSignals.AMOUNT,
                RequirementSignals.VERDICT)) {
            if (signal.in(words)) {
                return Limit.unread(span, signal, signal == RequirementSignals.HOURS ? "hours" : "words");
            }
        }
        return Limit.unread(span, null, "words");
    }

    private Limit address(Span span) {
        Span grown = grown(span, words -> without(NETWORK_WORDS, ADDRESS.matcher(words).replaceAll(" ")).isEmpty());
        String words = text.of(grown);
        boolean officeToo = INSIDE.matcher(words).find() && (JOINS.matcher(words).find() || negative(words));
        if (ADDRESS_RANGE.matcher(words).find()) {
            return Limit.unread(grown, RequirementSignals.NETWORK, "address-range");
        }
        if (officeToo || !without(NETWORK_WORDS, ADDRESS.matcher(words).replaceAll(" ")).isEmpty()) {
            return Limit.unread(grown, RequirementSignals.NETWORK, "words");
        }
        List<String> addresses = new ArrayList<>();
        Matcher matcher = ADDRESS.matcher(words);
        while (matcher.find()) {
            if (!valid(matcher.group())) {
                return Limit.unread(grown, RequirementSignals.NETWORK, "address");
            }
            addresses.add(matcher.group());
        }
        return new Limit(Kind.NETWORK, grown, negative(words), addresses, List.of(), List.of(), null, null);
    }

    private Limit office(Span span) {
        Span grown = grown(span, words -> without(NETWORK_WORDS, words).isEmpty());
        return without(NETWORK_WORDS, text.of(grown)).isEmpty()
                ? Limit.of(Kind.NETWORK, grown, negative(text.of(grown)))
                : Limit.unread(grown, RequirementSignals.NETWORK, "words");
    }

    private Limit businessHours(Span span) {
        Predicate<String> known = words -> TimeRanges.read(without(BUSINESS_WORDS, BUSINESS.matcher(words).replaceAll(" ")))
                .leftover().isEmpty();
        Span grown = grown(span, known);
        String words = text.of(grown);
        if (!known.test(words)) {
            RequirementSignals unsupported = RequirementSignals.unsupported(words);
            return unsupported != null
                    ? new Limit(Kind.UNSUPPORTED, grown, false, List.of(), List.of(), List.of(), unsupported, null)
                    : Limit.unread(grown, RequirementSignals.HOURS, "words");
        }
        TimeRanges.Reading written = TimeRanges.read(without(BUSINESS_WORDS, BUSINESS.matcher(words).replaceAll(" ")));
        boolean told = !written.ranges().isEmpty() || written.openEnd();
        return new Limit(told ? Kind.HOURS : Kind.BUSINESS_HOURS, grown, negative(words), List.of(), written.ranges(), List.of(),
                RequirementSignals.HOURS, written.openEnd() ? "hours" : null);
    }

    private Limit hours(Span span) {
        Span grown = grown(span, words -> TimeRanges.read(without(null, words)).leftover().isEmpty());
        TimeRanges.Reading reading = TimeRanges.read(without(null, text.of(grown)));
        if (reading.ranges().isEmpty() || !reading.leftover().isEmpty()) {
            return Limit.unread(grown, RequirementSignals.HOURS, "hours");
        }
        return new Limit(Kind.HOURS, grown, negative(text.of(grown)), List.of(), reading.ranges(), List.of(), null, null);
    }

    private Limit amount(Span span) {
        Span grown = grown(span, words -> MoneyAmounts.read(positive(words)).leftover().isEmpty());
        MoneyAmounts.Reading reading = MoneyAmounts.read(positive(text.of(grown)));
        if (reading.bounds().isEmpty() || !JOINING.matcher(reading.leftover()).replaceAll(" ").isBlank()) {
            return Limit.unread(grown, RequirementSignals.AMOUNT, reading.bounds().isEmpty() ? "amount" : "words");
        }
        return new Limit(Kind.AMOUNT, grown, negative(text.of(grown)), List.of(), List.of(), reading.bounds(), null, null);
    }

    private Limit verdict(Span span) {
        Predicate<String> known = words -> without(VERDICT_WORDS, PASSED.matcher(BLOCKED.matcher(words).replaceAll(" "))
                .replaceAll(" ")).isEmpty();
        Span grown = grown(span, known);
        String words = text.of(grown);
        boolean blocked = BLOCKED.matcher(words).find();
        boolean passed = PASSED.matcher(BLOCKED.matcher(words).replaceAll(" ")).find();
        if (blocked == passed || !known.test(words)) {
            return Limit.unread(grown, RequirementSignals.VERDICT, "verdict");
        }
        // "비정상" is counted as one word of a blocked verdict, not as the opposite of a passed one.
        boolean negative = negative(BLOCKED.matcher(words).replaceAll(" "));
        return new Limit(Kind.VERDICT, grown, negative, List.of(passed ? "ALLOW" : "BLOCK"), List.of(), List.of(), null, null);
    }

    private Limit owner(Span span) {
        String words = text.of(span);
        if (GROUP.matcher(words).find()) {
            return Limit.unread(span, RequirementSignals.OWNER, "owner-group");
        }
        if (NOT_THE_OWNER.matcher(words).find()) {
            return Limit.unread(span, RequirementSignals.OWNER, "words");
        }
        for (RequirementSignals other : List.of(RequirementSignals.HOURS, RequirementSignals.NETWORK, RequirementSignals.AMOUNT,
                RequirementSignals.VERDICT, RequirementSignals.NUMBER)) {
            if (other.in(words)) {
                return Limit.unread(span, other, "words");
            }
        }
        Span grown = grown(span, more -> without(null, text.of(span).equals(more) ? "" : more.replace(words, " ")).isEmpty());
        return Limit.of(Kind.OWNER, grown, negative(text.of(grown)));
    }

    /** The span with the words beside it, as long as the words are of its kind too. */
    private Span grown(Span span, Predicate<String> known) {
        Span grown = span;
        List<Span> words = text.words();
        boolean more = true;
        while (more) {
            more = false;
            for (Span word : words) {
                Span with = word.start() >= grown.end() && text.text().substring(grown.end(), word.start()).isBlank()
                        ? new Span(grown.start(), word.end())
                        : word.end() <= grown.start() && text.text().substring(word.end(), grown.start()).isBlank()
                        ? new Span(word.start(), grown.end()) : null;
                if (with != null && !ofOthers(word, span) && known.test(text.of(with))) {
                    grown = with;
                    more = true;
                }
            }
        }
        return grown;
    }

    /** Whether a word belongs to another limit: it stands in one, or it denies what stands on its other side. */
    private boolean ofOthers(Span word, Span span) {
        if (limits.stream().anyMatch(limit -> limit.touches(word) && !limit.touches(span))) {
            return true;
        }
        // A Korean negation follows what it denies, an English one comes before it.
        boolean follows = KOREAN.matcher(text.of(word)).find();
        Matcher negation = NEGATIVE.matcher(text.text()).region(word.start(), word.end()).useTransparentBounds(true);
        while (negation.find()) {
            if (!BEFORE_THE_NOUN.contains(negation.group()) && follows != word.start() >= span.end()) {
                return true;
            }
        }
        return false;
    }

    private Span wholeWords(Span span) {
        int start = span.start();
        int end = span.end();
        for (Span word : text.words()) {
            if (word.touches(span)) {
                start = Math.min(start, word.start());
                end = Math.max(end, word.end());
            }
        }
        return new Span(start, end);
    }

    /** What is left of the words without the known ones, the negations and the particles. */
    private static String without(Pattern known, String words) {
        String left = NEGATIVE.matcher(words).replaceAll(" ");
        left = known != null ? known.matcher(left).replaceAll(" ") : left;
        return JOINING.matcher(left.strip()).replaceAll(" ").strip();
    }

    private static String positive(String words) {
        return NEGATIVE.matcher(words).replaceAll(" ").strip();
    }

    private static boolean negative(String words) {
        Matcher matcher = NEGATIVE.matcher(words);
        int count = 0;
        while (matcher.find()) {
            count++;
        }
        return count % 2 == 1;
    }

    private static boolean valid(String address) {
        String[] parts = address.split("/");
        boolean version4 = parts[0].indexOf(':') < 0;
        if (version4) {
            for (String part : parts[0].split("\\.")) {
                if (Integer.parseInt(part) > 255) {
                    return false;
                }
            }
        } else {
            try {
                // A text with colons is read as an address and never looked up.
                InetAddress.getByName(parts[0]);
            } catch (UnknownHostException e) {
                return false;
            }
        }
        return parts.length == 1 || Integer.parseInt(parts[1]) <= (version4 ? 32 : 128);
    }
}
