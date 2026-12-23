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

import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.aiam.interpretation.ConditionWriter.Written;
import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.RoleEntry;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.ConditionItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Draft;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Option;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Part;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.RoleItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Row;
import io.contexa.contexaiam.aiam.interpretation.RequirementRules.Rule;
import io.contexa.contexaiam.aiam.interpretation.RequirementText.Span;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Works out the policy of a request from the words the model copied. The model decides nothing: the effect is read from
 * the words of the request, a role is found by the names the installation gives it, and a condition is written from a
 * fixed form. Whatever the words do not say, and every word that was left aside, is asked back.
 */
public final class PolicyInterpreter {

    private static final String ALLOW = "ALLOW";
    private static final String DENY = "DENY";
    private static final String EVERYONE = "EVERYONE";
    /** Stands for a letter that is not to be read. It is no space, so that no pattern reaches over it. */
    private static final char BLOT = '\u0001';

    /** "재무팀 말고는", "재무팀이 아닌 사람은": the people named are the ones left out. */
    private static final Pattern LEFT_OUT_AFTER = Pattern.compile("^(?:을|를|이|가|만)?\\s*(?:말고|빼고|제외|외에|외의|이외|밖에|아닌|아니)[가-힣]*"
            + "(?:\\s*(?:다른\\s*|모든\\s*)?(?:사람|사용자|직원|역할)[가-힣]*)?");
    private static final Pattern LEFT_OUT_BEFORE = Pattern.compile("(?:\\b(?:except(?: for)?|other than|but not|besides|excluding|without)"
            + "|\\bnot(?: (?:in|on|part of|members? of|a member of))?)\\s+(?:the\\s+|an?\\s+)?$", Pattern.CASE_INSENSITIVE);
    /** Words that ask for people who are both: "재무팀이면서 관리자인". */
    private static final Pattern BOTH_AT_ONCE = Pattern.compile("이면서|이자\\s|이고\\s|이며\\s|인\\s*동시에|중에서|중에|\\bwho (?:are|is)\\b|\\bamong\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern ALTERNATIVE = Pattern.compile("또는|혹은|거나|(?:[가-힣]이나|[가-힣]나)(?=\\s)|\\bor\\b", Pattern.CASE_INSENSITIVE);
    /** Words that say everybody is meant when no people are named. */
    private static final Pattern EVERYBODY = Pattern.compile("아무도|아무나|누구나|누구든지?|누구도|모든\\s*(?:사람|사용자|직원)|전\\s*직원"
            + "|로그인(?:만|한)?\\s*(?:하면|사람|사용자)?|(?<=\\s|^)(?:다|모두|전부|전원)(?=\\s)"
            + "|\\b(?:everyone|everybody|anyone|anybody|nobody|no one|all (?:users|people)|(?:signed|logged)[- ]in(?: users?| people)?)\\b",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern CLEARLY_EVERYBODY = Pattern.compile("아무나|누구나|누구든|모든\\s*(?:사람|사용자|직원)|전\\s*직원"
            + "|\\b(?:everyone|everybody|anyone|anybody|all (?:users|people))\\b", Pattern.CASE_INSENSITIVE);
    /** What follows the people an English rule is about. */
    private static final Pattern ACTS = Pattern.compile("^\\s+(?:may|can|cannot|could|must|should|will|are|only)\\b", Pattern.CASE_INSENSITIVE);
    /** Words that say nothing a policy would have to keep. */
    private static final Set<String> FILLERS = Set.of("해줘", "해줘요", "해주세요", "해주십시오", "해라", "하자", "줘", "주세요", "좀", "그리고", "및", "또는",
            "혹은", "하고", "되고", "할", "하", "하는", "수", "있", "있게", "있는", "있도록", "것", "거", "건", "이", "그", "저", "이것", "여기", "해당", "리소스", "페이지",
            "화면", "기능", "정책", "만들어", "만들어줘", "설정", "설정해줘", "적용", "적용해줘", "권한", "접근", "접속", "요청", "허용", "다", "모두", "모든", "전부", "전원",
            "오직", "반드시", "꼭", "대한", "대해", "사람", "사람들", "사용자", "직원", "들어오", "들어온", "들어오는", "오", "오는", "온", "의", "에", "에서", "에서만", "으로", "로",
            "a", "an", "the", "this", "that", "it", "may", "can", "to", "of", "and", "or", "only", "be", "is", "are", "should", "must", "please",
            "let", "allow", "access", "who", "which", "for", "with", "from", "in", "on", "at", "by", "resource", "page", "team", "role", "users",
            "people", "someone", "they", "requests", "request", "make", "policy");
    /** Nouns of doing: "환불 처리" is a refund, not a kind of refund. */
    private static final Pattern DOING = Pattern.compile("(?:처리|조회|열람|수정|변경|등록|생성|추가|작성|삭제|승인|실행|취소|접근|접속|이용|사용|관리|작업|확인|검색|요청|내역|목록|정보)?");
    private static final Pattern OBJECT = Pattern.compile("(?:을|를|은|는|만|도|에는|에)$");
    private static final Pattern SUBJECT = Pattern.compile("(?:이|가|의)$");
    /** A particle left alone when the word it belongs to was read: "/b 를". */
    private static final Pattern PARTICLE_ALONE = Pattern.compile("은|는|이|가|을|를|의|에|도|만|로|으로|에서|에게|과|와");
    private static final Pattern NOT_A_NOUN = Pattern.compile("(?:고|서|며|면|거나|에게|에서|으로|까지|부터|게|도록|지|줘)$");
    private static final Pattern KOREAN = Pattern.compile("[가-힣]");

    private final InterpretationCatalog catalog;
    private final TargetFacts facts;
    private final PolicyTexts texts;
    private final RoleNames names;

    public PolicyInterpreter(InterpretationCatalog catalog, TargetFacts facts, PolicyTexts texts) {
        this.catalog = catalog;
        this.facts = facts;
        this.texts = texts;
        this.names = new RoleNames(catalog.roles());
    }

    /**
     * @param requirement the request as it was written
     * @param reading     the words the model copied from it
     * @param answers     the answers given so far, by the key of what was asked
     */
    public PolicyInterpretation interpret(String requirement, PolicyReading reading, Map<String, String> answers) {
        return new Run(requirement, reading, answers).interpretation();
    }

    /** The role with its description, both as the installation has them. */
    static String label(RoleEntry role) {
        return role.description().isBlank() ? role.name() : role.name() + " (" + role.description() + ")";
    }

    private final class Run {

        private final RequirementText text;
        private final PolicyReading reading;
        private final OpenPoints open;
        private final ConditionWriter writer;
        private final List<Row> rows = new ArrayList<>();
        private final List<String> notices = new ArrayList<>();
        private final boolean[] covered;
        /** Words that say which people are left out or meant: a limit copied out of them is none. */
        private final List<Span> ofPeople = new ArrayList<>();

        private Rule rule;
        private String effect;
        private final Set<RoleEntry> roles = new LinkedHashSet<>();
        /** Every role the request names, also one that became a condition. */
        private final Set<RoleEntry> named = new LinkedHashSet<>();
        private boolean everyone;
        /** Whether the policy is about everybody but the roles. */
        private boolean leftOut;
        private final List<ConditionItem> conditions = new ArrayList<>();

        private Run(String requirement, PolicyReading reading, Map<String, String> answers) {
            this.text = new RequirementText(requirement);
            this.reading = reading;
            this.open = new OpenPoints(texts, answers);
            this.writer = new ConditionWriter(catalog, facts, texts, open);
            this.covered = new boolean[text.text().length()];
        }

        private PolicyInterpretation interpretation() {
            Draft draft = choose() ? draft() : null;
            return new PolicyInterpretation(text.text(), reading, facts.target(), List.copyOf(rows), open.questions(),
                    open.impossible(), List.copyOf(notices), draft);
        }

        // ---- the rule

        private boolean choose() {
            List<Rule> rules = RequirementRules.of(text, reading,
                    words -> rows.add(new Row(Part.NOT_USED, words, texts.of("row.not-in-request"))));
            if (rules == null) {
                open.rewrite("clause", null, texts.of("clause.mixed"), texts.of("clause.mixed.instead"));
                return false;
            }
            rules = sameRuleForMoreRoles(withoutTheRest(new ArrayList<>(rules)));
            rule = rules.get(0);
            if (rules.size() > 1) {
                List<Option> options = new ArrayList<>();
                for (Rule one : rules) {
                    options.add(new Option(String.valueOf(options.size()), text.of(one.part()).strip()));
                }
                String chosen = open.ask("clause", null, texts.of("clause.which", rules.size()), texts.of("clause.which.instead"), options);
                if (chosen == null) {
                    return false;
                }
                rule = rules.get(Integer.parseInt(chosen));
                for (Rule one : rules) {
                    if (one != rule) {
                        notices.add(texts.of("notice.other-rule", text.of(one.part()).strip()));
                    }
                }
            }
            for (int index = 0; index < covered.length; index++) {
                covered[index] |= index < rule.part().start() || index >= rule.part().end();
            }
            return true;
        }

        /** "관리자만 볼 수 있게 하고 나머지는 막아줘": the first rule already denies the rest, so the second makes no policy. */
        private List<Rule> withoutTheRest(List<Rule> rules) {
            if (rules.size() != 2) {
                return rules;
            }
            Rule first = rules.get(0);
            Rule rest = rules.get(1);
            if (ALLOW.equals(effectOf(first)) && !first.who().isEmpty() && DENY.equals(effectOf(rest)) && rest.limits().isEmpty()
                    && namesTheRest(rest)) {
                rows.add(new Row(Part.EFFECT, text.of(rest.part()).strip(), texts.of("row.rest-denied")));
                cover(rest.part());
                return List.of(new Rule(first.part(), first.who(), first.limits(), first.action(), first.mode()));
            }
            return rules;
        }

        private boolean namesTheRest(Rule one) {
            return text.tokens().stream().filter(one.part()::covers)
                    .anyMatch(token -> names.match(text.of(token)).kind() == RoleNames.Kind.OTHERS);
        }

        private List<Rule> sameRuleForMoreRoles(List<Rule> rules) {
            if (rules.size() < 2) {
                return rules;
            }
            Rule first = rules.get(0);
            String mode = effectOf(first);
            Set<ActionWords> actions = ActionWords.in(text.of(first.part()));
            boolean same = mode != null && rules.stream().allMatch(one -> one.limits().isEmpty() && !one.who().isEmpty()
                    && mode.equals(effectOf(one)) && actions.equals(ActionWords.in(text.of(one.part()))) && !namesTheRest(one));
            if (!same) {
                return rules;
            }
            return List.of(new Rule(new Span(first.part().start(), rules.get(rules.size() - 1).part().end()),
                    rules.stream().flatMap(one -> one.who().stream()).toList(), List.of(), first.action(), first.mode()));
        }

        // ---- the effect

        /** The words of the rule with the people and the limits blotted out, each letter still at its place. */
        private String deed(Rule one) {
            StringBuilder deed = new StringBuilder(" ".repeat(one.part().start())).append(text.of(one.part()));
            for (List<Span> spans : List.of(one.who(), one.limits())) {
                for (Span span : spans) {
                    for (int index = Math.max(span.start(), one.part().start()); index < Math.min(span.end(), one.part().end()); index++) {
                        deed.setCharAt(index, BLOT);
                    }
                }
            }
            return deed.toString();
        }

        /** What the words of the rule do, or null when they do not say or the model read them the other way. */
        private String effectOf(Rule one) {
            String deed = deed(one);
            if (RequirementSignals.FORBIDS_TAKEN_BACK.matcher(deed).find()) {
                return null;
            }
            boolean forbids = RequirementSignals.FORBIDS.matcher(deed).find();
            String rest = RequirementSignals.FORBIDS.matcher(deed).replaceAll(" ");
            if (RequirementSignals.NOBODY.matcher(deed).find()) {
                rest = rest.replaceAll("(?i)\\b(?:may|can)\\b", " ");
            }
            boolean permits = RequirementSignals.PERMITS.matcher(rest).find();
            String model = "allow".equalsIgnoreCase(one.mode()) ? ALLOW : "block".equalsIgnoreCase(one.mode()) ? DENY : null;
            if (forbids == permits) {
                return !forbids && ALLOW.equals(model) && RequirementSignals.KEPT_TO_SOME.matcher(text.of(one.part())).find() ? ALLOW : null;
            }
            String words = forbids ? DENY : ALLOW;
            return model != null && !model.equals(words) ? null : words;
        }

        private void readEffect() {
            effect = effectOf(rule);
            List<Span> said = new ArrayList<>();
            String deed = deed(rule);
            for (Pattern pattern : List.of(RequirementSignals.FORBIDS_TAKEN_BACK, RequirementSignals.FORBIDS, RequirementSignals.PERMITS)) {
                Matcher matcher = pattern.matcher(deed);
                while (matcher.find()) {
                    said.add(new Span(matcher.start(), matcher.end()));
                }
            }
            said.forEach(this::cover);
            if (effect == null) {
                effect = open.ask("effect", null, texts.of("effect.which"), null,
                        List.of(new Option(ALLOW, texts.of("effect.allow")), new Option(DENY, texts.of("effect.deny"))));
            }
        }

        // ---- the people

        private void readPeople() {
            for (Span span : text.all(RoleNames.NOT_SIGNED_IN)) {
                if (inRule(span)) {
                    open.impossible(OpenPoints.key("who", text.of(span)), text.of(whole(span)), texts.of("cannot.anonymous"),
                            texts.of("cannot.anonymous.instead"));
                    ofPeople.add(whole(span));
                }
            }
            List<Span> who = new ArrayList<>(rule.who());
            who.removeIf(this::ofPeople);
            boolean both = bothAtOnce(who);
            List<Set<RoleEntry>> people = new ArrayList<>();
            boolean asked = false;
            boolean somebodyLeftOut = false;
            boolean somebodyNamed = false;
            for (int index = 0; index < who.size(); index++) {
                Span span = who.get(index);
                boolean out = leftOut(who, index);
                somebodyLeftOut |= out;
                somebodyNamed |= !out;
                for (String part : RoleNames.parts(text.of(span))) {
                    Set<RoleEntry> found = people(part);
                    asked |= found == null && !everyone;
                    if (found != null) {
                        people.add(found);
                    }
                }
                cover(whole(span));
            }
            text.all(EVERYBODY).stream().filter(this::inRule).map(this::whole).forEach(this::cover);
            ofPeople.forEach(this::cover);
            if (somebodyLeftOut && somebodyNamed) {
                open.rewrite("people", text.text(), texts.of("who.some-left-out"), texts.of("who.some-left-out.instead"));
                asked = true;
            }
            leftOut = somebodyLeftOut;
            people.forEach(roles::addAll);
            asked |= readMentions();
            if (!roles.isEmpty() && (everyone || !leftOut && clearlyEverybody())) {
                String answer = open.ask("everyone", null, texts.of("who.everyone-or-roles"), null,
                        List.of(new Option(EVERYONE, texts.of("who.everyone")), new Option("ROLES", labels(roles))));
                everyone = EVERYONE.equals(answer);
                if (everyone) {
                    roles.clear();
                }
                asked |= answer == null;
            }
            named.addAll(roles);
            if (both && roles.size() > 1) {
                bothRoles();
            }
            if (roles.isEmpty() && !everyone && !asked) {
                nobodyNamed();
            }
            if (!roles.isEmpty() && !leftOut) {
                rows.add(new Row(Part.WHO, quote(who), labels(roles)));
            }
        }

        private boolean clearlyEverybody() {
            return text.all(CLEARLY_EVERYBODY).stream().anyMatch(this::inRule);
        }

        /** The roles a word names; null when that is asked, or when everybody is meant. */
        private Set<RoleEntry> people(String word) {
            RoleNames.Match match = names.match(word);
            String quoted = word.strip();
            return switch (match.kind()) {
                case ROLE -> Set.copyOf(match.roles());
                case EVERYONE -> {
                    everyone = true;
                    rows.add(new Row(Part.WHO, quoted, texts.of("who.everyone")));
                    yield null;
                }
                case NOT_SIGNED_IN -> null;
                case OTHERS -> {
                    open.rewrite(OpenPoints.key("who", quoted), quoted, texts.of("who.others"), texts.of("who.others.instead"));
                    yield null;
                }
                case SEVERAL -> chosen(quoted, texts.of("who.several"), match.roles(), false);
                case EVERYONE_OR_ROLE -> chosen(quoted, texts.of("who.several"), match.roles(), true);
                case UNKNOWN -> chosen(quoted, texts.of("who.unknown"), names.all(), false);
            };
        }

        private Set<RoleEntry> chosen(String quoted, String question, List<RoleEntry> candidates, boolean orEveryone) {
            List<Option> options = new ArrayList<>();
            if (orEveryone) {
                options.add(new Option(EVERYONE, texts.of("who.everyone")));
            }
            candidates.forEach(role -> options.add(new Option(String.valueOf(role.id()), label(role))));
            String answer = open.ask(OpenPoints.key("who", quoted), quoted, question, texts.of("who.instead"), options);
            if (EVERYONE.equals(answer)) {
                everyone = true;
                rows.add(new Row(Part.WHO, quoted, texts.of("who.everyone")));
                return null;
            }
            return answer == null ? null
                    : candidates.stream().filter(role -> String.valueOf(role.id()).equals(answer)).collect(Collectors.toSet());
        }

        /** Whether the people of the words are the ones left out, and covers the words that say so. */
        private boolean leftOut(List<Span> who, int index) {
            Span span = who.get(index);
            Matcher inside = LEFT_OUT_AFTER.matcher(text.of(span));
            for (int at = 1; at < text.of(span).length(); at++) {
                // "재무팀이 아닌 사람" may be copied as a whole.
                if (inside.region(at, text.of(span).length()).lookingAt() && text.of(span).substring(at).matches("(?:을|를|이|가|만)?\\s*(?:말고|빼고|제외|아닌|외에|이외).*")) {
                    return true;
                }
            }
            Matcher after = LEFT_OUT_AFTER.matcher(text.after(span));
            if (after.find()) {
                ofPeople.add(new Span(span.end(), span.end() + after.end()));
                return true;
            }
            Matcher before = LEFT_OUT_BEFORE.matcher(text.before(span));
            if (before.find()) {
                ofPeople.add(new Span(before.start(), span.start()));
                return true;
            }
            // "재무팀과 관리자 말고는": what stands at the last one is said of all that are joined to it.
            return index + 1 < who.size() && text.between(span, who.get(index + 1)).matches("\\s*(?:과|와|이나|나|,|및|and|or)?\\s*(?:the\\s+)?")
                    && leftOut(who, index + 1);
        }

        /** Asks what is meant when the request names people who are two things at once. */
        private boolean bothAtOnce(List<Span> who) {
            boolean said = false;
            for (Span span : text.all(BOTH_AT_ONCE)) {
                if (inRule(span)) {
                    said = true;
                    if (who.stream().anyMatch(one -> one.end() <= span.start() && text.between(one, span).isBlank())) {
                        cover(whole(span));
                    }
                }
            }
            for (Span limit : rule.limits()) {
                if (BOTH_AT_ONCE.matcher(text.of(limit)).find()) {
                    String head = BOTH_AT_ONCE.split(text.of(limit))[0].strip();
                    if (names.mentions(head)) {
                        who.add(0, text.find(head, limit.start()));
                        ofPeople.add(limit);
                    }
                }
            }
            return said;
        }

        private void bothRoles() {
            String answer = open.ask("both", null, texts.of("who.both"), null,
                    List.of(new Option("BOTH", texts.of("who.both.all", labels(roles))), new Option("ANY", texts.of("who.both.any", labels(roles)))));
            if ("BOTH".equals(answer)) {
                List<RoleEntry> all = List.copyOf(roles);
                roles.clear();
                roles.add(all.get(0));
                all.stream().skip(1).forEach(role -> conditions.add(new ConditionItem(texts.of("condition.role", label(role)),
                        SpelLiteral.hasRoleAuthority(role.name()), null, false)));
            }
        }

        /** A role named outside the people of the rule, as in "관리자 화면": it may be the name of a thing. */
        private boolean readMentions() {
            boolean asked = false;
            List<Span> tokens = text.tokens().stream().filter(this::inRule).toList();
            for (int size = 3; size > 0; size--) {
                for (int from = 0; from + size <= tokens.size(); from++) {
                    Span span = new Span(tokens.get(from).start(), tokens.get(from + size - 1).end());
                    String words = text.of(span);
                    if (size > 1 && words.matches(".*[,.].*") || rule.who().stream().anyMatch(whole -> whole(whole).touches(span))
                            || FILLERS.contains(RequirementText.stem(words).toLowerCase(Locale.ROOT))) {
                        continue;
                    }
                    RoleNames.Match match = names.match(words);
                    boolean known = !roles.isEmpty() && roles.containsAll(match.roles());
                    if (match.kind() != RoleNames.Kind.ROLE && match.kind() != RoleNames.Kind.SEVERAL || known) {
                        continue;
                    }
                    String quoted = RequirementText.stem(words);
                    List<Option> options = new ArrayList<>();
                    match.roles().forEach(role -> options.add(new Option(String.valueOf(role.id()), texts.of("who.mention.role", label(role)))));
                    options.add(new Option("NAME", texts.of("who.mention.name")));
                    String answer = open.ask(OpenPoints.key("mention", quoted), quoted, texts.of("who.mention"), null, options);
                    asked |= answer == null;
                    match.roles().stream().filter(role -> String.valueOf(role.id()).equals(answer)).forEach(role -> {
                        roles.add(role);
                        rows.add(new Row(Part.WHO, quoted, label(role)));
                    });
                    cover(whole(span));
                }
            }
            return asked;
        }

        private void nobodyNamed() {
            Span said = text.all(EVERYBODY).stream().filter(this::inRule).findFirst().orElse(null);
            if (said == null && everyoneOrRole()) {
                return;
            }
            boolean narrowed = rule.limits().stream().anyMatch(limit -> !RequirementSignals.PATH.matcher(text.of(limit)).find());
            if (said != null || narrowed) {
                everyone = true;
                rows.add(new Row(Part.WHO, said != null ? text.of(said) : "", texts.of(said != null ? "who.everyone" : "who.not-said")));
                return;
            }
            List<Option> options = new ArrayList<>();
            options.add(new Option(EVERYONE, texts.of("who.everyone")));
            names.all().forEach(role -> options.add(new Option(String.valueOf(role.id()), label(role))));
            String answer = open.ask("who", null, texts.of("who.which"), texts.of("who.instead"), options);
            everyone = EVERYONE.equals(answer);
            names.all().stream().filter(role -> String.valueOf(role.id()).equals(answer)).forEach(roles::add);
            named.addAll(roles);
            if (everyone) {
                rows.add(new Row(Part.WHO, "", texts.of("who.everyone")));
            }
        }

        /** Asks whom "Users may view only their own" means, when a role has that name and the model left the word out. */
        private boolean everyoneOrRole() {
            for (Span token : text.tokens()) {
                String word = text.of(token);
                boolean acts = KOREAN.matcher(word).find() ? !RequirementText.stem(word).equals(word) : ACTS.matcher(text.after(token)).find();
                if (inRule(token) && acts && names.match(word).kind() == RoleNames.Kind.EVERYONE_OR_ROLE) {
                    Set<RoleEntry> found = people(RequirementText.stem(word));
                    if (found != null) {
                        roles.addAll(found);
                        named.addAll(found);
                    }
                    return true;
                }
            }
            return false;
        }

        /** Turns "everyone but these" into a policy that says the same: which of two it is, is asked. */
        private void readLeftOut() {
            if (!leftOut || roles.isEmpty() || effect == null) {
                return;
            }
            String people = labels(roles);
            String direct = ALLOW.equals(effect) ? DENY : ALLOW;
            String answer = open.ask("left-out", null, texts.of("who.left-out"), null, List.of(
                    new Option(direct, texts.of(ALLOW.equals(effect) ? "who.left-out.deny" : "who.left-out.allow", people)),
                    new Option("OTHERS", texts.of(ALLOW.equals(effect) ? "who.left-out.allow-others" : "who.left-out.deny-others", people))));
            if (direct.equals(answer)) {
                effect = direct;
                leftOut = false;
                rows.add(new Row(Part.WHO, quote(rule.who()), people));
            } else if ("OTHERS".equals(answer)) {
                rows.add(new Row(Part.WHO, quote(rule.who()), texts.of("condition.not-roles", people)));
                everybodyElse();
            }
        }

        /**
         * Everyone but the roles. A policy that lets the others pass leaves out the roles that inherit one of them as well,
         * so whether they are meant is asked. A policy that denies the others lets them pass, as an allow policy does.
         */
        private void everybodyElse() {
            boolean only = ALLOW.equals(effect) && "ONLY".equals(askHeirs("heirs.left-out"));
            conditions.add(new ConditionItem(texts.of(only ? "condition.not-only-roles" : "condition.not-roles", labels(roles)),
                    ConditionWriter.not(only ? withoutHeirs() : roles.stream().map(role -> SpelLiteral.hasRoleAuthority(role.name()))
                            .collect(Collectors.joining(" or "))), null, false));
            roles.clear();
            everyone = true;
        }

        /** A denied role stops the roles that inherit it too, which the request may not have meant. */
        private void readHeirs() {
            if (DENY.equals(effect) && !roles.isEmpty() && !leftOut && "ONLY".equals(askHeirs("heirs.deny"))) {
                conditions.add(new ConditionItem(texts.of("condition.not-heirs", labels(heirs())),
                        plainHeirs() ? "!" + hasAny(heirs()) : withoutHeirs(), null, false));
            }
        }

        private String askHeirs(String question) {
            Set<RoleEntry> heirs = heirs();
            if (heirs.isEmpty()) {
                return null;
            }
            return open.ask("heirs", null, texts.of(question, labels(heirs), labels(roles)), null, List.of(
                    new Option("ONLY", texts.of(question + ".only", labels(roles))), new Option("WITH", texts.of(question + ".with", labels(heirs)))));
        }

        /** The roles that inherit a role of the policy and are not named in the request. */
        private Set<RoleEntry> heirs() {
            Set<RoleEntry> heirs = new LinkedHashSet<>();
            roles.forEach(role -> heirs.addAll(catalog.heirsOf(role)));
            heirs.removeAll(named);
            return heirs;
        }

        /** Whether no role of the policy inherits one of the heirs: then asking for none of them leaves every role in. */
        private boolean plainHeirs() {
            return heirs().stream().noneMatch(heir -> catalog.heirsOf(heir).stream().anyMatch(roles::contains));
        }

        /** People who hold one of the roles and none that inherits it. */
        private String withoutHeirs() {
            return roles.stream().map(role -> {
                List<RoleEntry> heirs = catalog.heirsOf(role);
                String holds = SpelLiteral.hasRoleAuthority(role.name());
                return heirs.isEmpty() ? holds : "(" + holds + " and !" + hasAny(heirs) + ")";
            }).collect(Collectors.joining(" or "));
        }

        private static String hasAny(Collection<RoleEntry> some) {
            return "hasAnyAuthority(" + some.stream().map(role -> SpelLiteral.quote(RoleAuthority.authorityOf(role.name())))
                    .collect(Collectors.joining(", ")) + ")";
        }

        // ---- the limits

        private void readLimits() {
            LimitReader reader = new LimitReader(text, rule.limits());
            List<Written> written = new ArrayList<>();
            for (Span span : rule.limits()) {
                if (ofPeople(span) || onlyTarget(span)) {
                    continue;
                }
                written.add(written(reader.read(span)));
            }
            readTarget();
            for (Span missed : missedSignals()) {
                LimitReader.Limit limit = reader.read(missed);
                String quoted = text.of(limit.span());
                if (limit.kind() == LimitReader.Kind.UNREAD || limit.kind() == LimitReader.Kind.UNSUPPORTED) {
                    written.add(written(limit));
                    continue;
                }
                String answer = open.ask(OpenPoints.key("missed", quoted), quoted, texts.of("missed"), null,
                        List.of(new Option("ADD", texts.of("missed.add")), new Option(OpenPoints.DROP, texts.of("option.drop"))));
                cover(limit.span());
                if ("ADD".equals(answer)) {
                    written.add(written(limit));
                }
            }
            // Without the permission of the method a person is no owner either, so the opposite would let them in.
            if (ALLOW.equals(effect)) {
                written.stream().filter(one -> one.item() != null && one.limit().kind() == LimitReader.Kind.OWNER && one.limit().negative())
                        .forEach(one -> open.rewrite(OpenPoints.key("others-records", text.of(one.limit().span())), text.of(one.limit().span()),
                                texts.of("unread.others-records"), texts.of("unread.others-records.instead")));
            }
            boolean alternative = text.all(ALTERNATIVE).stream().anyMatch(this::inRule);
            List<ConditionItem> items = effect == null ? List.of()
                    : writer.combined(written, DENY.equals(effect), alternative, text.text());
            keptToRoles(written, items);
            conditions.addAll(0, items);
        }

        private Written written(LimitReader.Limit limit) {
            String quoted = text.of(limit.span()).replaceAll("[,.]+$", "");
            cover(limit.span());
            Written written = writer.write(limit, quoted);
            if (written.item() != null) {
                rows.add(new Row(Part.LIMIT, quoted, written.item().label()));
            } else if (written.dropped()) {
                rows.add(new Row(Part.NOT_USED, quoted, texts.of("row.dropped")));
                notices.add(texts.of("notice.dropped", quoted));
            }
            return written;
        }

        /** "100만 원이 넘는 환불은 관리자만": what happens to the others outside the limit is not said. */
        private void keptToRoles(List<Written> written, List<ConditionItem> items) {
            if (!ALLOW.equals(effect) || roles.isEmpty() || everyone || leftOut || items.isEmpty() || rule.who().isEmpty()) {
                return;
            }
            Span first = rule.who().get(0);
            Span last = rule.who().get(rule.who().size() - 1);
            boolean only = text.after(last).startsWith("만") || text.of(last).endsWith("만")
                    || text.before(first).matches("(?is).*\\bonly\\s+(?:the\\s+)?$");
            boolean topic = written.stream().filter(one -> one.item() != null).anyMatch(one -> {
                Span limit = one.limit().span();
                if (limit.start() >= first.start() || RequirementSignals.KEPT_TO_SOME.matcher(text.of(limit)).find()) {
                    return false;
                }
                String between = text.text().substring(limit.end(), Math.max(limit.end(), first.start()));
                return !KOREAN.matcher(text.text()).find() || text.of(limit).matches("(?s).*[은는][,.]?") || between.matches("(?s)\\s*\\S*[은는][,.]?\\s+.*");
            });
            if (!only || !topic) {
                return;
            }
            String narrowed = items.stream().map(ConditionItem::label).collect(Collectors.joining(texts.of("condition.and")));
            String answer = open.ask("kept", null, texts.of("kept"), null, List.of(
                    new Option(ALLOW, texts.of("kept.allow", narrowed, labels(roles))),
                    new Option(DENY, texts.of("kept.deny", narrowed, labels(roles)))));
            if (DENY.equals(answer)) {
                effect = DENY;
                everybodyElse();
            }
        }

        /** Whether the words are only the address or the methods of the resource. */
        private boolean onlyTarget(Span span) {
            return RequirementSignals.PATH.matcher(text.of(span)).find()
                    && RequirementText.stem(RequirementSignals.PATH.matcher(text.of(span)).replaceAll(" ").strip()).replaceAll("[/,()\\s]|의|에", "").isEmpty();
        }

        /** An address or a HTTP method in the request that is not the one of the target. */
        private void readTarget() {
            List<Span> said = text.all(RequirementSignals.PATH).stream().filter(this::inRule).toList();
            if (said.isEmpty()) {
                return;
            }
            List<String> paths = said.stream().map(text::of).filter(one -> one.startsWith("/")).toList();
            List<String> methods = said.stream().map(text::of).filter(one -> !one.startsWith("/")).distinct().toList();
            PolicyInterpretation.Target target = facts.target();
            boolean samePath = paths.isEmpty() || !target.method() && paths.equals(List.of(target.identifier()));
            boolean sameMethod = methods.isEmpty() || !target.method() && methods.contains(target.httpMethod());
            said.forEach(span -> cover(whole(span)));
            for (int index = 1; index < said.size(); index++) {
                if (text.between(said.get(index - 1), said.get(index)).matches("[\\s,/]*")) {
                    cover(new Span(said.get(index - 1).end(), said.get(index).start()));
                }
            }
            String quoted = String.join(", ", said.stream().map(text::of).toList());
            if (!samePath || !sameMethod) {
                open.ask("target", quoted, texts.of("target.other", name(target)), texts.of("target.other.instead"),
                        List.of(new Option("CHOSEN", texts.of("target.chosen", name(target)))));
            } else if (methods.size() > 1) {
                notices.add(texts.of("notice.other-methods", target.httpMethod(), String.join(", ", methods)));
            }
        }

        private static String name(PolicyInterpretation.Target target) {
            return target.method() ? target.identifier() : (target.httpMethod() != null ? target.httpMethod() + " " : "") + target.identifier();
        }

        /** Words that show a limit and are in nothing that was read, joined when only a space is between them. */
        private List<Span> missedSignals() {
            List<Span> missed = new ArrayList<>();
            for (RequirementSignals signal : RequirementSignals.values()) {
                text.all(signal.pattern()).stream().filter(span -> inRule(span) && !allCovered(span)).map(this::whole)
                        .filter(span -> missed.stream().noneMatch(one -> one.covers(span))).forEach(missed::add);
            }
            missed.sort((one, other) -> Integer.compare(one.start(), other.start()));
            List<Span> joined = new ArrayList<>();
            for (Span span : missed) {
                Span before = joined.isEmpty() ? null : joined.get(joined.size() - 1);
                if (before != null && (before.touches(span) || text.between(before, span).isBlank())) {
                    joined.set(joined.size() - 1, new Span(before.start(), Math.max(before.end(), span.end())));
                } else {
                    joined.add(span);
                }
            }
            return joined;
        }

        // ---- what is done

        private String readAction() {
            StringBuilder deed = new StringBuilder(deed(rule));
            Set<ActionWords> said = ActionWords.in(deed.toString());
            PolicyInterpretation.Target target = facts.target();
            ActionWords of = target.method() ? ActionWords.ofMethodName(target.identifier()) : ActionWords.ofHttpMethod(target.httpMethod());
            boolean httpMethodSaid = text.all(RequirementSignals.PATH).stream().anyMatch(span -> inRule(span) && !text.of(span).startsWith("/"));
            String quoted = rule.action() != null ? text.of(rule.action()) : null;
            boolean needed = ALLOW.equals(effect) && !roles.isEmpty() && !everyone;
            if (target.method() || of == null) {
                ActionWords one = said.size() == 1 ? said.iterator().next() : null;
                if (target.method() && one != null && (of == null || of == one)) {
                    return one.name();
                }
                if (target.method() && said.isEmpty() && of != null) {
                    return of.name();
                }
                if (!needed && (of == null || said.isEmpty())) {
                    return null;
                }
                return open.ask("action", quoted, texts.of(target.method() ? "action.which" : "action.every-method"), texts.of("action.which.instead"),
                        Arrays.stream(ActionWords.values()).map(action -> new Option(action.name(), texts.of("action." + action.name()))).toList());
            }
            if (!said.isEmpty() && !said.contains(of) && !httpMethodSaid) {
                String answer = open.ask("action", quoted, texts.of("action.other", target.httpMethod(), texts.of("action." + of.name())),
                        texts.of("action.other.instead"), List.of(new Option(of.name(), texts.of("target.chosen", name(target)))));
                if (answer == null) {
                    return null;
                }
            }
            return of.name();
        }

        /** Asks whether "VIP 고객 정보" is all the target gives out: a policy cannot tell some of its records from others. */
        private void readObject() {
            boolean korean = KOREAN.matcher(text.of(rule.part())).find();
            List<Span> phrase = new ArrayList<>();
            boolean verbSeen = false;
            for (Span token : text.tokens()) {
                String word = text.of(token);
                if (!inRule(token) || touched(token) || FILLERS.contains(word.toLowerCase(Locale.ROOT))
                        || FILLERS.contains(RequirementText.stem(word).toLowerCase(Locale.ROOT)) || korean && NOT_A_NOUN.matcher(word).find()) {
                    if (korean) {
                        phrase.clear();
                    }
                    continue;
                }
                if (!korean) {
                    if (verbSeen || !ActionWords.in(word).isEmpty()) {
                        if (verbSeen) {
                            phrase.add(token);
                        }
                        verbSeen = true;
                    }
                    continue;
                }
                phrase.add(token);
                if (OBJECT.matcher(word).find()) {
                    askObject(phrase);
                    phrase.clear();
                } else if (SUBJECT.matcher(word).find() && word.length() > 2) {
                    continue;
                }
            }
            if (!korean) {
                askObject(phrase);
            }
        }

        private void askObject(List<Span> phrase) {
            PolicyInterpretation.Target target = facts.target();
            String known = RequirementText.compact(target.identifier() + " " + target.name());
            List<String> words = phrase.stream().map(span -> RequirementText.stem(text.of(span)).toLowerCase(Locale.ROOT))
                    .filter(word -> !word.isEmpty()).toList();
            List<String> things = words.stream().filter(word -> !DOING.matcher(word).matches()).toList();
            boolean narrowed = things.size() > 1 || things.size() == 1 && words.size() > 1 && !words.get(0).equals(things.get(0));
            if (!narrowed || things.stream().allMatch(known::contains)) {
                return;
            }
            Span span = new Span(phrase.get(0).start(), phrase.get(phrase.size() - 1).end());
            String quoted = text.of(span);
            open.ask(OpenPoints.key("object", quoted), quoted, texts.of("object", name(target)), texts.of("object.instead"),
                    List.of(new Option("ALL", texts.of("object.all"))));
            cover(whole(span));
        }

        /** Asks about the words that were taken for nothing. */
        private void readRest() {
            Set<String> action = new LinkedHashSet<>();
            for (PolicyReading.Clause clause : reading.clauses()) {
                for (Span token : new RequirementText(clause.action()).tokens()) {
                    action.add(new RequirementText(clause.action()).of(token).toLowerCase(Locale.ROOT));
                }
            }
            List<Span> left = new ArrayList<>();
            for (Span token : text.tokens()) {
                String word = text.of(token).toLowerCase(Locale.ROOT);
                boolean known = touched(token) || PARTICLE_ALONE.matcher(word).matches() || FILLERS.contains(word) || FILLERS.contains(RequirementText.stem(word)) || !inRule(token)
                        || action.stream().anyMatch(said -> said.equals(word)
                        || said.length() > 1 && word.length() > 1 && said.substring(0, 2).equals(word.substring(0, 2)));
                if (known) {
                    continue;
                }
                Span before = left.isEmpty() ? null : left.get(left.size() - 1);
                if (before != null && text.between(before, token).isBlank()) {
                    left.set(left.size() - 1, new Span(before.start(), token.end()));
                } else {
                    left.add(token);
                }
            }
            for (Span span : left) {
                String quoted = text.of(span);
                String answer = open.ask(OpenPoints.key("rest", quoted), quoted, texts.of("rest"), texts.of("rest.instead"),
                        List.of(new Option(OpenPoints.DROP, texts.of("option.drop"))));
                if (answer != null) {
                    rows.add(new Row(Part.NOT_USED, quoted, texts.of("row.dropped")));
                }
            }
        }

        // ---- the draft

        private Draft draft() {
            readEffect();
            readPeople();
            readLeftOut();
            readLimits();
            readHeirs();
            String action = readAction();
            readObject();
            readRest();
            if (effect == null) {
                return null;
            }
            boolean allow = ALLOW.equals(effect);
            rows.add(0, new Row(Part.EFFECT, rule.action() != null ? text.of(rule.action()) : "", texts.of(allow ? "effect.allow" : "effect.deny")));
            boolean crud = allow && !everyone && !roles.isEmpty() && action != null;
            if (action != null) {
                rows.add(new Row(Part.ACTION, rule.action() != null ? text.of(rule.action()) : "",
                        crud ? texts.of("row.action", texts.of("action." + action), action) : texts.of("row.action-of-target", texts.of("action." + action))));
            }
            addNotices(allow);
            PolicyInterpretation.Target target = facts.target();
            String people = everyone ? texts.of("who.everyone") : roles.stream().map(RoleEntry::name).collect(Collectors.joining(", "));
            return new Draft(texts.of(allow ? "draft.allow" : "draft.deny", target.name(), people.isEmpty() ? "?" : people), text.text(), effect,
                    roles.stream().map(role -> new RoleItem(role.id(), role.name(), role.description())).toList(), everyone,
                    crud ? List.of(action) : List.of(), conditions);
        }

        private void addNotices(boolean allow) {
            boolean limited = conditions.stream().anyMatch(ConditionItem::situational);
            if (!allow) {
                notices.add(texts.of(facts.target().method() ? "notice.deny-only-method" : "notice.deny-only-url"));
            } else if (limited) {
                notices.add(texts.of("notice.allow-limited"));
            } else {
                notices.add(texts.of("notice.allow"));
            }
            for (ConditionItem condition : conditions) {
                if (allow && condition.expression().contains("#ai.isAllowed()")) {
                    notices.add(texts.of("notice.verdict-passed"));
                } else if (!allow && condition.expression().contains("#ai.isBlocked()")) {
                    notices.add(texts.of("notice.verdict-blocked"));
                } else if (condition.expression().contains("hasPermission(")) {
                    notices.add(texts.of(allow || condition.expression().startsWith("!") ? "notice.owner" : "notice.owner-denied"));
                }
            }
        }

        // ---- the places of the words

        private boolean inRule(Span span) {
            return rule.part().covers(span);
        }

        private Span whole(Span span) {
            int start = span.start();
            int end = span.end();
            for (Span token : text.tokens()) {
                if (token.touches(span)) {
                    start = Math.min(start, token.start());
                    end = Math.max(end, token.end());
                }
            }
            return new Span(start, end);
        }

        private void cover(Span span) {
            Arrays.fill(covered, span.start(), span.end(), true);
        }

        private boolean ofPeople(Span span) {
            return ofPeople.stream().anyMatch(one -> one.covers(span));
        }

        private boolean allCovered(Span span) {
            for (int index = span.start(); index < span.end(); index++) {
                if (!covered[index] && !Character.isWhitespace(text.text().charAt(index))) {
                    return false;
                }
            }
            return true;
        }

        private boolean touched(Span span) {
            for (int index = span.start(); index < span.end(); index++) {
                if (covered[index]) {
                    return true;
                }
            }
            return false;
        }

        private String quote(List<Span> spans) {
            return spans.stream().map(text::of).collect(Collectors.joining(", "));
        }

        private String labels(Set<RoleEntry> some) {
            return some.stream().map(PolicyInterpreter::label).collect(Collectors.joining(", "));
        }
    }
}
