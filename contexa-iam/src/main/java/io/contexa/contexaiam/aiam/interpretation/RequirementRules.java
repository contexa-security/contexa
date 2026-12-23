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

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/**
 * The rules of a request, each with the part of the text it is about. The words the model copied say where a rule is;
 * words the request does not have are left out.
 */
final class RequirementRules {

    /** A rule. Its words are in the order of the request. */
    record Rule(Span part, List<Span> who, List<Span> limits, Span action, String mode) {
    }

    /** Pieces that close the rule before them and do not begin the next one. */
    private static final Pattern CLOSING = Pattern.compile("(?:하고|되고|하며|하되|주고|해줘|해주고|해주세요|그리고|다만|하지만|and|but|while)?[.,;]*",
            Pattern.CASE_INSENSITIVE);

    private RequirementRules() {
    }

    /**
     * @param missing told of every copied word the request does not have
     * @return the rules in the order of the request; null when their words are mixed, so that no rule has a part of its own
     */
    static List<Rule> of(RequirementText text, PolicyReading reading, Consumer<String> missing) {
        List<Rule> found = new ArrayList<>();
        int from = 0;
        for (PolicyReading.Clause clause : reading.clauses().stream().distinct().limit(PolicyReading.MAX_CLAUSES).toList()) {
            List<Span> who = places(text, clause.who(), from, missing);
            List<Span> limits = places(text, clause.limits().stream().map(PolicyReading.Limit::words).toList(), from, missing);
            Span action = place(text, clause.action(), from);
            List<Span> all = new ArrayList<>(who);
            all.addAll(limits);
            if (action != null) {
                all.add(action);
            }
            if (all.isEmpty()) {
                continue;
            }
            Span part = new Span(all.stream().mapToInt(Span::start).min().orElseThrow(),
                    all.stream().mapToInt(Span::end).max().orElseThrow());
            found.add(new Rule(part, who, limits, action, clause.mode()));
            from = part.end();
        }
        if (found.size() < 2) {
            Span whole = new Span(0, text.text().length());
            String mode = reading.clauses().isEmpty() ? "" : reading.clauses().get(0).mode();
            return List.of(found.isEmpty() ? new Rule(whole, List.of(), List.of(), null, mode)
                    : new Rule(whole, found.get(0).who(), found.get(0).limits(), found.get(0).action(), found.get(0).mode()));
        }
        found.sort(Comparator.comparingInt(rule -> rule.part().start()));
        return parted(text, found);
    }

    private static List<Rule> parted(RequirementText text, List<Rule> found) {
        List<Rule> rules = new ArrayList<>();
        int start = 0;
        for (int index = 0; index < found.size(); index++) {
            Rule rule = found.get(index);
            int end = text.text().length();
            if (index + 1 < found.size()) {
                int next = found.get(index + 1).part().start();
                if (rule.part().end() > next) {
                    return null;
                }
                end = next;
                for (Span word : text.words()) {
                    if (word.start() >= rule.part().end() && word.start() < next
                            && !CLOSING.matcher(text.of(word)).matches()) {
                        end = word.start();
                        break;
                    }
                }
            }
            rules.add(new Rule(new Span(start, end), rule.who(), rule.limits(), rule.action(), rule.mode()));
            start = end;
        }
        return rules;
    }

    private static List<Span> places(RequirementText text, List<String> words, int from, Consumer<String> missing) {
        List<Span> places = new ArrayList<>();
        for (String one : words) {
            Span place = place(text, one, from);
            if (place == null) {
                if (!one.isBlank()) {
                    missing.accept(one.strip());
                }
            } else if (!places.contains(place)) {
                places.add(place);
            }
        }
        places.sort(Comparator.comparingInt(Span::start));
        return places;
    }

    private static Span place(RequirementText text, String words, int from) {
        Span place = text.find(words, from);
        return place != null ? place : text.find(words, 0);
    }
}
