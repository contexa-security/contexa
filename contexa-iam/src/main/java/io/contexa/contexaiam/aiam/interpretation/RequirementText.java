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

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The request as it was written, with the places of the words copied from it. Words are looked for without regard to
 * spaces and case, because a model writes them a little differently; words that are not there are not found.
 */
final class RequirementText {

    /** Korean particles and endings a word may carry, the longer first. */
    private static final Pattern PARTICLE = Pattern.compile("(?<=[가-힣A-Za-z0-9])(?:에서만|에서는|에서의|에서도|에게만|에게는|에게도|한테만"
            + "|까지만|까지는|에서|에게|한테|께서|까지|부터|으로만|으로는|으로|에만|에는|에도|이나|이면|하고|이랑|라도|보다"
            + "|과|와|만|은|는|이|가|을|를|도|의|에|로|나|면|인)$");
    private static final Pattern WORD = Pattern.compile("\\S+");
    private static final Pattern TOKEN = Pattern.compile("[\\p{L}\\p{N}_./:%{}*$-]+");

    private final String text;
    private final String compact;
    private final int[] places;

    RequirementText(String text) {
        this.text = text.strip();
        StringBuilder letters = new StringBuilder();
        List<Integer> at = new ArrayList<>();
        for (int index = 0; index < this.text.length(); index++) {
            char letter = this.text.charAt(index);
            if (!Character.isWhitespace(letter)) {
                letters.append(Character.toLowerCase(letter));
                at.add(index);
            }
        }
        this.compact = letters.toString();
        this.places = at.stream().mapToInt(Integer::intValue).toArray();
    }

    /** A part of the request, its end not included. */
    record Span(int start, int end) {

        boolean covers(Span other) {
            return start <= other.start && end >= other.end;
        }

        boolean touches(Span other) {
            return start < other.end && other.start < end;
        }
    }

    String text() {
        return text;
    }

    String of(Span span) {
        return text.substring(span.start(), span.end());
    }

    String before(Span span) {
        return text.substring(0, span.start());
    }

    String after(Span span) {
        return text.substring(span.end());
    }

    String between(Span first, Span second) {
        return first.end() <= second.start() ? text.substring(first.end(), second.start()) : "";
    }

    /** Where the words stand in the request, from the place on; null when the request does not have them. */
    Span find(String words, int from) {
        String wanted = compact(words);
        if (wanted.isEmpty()) {
            return null;
        }
        int at = 0;
        while (at < places.length && places[at] < from) {
            at++;
        }
        int found = compact.indexOf(wanted, at);
        return found < 0 ? null : new Span(places[found], places[found + wanted.length() - 1] + 1);
    }

    /** Every place a pattern matches. */
    List<Span> all(Pattern pattern) {
        List<Span> found = new ArrayList<>();
        Matcher matcher = pattern.matcher(text);
        while (matcher.find()) {
            if (matcher.end() > matcher.start()) {
                found.add(new Span(matcher.start(), matcher.end()));
            }
        }
        return found;
    }

    List<Span> tokens() {
        return all(TOKEN);
    }

    /** The pieces between the spaces, with whatever punctuation stands at them. */
    List<Span> words() {
        return all(WORD);
    }

    /** The words without spaces, quotation marks around them and capitals. */
    static String compact(String words) {
        return words == null ? "" : words.replaceAll("\\s+", "").replaceAll("^[\"'“”‘’.,]+|[\"'“”‘’.,]+$", "")
                .toLowerCase(Locale.ROOT);
    }

    /** The word and what is left of it when its particles are taken away one by one, the whole word first. */
    static List<String> stems(String word) {
        List<String> stems = new ArrayList<>();
        String stem = word.strip();
        while (!stem.isEmpty()) {
            stems.add(stem);
            Matcher particle = PARTICLE.matcher(stem);
            if (!particle.find() || particle.start() == 0) {
                break;
            }
            stem = stem.substring(0, particle.start()).strip();
        }
        return stems;
    }

    /** The word without any particle. */
    static String stem(String word) {
        List<String> stems = stems(word);
        return stems.isEmpty() ? "" : stems.get(stems.size() - 1);
    }
}
