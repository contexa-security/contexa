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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import org.springframework.util.AntPathMatcher;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Tells whether two URL patterns name a request in common, and gives a path both name. Patterns are compared segment by
 * segment: {@code **} and {@code {*rest}} stand for any number of segments, {@code *}, {@code ?} and {@code {name}} for
 * text of one segment. Also tells whether one pattern names every request the other does.
 */
final class UrlPatternOverlap {

    /** The text a sample path has where the pattern takes any. */
    private static final String ANY_TEXT = "any-value";
    /** Tried in turn for a variable whose text a regular expression restricts. */
    private static final List<String> SAMPLES = List.of(ANY_TEXT, "1", "a", "A", "a1", "2026", "2026-01-01",
            "00000000-0000-4000-8000-000000000000");
    private static final AntPathMatcher SEGMENTS = new AntPathMatcher();
    /** The name of a variable, which says nothing about what it stands for. */
    private static final Pattern VARIABLE_NAME = Pattern.compile("\\{[A-Za-z_]\\w*");

    private UrlPatternOverlap() {
    }

    /** Whether the pattern has a wildcard or a variable. */
    static boolean hasWildcard(String pattern) {
        return pattern.indexOf('*') >= 0 || pattern.indexOf('?') >= 0 || variableEnd(pattern, pattern.indexOf('{')) > 0;
    }

    /**
     * A path both patterns name, empty when there is none. Where both restrict one segment by a regular expression the
     * path is only likely to be one, so two such patterns are taken to overlap.
     */
    static Optional<String> commonPath(String first, String second) {
        if (first == null || second == null || first.startsWith("/") != second.startsWith("/")) {
            return Optional.empty();
        }
        if (!hasWildcard(first) && !hasWildcard(second)) {
            return first.equals(second) ? Optional.of(first) : Optional.empty();
        }
        List<String> firstSegments = segments(first);
        List<String> secondSegments = segments(second);
        boolean trailingSlashDiffers = endsWithSlash(first) != endsWithSlash(second);
        if (trailingSlashDiffers && !endsWithAnySegments(firstSegments) && !endsWithAnySegments(secondSegments)) {
            return Optional.empty();
        }
        String[][] memo = new String[firstSegments.size() + 1][secondSegments.size() + 1];
        String common = common(firstSegments, 0, secondSegments, 0, memo);
        return common == null || common.equals(NONE) ? Optional.empty()
                : Optional.of(common.isEmpty() ? "/" : common);
    }

    /**
     * Whether the first pattern names every path the second one names. Where both take only some text of one segment and
     * are not written alike it is not told apart, and the answer is no.
     */
    static boolean covers(String wide, String narrow) {
        if (wide == null || narrow == null || wide.startsWith("/") != narrow.startsWith("/")) {
            return false;
        }
        List<String> wideSegments = segments(wide);
        if (endsWithSlash(wide) != endsWithSlash(narrow) && !endsWithAnySegments(wideSegments)) {
            return false;
        }
        return covers(wideSegments, 0, segments(narrow), 0);
    }

    private static boolean covers(List<String> wide, int i, List<String> narrow, int j) {
        if (i == wide.size()) {
            return j == narrow.size();
        }
        if (isAnySegments(wide.get(i))) {
            return covers(wide, i + 1, narrow, j) || j < narrow.size() && covers(wide, i, narrow, j + 1);
        }
        return j < narrow.size() && !isAnySegments(narrow.get(j)) && coversSegment(wide.get(i), narrow.get(j))
                && covers(wide, i + 1, narrow, j + 1);
    }

    private static boolean coversSegment(String wide, String narrow) {
        if (wide.equals(narrow) || wide.equals("*")) {
            return true;
        }
        if (!hasWildcard(wide)) {
            return false;
        }
        if (!hasWildcard(narrow)) {
            return matches(wide, narrow);
        }
        String unnamed = VARIABLE_NAME.matcher(wide).replaceAll("{");
        return unnamed.equals("{}") || unnamed.equals(VARIABLE_NAME.matcher(narrow).replaceAll("{"));
    }

    /** A path the pattern names, with text of its own where the pattern takes any. */
    static String samplePath(String pattern) {
        StringBuilder path = new StringBuilder();
        for (String segment : segments(pattern)) {
            if (isAnySegments(segment)) {
                path.append('/').append(ANY_TEXT).append('/').append(ANY_TEXT).append('/').append(ANY_TEXT);
            } else {
                path.append('/').append(sampleSegment(segment));
            }
        }
        return path.isEmpty() ? "/" : path.toString();
    }

    private static final String NONE = "\u0000";

    private static String common(List<String> first, int i, List<String> second, int j, String[][] memo) {
        if (memo[i][j] != null) {
            return memo[i][j];
        }
        String result = NONE;
        if (i == first.size() && j == second.size()) {
            result = "";
        } else if (i < first.size() && isAnySegments(first.get(i))) {
            result = common(first, i + 1, second, j, memo);
            if (result.equals(NONE) && j < second.size()) {
                result = isAnySegments(second.get(j))
                        ? common(first, i, second, j + 1, memo)
                        : after(sampleSegment(second.get(j)), common(first, i, second, j + 1, memo));
            }
        } else if (j < second.size() && isAnySegments(second.get(j))) {
            result = common(first, i, second, j + 1, memo);
            if (result.equals(NONE) && i < first.size()) {
                result = after(sampleSegment(first.get(i)), common(first, i + 1, second, j, memo));
            }
        } else if (i < first.size() && j < second.size()) {
            String segment = commonSegment(first.get(i), second.get(j));
            if (segment != null) {
                result = after(segment, common(first, i + 1, second, j + 1, memo));
            }
        }
        memo[i][j] = result;
        return result;
    }

    private static String after(String segment, String rest) {
        return rest.equals(NONE) ? NONE : "/" + segment + rest;
    }

    private static String commonSegment(String first, String second) {
        boolean firstWildcard = hasWildcard(first);
        boolean secondWildcard = hasWildcard(second);
        if (!firstWildcard && !secondWildcard) {
            return first.equals(second) ? first : null;
        }
        if (!firstWildcard) {
            return matches(second, first) ? first : null;
        }
        if (!secondWildcard) {
            return matches(first, second) ? second : null;
        }
        for (String sample : List.of(sampleSegment(first), sampleSegment(second))) {
            if (matches(first, sample) && matches(second, sample)) {
                return sample;
            }
        }
        List<Integer> firstTokens = tokens(first);
        List<Integer> secondTokens = tokens(second);
        return commonText(firstTokens, 0, secondTokens, 0, new String[firstTokens.size() + 1][secondTokens.size() + 1]);
    }

    private static final int ONE = -1;
    private static final int MANY = -2;
    private static final String NO_TEXT = "/";

    /** A segment as its characters, {@link #ONE} for any one character and {@link #MANY} for any number of them. */
    private static List<Integer> tokens(String segment) {
        List<Integer> tokens = new ArrayList<>();
        for (int index = 0; index < segment.length(); index++) {
            char character = segment.charAt(index);
            int variableEnd = character == '{' ? variableEnd(segment, index) : -1;
            if (variableEnd > 0) {
                tokens.add(ONE);
                tokens.add(MANY);
                index = variableEnd;
            } else if (character == '*') {
                tokens.add(MANY);
            } else if (character == '?') {
                tokens.add(ONE);
            } else {
                tokens.add((int) character);
            }
        }
        return tokens;
    }

    private static String commonText(List<Integer> first, int i, List<Integer> second, int j, String[][] memo) {
        String found = commonTextOrNone(first, i, second, j, memo);
        return found.equals(NO_TEXT) ? null : found;
    }

    private static String commonTextOrNone(List<Integer> first, int i, List<Integer> second, int j, String[][] memo) {
        if (memo[i][j] != null) {
            return memo[i][j];
        }
        String result = NO_TEXT;
        if (i == first.size() && j == second.size()) {
            result = "";
        } else if (i < first.size() && first.get(i) == MANY) {
            result = commonTextOrNone(first, i + 1, second, j, memo);
            if (result.equals(NO_TEXT) && j < second.size()) {
                result = joined(second.get(j), commonTextOrNone(first, i, second, j + 1, memo));
            }
        } else if (j < second.size() && second.get(j) == MANY) {
            result = commonTextOrNone(first, i, second, j + 1, memo);
            if (result.equals(NO_TEXT) && i < first.size()) {
                result = joined(first.get(i), commonTextOrNone(first, i + 1, second, j, memo));
            }
        } else if (i < first.size() && j < second.size()) {
            int left = first.get(i);
            int right = second.get(j);
            if (left == right || left == ONE || right == ONE) {
                result = joined(left == ONE ? right : left, commonTextOrNone(first, i + 1, second, j + 1, memo));
            }
        }
        memo[i][j] = result;
        return result;
    }

    private static String joined(int token, String rest) {
        if (rest.equals(NO_TEXT) || token == MANY) {
            return rest;
        }
        return (token == ONE ? "a" : String.valueOf((char) token)) + rest;
    }

    private static String sampleSegment(String segment) {
        if (!hasWildcard(segment)) {
            return segment;
        }
        String last = segment;
        for (String sample : SAMPLES) {
            StringBuilder text = new StringBuilder();
            for (int index = 0; index < segment.length(); index++) {
                char character = segment.charAt(index);
                int variableEnd = character == '{' ? variableEnd(segment, index) : -1;
                if (variableEnd > 0) {
                    text.append(sample);
                    index = variableEnd;
                } else if (character == '*') {
                    text.append(sample);
                } else if (character == '?') {
                    text.append('a');
                } else {
                    text.append(character);
                }
            }
            last = text.toString();
            if (matches(segment, last)) {
                return last;
            }
        }
        return last;
    }

    private static boolean matches(String segmentPattern, String segment) {
        try {
            return SEGMENTS.match(segmentPattern, segment);
        } catch (RuntimeException e) {
            // A variable whose regular expression cannot be read names nothing.
            return false;
        }
    }

    /** The index of the brace that closes the one at the given index, -1 when none does. */
    private static int variableEnd(String text, int open) {
        if (open < 0) {
            return -1;
        }
        int depth = 0;
        for (int index = open; index < text.length(); index++) {
            char character = text.charAt(index);
            if (character == '{') {
                depth++;
            } else if (character == '}' && --depth == 0) {
                return index;
            }
        }
        return -1;
    }

    private static List<String> segments(String pattern) {
        List<String> segments = new ArrayList<>();
        for (String segment : pattern.split("/")) {
            if (!segment.isEmpty()) {
                segments.add(segment);
            }
        }
        return segments;
    }

    private static boolean isAnySegments(String segment) {
        return segment.equals("**") || (segment.startsWith("{*") && segment.endsWith("}"));
    }

    private static boolean endsWithAnySegments(List<String> segments) {
        return !segments.isEmpty() && isAnySegments(segments.get(segments.size() - 1));
    }

    private static boolean endsWithSlash(String pattern) {
        return pattern.length() > 1 && pattern.endsWith("/");
    }
}
