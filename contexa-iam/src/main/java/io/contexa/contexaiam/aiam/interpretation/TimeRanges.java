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

import java.time.Duration;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads a range of the day out of words: "오전 9시부터 오후 6시까지", "22:00-06:00", "from 9 am to 6 pm". A range that can be
 * read in more than one way is given back with each reading, for the administrator to choose.
 */
final class TimeRanges {

    /** From the first time up to the second, over midnight when the second is the earlier one. */
    record Range(LocalTime from, LocalTime to) {

        boolean overMidnight() {
            return !from.isBefore(to);
        }

        private long minutes() {
            long minutes = Duration.between(from, to).toMinutes();
            return minutes > 0 ? minutes : minutes + MINUTES_OF_A_DAY;
        }
    }

    /**
     * What the words say of the time of day.
     *
     * @param ranges   the readings: none when no range is there, one when it is clear, more to choose from
     * @param openEnd  whether a time is named without a range that can be read from it
     * @param leftover the words that are no part of a range
     */
    record Reading(List<Range> ranges, boolean openEnd, String leftover) {
    }

    private static final int MINUTES_OF_A_DAY = 24 * 60;
    private static final int HALF_A_DAY = 12 * 60;

    private static final Pattern POINT = Pattern.compile("(?:(?<part>오전|오후|새벽|아침|낮|점심|저녁|밤)\\s*)?"
            + "(?:(?<clockHour>\\d{1,2})\\s*:\\s*(?<clockMinute>\\d{2})"
            + "|(?<hour>\\d{1,2})\\s*시(?!간)(?:\\s*(?<minute>\\d{1,2})\\s*분|\\s*(?<half>반))?"
            + "|(?<bare>\\d{1,2})(?=\\s*(?:[ap]\\.?m\\b|~|-|–|to\\b|until\\b|and\\b|$)))"
            + "(?:\\s*(?<half12>[ap])\\.?m\\b\\.?)?"
            + "|(?<noon>정오|\\bnoon\\b)|(?<midnight>자정|\\bmidnight\\b)", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILLER = Pattern.compile("부터|까지만|까지는|까지|에서|사이에만|사이에는|사이에|사이|동안|에는|에만|에|만|는|은"
            + "|매일|~|-|–|[(),.]|\\b(?:between|and|from|to|until|till|daily|every day|the|only|during)\\b",
            Pattern.CASE_INSENSITIVE);

    private TimeRanges() {
    }

    /** A time as written: the times it can mean, one when the words are clear. */
    private record Point(List<LocalTime> times, boolean wholeDay, boolean clock) {

        boolean clear() {
            return times.size() == 1;
        }

        /** The time the number says as it stands. */
        LocalTime literal() {
            return times.get(0);
        }
    }

    static Reading read(String words) {
        Matcher matcher = POINT.matcher(words);
        List<Point> points = new ArrayList<>();
        StringBuilder rest = new StringBuilder();
        while (matcher.find()) {
            Point point = point(matcher);
            if (point == null) {
                return new Reading(List.of(), true, words);
            }
            points.add(point);
            matcher.appendReplacement(rest, " ");
        }
        matcher.appendTail(rest);
        String leftover = FILLER.matcher(rest).replaceAll(" ").strip();
        if (points.isEmpty()) {
            return new Reading(List.of(), false, leftover);
        }
        List<Range> ranges = points.size() == 2 ? ranges(points.get(0), points.get(1)) : List.of();
        return new Reading(ranges, ranges.isEmpty(), leftover);
    }

    private static Point point(Matcher matcher) {
        if (matcher.group("noon") != null) {
            return new Point(List.of(LocalTime.NOON), true, false);
        }
        if (matcher.group("midnight") != null) {
            return new Point(List.of(LocalTime.MIDNIGHT), true, false);
        }
        boolean clock = matcher.group("clockHour") != null;
        String written = clock ? matcher.group("clockHour")
                : matcher.group("hour") != null ? matcher.group("hour") : matcher.group("bare");
        String minutes = clock ? matcher.group("clockMinute") : matcher.group("minute");
        int hour = Integer.parseInt(written);
        int minute = matcher.group("half") != null ? 30 : minutes != null ? Integer.parseInt(minutes) : 0;
        if (hour > 24 || minute > 59 || hour == 24 && minute > 0) {
            return null;
        }
        String half = matcher.group("half12") != null
                ? matcher.group("half12").toLowerCase(Locale.ROOT) + "m" : matcher.group("part");
        if (half != null) {
            return new Point(List.of(LocalTime.of(hourOf(half, hour) % 24, minute)), false, clock);
        }
        if (hour > 12 || hour == 0 || written.startsWith("0")) {
            return new Point(List.of(LocalTime.of(hour % 24, minute)), true, clock);
        }
        return new Point(List.of(LocalTime.of(hour, minute), LocalTime.of((hour + 12) % 24, minute)), false, clock);
    }

    private static int hourOf(String part, int hour) {
        if (hour > 12) {
            return hour;
        }
        return switch (part) {
            case "오전", "새벽", "am" -> hour % 12;
            case "아침" -> hour;
            case "낮", "점심" -> hour < 7 ? hour + 12 : hour;
            case "밤" -> hour == 12 ? 0 : hour < 5 ? hour : hour + 12;
            default -> hour == 12 ? 12 : hour + 12;
        };
    }

    private static List<Range> ranges(Point first, Point second) {
        List<Range> ranges = new ArrayList<>();
        if (first.clear() && second.clear()) {
            ranges.add(new Range(first.literal(), second.literal()));
        } else if (first.clear()) {
            // "오후 1시부터 3시까지": the end is the next time the clock shows that hour.
            second.times().stream().map(to -> new Range(first.literal(), to))
                    .min((one, other) -> Long.compare(one.minutes(), other.minutes())).ifPresent(ranges::add);
        } else if (second.clear()) {
            Range literal = new Range(first.literal(), second.literal());
            if (second.wholeDay() || literal.minutes() <= HALF_A_DAY) {
                ranges.add(literal);
            } else {
                first.times().forEach(from -> ranges.add(new Range(from, second.literal())));
            }
        } else if (first.clock() && second.clock() && first.literal().isBefore(second.literal())) {
            ranges.add(new Range(first.literal(), second.literal()));
        } else {
            first.times().forEach(from -> second.times().stream().map(to -> new Range(from, to))
                    .filter(range -> range.minutes() < HALF_A_DAY).forEach(ranges::add));
        }
        ranges.removeIf(range -> range.from().equals(range.to()));
        return List.copyOf(ranges);
    }
}
