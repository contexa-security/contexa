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

import java.math.BigDecimal;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads amounts of money with the side they stand for: "100만 원이 넘는", "5천만 원 이상", "up to $5,000". An amount without a
 * side ("100만 원 환불") is not read, since it does not say which amounts are meant.
 */
final class MoneyAmounts {

    /** A side of an amount, as the expression language writes it. */
    enum Side {
        MORE(">"), AT_LEAST(">="), AT_MOST("<="), LESS("<");

        private final String operator;

        Side(String operator) {
            this.operator = operator;
        }

        String operator() {
            return operator;
        }

        Side opposite() {
            return switch (this) {
                case MORE -> AT_MOST;
                case AT_LEAST -> LESS;
                case AT_MOST -> MORE;
                case LESS -> AT_LEAST;
            };
        }
    }

    record Bound(Side side, BigDecimal amount) {
    }

    /**
     * What the words say of an amount.
     *
     * @param bounds   each amount with its side; none when an amount or a side cannot be read
     * @param named    whether an amount of money is named at all
     * @param leftover the words that are no part of it
     */
    record Reading(List<Bound> bounds, boolean named, String leftover) {
    }

    private static final String NUMBER = "[\\d일이삼사오육칠팔구십백천만억][\\d,.일이삼사오육칠팔구십백천만억\\s]*";
    private static final Pattern AMOUNT = Pattern.compile("(?:(?<won>" + NUMBER + ")(?:원|달러|won\\b|dollars?\\b|usd\\b|krw\\b)"
            + "|[$₩]\\s*(?<sign>\\d[\\d,]*(?:\\.\\d+)?))", Pattern.CASE_INSENSITIVE);
    private static final Pattern AT_MOST = Pattern.compile("(?:넘|초과하)지\\s*않는?|이하|까지만|까지는|까지|at most|no more than|not more than"
            + "|not over|up to|or less|or under", Pattern.CASE_INSENSITIVE);
    private static final Pattern LESS = Pattern.compile("미만|안\\s*되는|less than|under|below", Pattern.CASE_INSENSITIVE);
    private static final Pattern AT_LEAST = Pattern.compile("이상|at least|or more|or above|and above", Pattern.CASE_INSENSITIVE);
    private static final Pattern MORE = Pattern.compile("넘는|넘은|넘으면|넘을|넘게|초과하는|초과한|초과|웃도는|more than|over|above|exceeding|exceeds"
            + "|greater than", Pattern.CASE_INSENSITIVE);
    private static final Pattern FILLER = Pattern.compile("[(),]|(?<=\\s|^)(?:이|가|을|를|은|는|인|의|만|경우|경우에|경우에만|때|때는|때만|에|and|the|an|a"
            + "|of|only|if|when|amounts?|for)(?=\\s|$)", Pattern.CASE_INSENSITIVE);

    private MoneyAmounts() {
    }

    static Reading read(String words) {
        Matcher amounts = AMOUNT.matcher(words);
        List<BigDecimal> values = new ArrayList<>();
        StringBuilder rest = new StringBuilder();
        while (amounts.find()) {
            BigDecimal value = amounts.group("sign") != null
                    ? new BigDecimal(amounts.group("sign").replace(",", "")) : value(amounts.group("won"));
            if (value == null) {
                return new Reading(List.of(), true, words);
            }
            values.add(value);
            amounts.appendReplacement(rest, " ");
        }
        amounts.appendTail(rest);
        if (values.isEmpty()) {
            return new Reading(List.of(), false, words.strip());
        }
        List<Side> sides = new ArrayList<>();
        String left = rest.toString();
        List<int[]> places = new ArrayList<>();
        Pattern[] patterns = {AT_MOST, LESS, AT_LEAST, MORE};
        Side[] meant = {Side.AT_MOST, Side.LESS, Side.AT_LEAST, Side.MORE};
        for (int index = 0; index < patterns.length; index++) {
            Matcher side = patterns[index].matcher(left);
            while (side.find()) {
                places.add(new int[] {side.start(), index});
                left = left.substring(0, side.start()) + " ".repeat(side.end() - side.start()) + left.substring(side.end());
                side = patterns[index].matcher(left);
            }
        }
        places.sort((one, other) -> Integer.compare(one[0], other[0]));
        places.forEach(place -> sides.add(meant[place[1]]));
        String leftover = FILLER.matcher(left).replaceAll(" ").strip().replaceAll("\\s+", " ");
        if (sides.size() != values.size()) {
            return new Reading(List.of(), true, leftover);
        }
        List<Bound> bounds = new ArrayList<>();
        for (int index = 0; index < values.size(); index++) {
            bounds.add(new Bound(sides.get(index), values.get(index)));
        }
        return new Reading(bounds, true, leftover);
    }

    /** The number Korean counting units write: 5천만 is 50,000,000 and 1억 5천만 is 150,000,000. Null for what is no number. */
    static BigDecimal value(String written) {
        String text = written.replaceAll("[\\s,]", "");
        BigDecimal total = BigDecimal.ZERO;
        BigDecimal section = BigDecimal.ZERO;
        BigDecimal number = null;
        boolean afterHundredMillion = false;
        boolean smallUnit = false;
        int index = 0;
        while (index < text.length()) {
            char letter = text.charAt(index);
            int digit = "일이삼사오육칠팔구".indexOf(letter);
            if (Character.isDigit(letter)) {
                int end = index;
                while (end < text.length() && (Character.isDigit(text.charAt(end)) || text.charAt(end) == '.')) {
                    end++;
                }
                if (number != null || text.charAt(end - 1) == '.' || text.substring(index, end).split("\\.", -1).length > 2) {
                    return null;
                }
                number = new BigDecimal(text.substring(index, end));
                index = end;
                continue;
            }
            if (digit >= 0) {
                if (number != null) {
                    return null;
                }
                number = BigDecimal.valueOf(digit + 1L);
            } else if (letter == '십' || letter == '백' || letter == '천') {
                long unit = letter == '십' ? 10 : letter == '백' ? 100 : 1000;
                section = section.add((number != null ? number : BigDecimal.ONE).multiply(BigDecimal.valueOf(unit)));
                number = null;
                smallUnit = true;
            } else if (letter == '만' || letter == '억') {
                BigDecimal amount = section.add(number != null ? number : BigDecimal.ZERO);
                total = total.add((amount.signum() == 0 ? BigDecimal.ONE : amount)
                        .multiply(BigDecimal.valueOf(letter == '만' ? 10_000L : 100_000_000L)));
                afterHundredMillion = letter == '억';
                section = BigDecimal.ZERO;
                number = null;
                smallUnit = false;
            } else {
                return null;
            }
            index++;
        }
        // "1억 5천 원" is said for 150,000,000 as often as for 100,005,000, so it is not read.
        if (afterHundredMillion && (smallUnit || number != null)) {
            return null;
        }
        return total.add(section).add(number != null ? number : BigDecimal.ZERO).stripTrailingZeros();
    }
}
