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

import io.contexa.contexaiam.aiam.interpretation.InterpretationCatalog.NetworkTemplate;
import io.contexa.contexaiam.aiam.interpretation.LimitReader.Kind;
import io.contexa.contexaiam.aiam.interpretation.LimitReader.Limit;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.ConditionItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Option;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;

import java.math.BigDecimal;
import java.time.LocalTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Collectors;

/**
 * Writes the condition a limit is saved as, or leaves open why a policy of the target cannot have it. Every expression a
 * request leads to is written here, from fixed forms filled with checked values.
 */
final class ConditionWriter {

    /** The condition of a limit; without one when its words are left out by the administrator or left open. */
    record Written(Limit limit, ConditionItem item, boolean dropped) {
    }

    private static final String BUSINESS_HOURS = "#isBusinessHours()";
    private static final TimeRanges.Range BUSINESS_DAY = new TimeRanges.Range(LocalTime.of(9, 0), LocalTime.of(18, 0));

    private final InterpretationCatalog catalog;
    private final TargetFacts facts;
    private final PolicyTexts texts;
    private final OpenPoints open;

    ConditionWriter(InterpretationCatalog catalog, TargetFacts facts, PolicyTexts texts, OpenPoints open) {
        this.catalog = catalog;
        this.facts = facts;
        this.texts = texts;
        this.open = open;
    }

    Written write(Limit limit, String quote) {
        return switch (limit.kind()) {
            case NETWORK -> network(limit, quote);
            case BUSINESS_HOURS -> new Written(limit, businessHours(limit.negative()), false);
            case HOURS -> hours(limit, quote);
            case AMOUNT -> amount(limit, quote);
            case OWNER -> owner(limit, quote);
            case VERDICT -> new Written(limit, verdict(limit), false);
            case UNSUPPORTED -> cannot(limit, quote, code(limit.signal()));
            case UNREAD -> unread(limit, quote);
        };
    }

    private static String code(RequirementSignals signal) {
        return signal.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    private Written cannot(Limit limit, String quote, String code) {
        return new Written(limit, null, open.dropped(OpenPoints.key("limit", quote), quote,
                texts.of("cannot." + code), texts.of("cannot." + code + ".instead")));
    }

    private Written unread(Limit limit, String quote) {
        String answer = open.ask(OpenPoints.key("limit", quote), quote, texts.of("unread." + limit.problem()),
                texts.of("unread." + limit.problem() + ".instead"), List.of(new Option(OpenPoints.DROP, texts.of("option.drop"))));
        return new Written(limit, null, answer != null);
    }

    private Written network(Limit limit, String quote) {
        if (facts.target().method()) {
            return cannot(limit, quote, "network-of-method");
        }
        if (!limit.addresses().isEmpty()) {
            String expression = limit.addresses().stream().map(address -> "hasIpAddress(" + SpelLiteral.quote(address) + ")")
                    .collect(Collectors.joining(" or "));
            return new Written(limit, item("address", limit.negative(), expression, null,
                    String.join(", ", limit.addresses())), false);
        }
        List<NetworkTemplate> networks = catalog.networks();
        if (networks.isEmpty()) {
            open.rewrite(OpenPoints.key("network", quote), quote, texts.of("network.none"), texts.of("network.none.instead"));
            return new Written(limit, null, false);
        }
        NetworkTemplate network = networks.get(0);
        if (networks.size() > 1) {
            String chosen = open.ask(OpenPoints.key("network", quote), quote, texts.of("network.several"), null,
                    networks.stream().map(one -> new Option(String.valueOf(one.id()), one.name() + " (" + one.range() + ")")).toList());
            if (chosen == null) {
                return new Written(limit, null, false);
            }
            network = networks.stream().filter(one -> String.valueOf(one.id()).equals(chosen)).findFirst().orElseThrow();
        }
        return new Written(limit, item("network", limit.negative(), network.expression(), network.id(), network.name(),
                network.range()), false);
    }

    private ConditionItem businessHours(boolean negative) {
        return item("business-hours", negative, BUSINESS_HOURS, catalog.businessTemplate());
    }

    private Written hours(Limit limit, String quote) {
        List<TimeRanges.Range> ranges = limit.ranges();
        // Words for the business hours with hours of their own beside them, which may not be the ones the function has.
        boolean business = limit.signal() == RequirementSignals.HOURS;
        if (business && ranges.equals(List.of(BUSINESS_DAY))) {
            return new Written(limit, businessHours(limit.negative()), false);
        }
        TimeRanges.Range range = ranges.size() == 1 && !business ? ranges.get(0) : null;
        if (range == null) {
            List<Option> options = new ArrayList<>();
            if (business) {
                options.add(new Option("BUSINESS", label("business-hours", limit.negative())));
            }
            for (TimeRanges.Range one : ranges) {
                options.add(new Option(one.from() + "-" + one.to(), hoursLabel(one, limit.negative())));
            }
            String chosen = open.ask(OpenPoints.key("hours", quote), quote, texts.of("hours.which"), null, options);
            if (chosen == null) {
                return new Written(limit, null, false);
            }
            if ("BUSINESS".equals(chosen)) {
                return new Written(limit, businessHours(limit.negative()), false);
            }
            range = ranges.stream().filter(one -> chosen.equals(one.from() + "-" + one.to())).findFirst().orElseThrow();
        }
        String expression = expression(range);
        return new Written(limit, new ConditionItem(hoursLabel(range, limit.negative()),
                limit.negative() ? not(expression) : expression, null, true), false);
    }

    private String hoursLabel(TimeRanges.Range range, boolean negative) {
        return label(range.overMidnight() ? "hours-overnight" : "hours", negative, range.from(), range.to());
    }

    private static String expression(TimeRanges.Range range) {
        String now = "T(java.time.LocalTime).now()";
        String from = "!" + now + ".isBefore(" + time(range.from()) + ")";
        String to = now + ".isBefore(" + time(range.to()) + ")";
        if (range.to().equals(LocalTime.MIDNIGHT)) {
            return from;
        }
        if (range.from().equals(LocalTime.MIDNIGHT)) {
            return to;
        }
        return from + (range.overMidnight() ? " or " : " and ") + to;
    }

    private static String time(LocalTime time) {
        return "T(java.time.LocalTime).of(" + time.getHour() + ", " + time.getMinute() + ")";
    }

    private Written amount(Limit limit, String quote) {
        if (!facts.target().method()) {
            return cannot(limit, quote, "amount-of-url");
        }
        if (facts.amounts().isEmpty()) {
            return cannot(limit, quote, "amount-of-method");
        }
        List<TargetFacts.Amount> money = facts.amounts().stream().filter(TargetFacts.Amount::namedLikeMoney).toList();
        String amount = money.size() == 1 ? money.get(0).expression() : null;
        if (amount == null) {
            amount = open.ask(OpenPoints.key("amount", quote), quote, texts.of("amount.which"), null,
                    facts.amounts().stream().map(one -> new Option(one.expression(), one.expression())).toList());
            if (amount == null) {
                return new Written(limit, null, false);
            }
        }
        List<String> expressions = new ArrayList<>();
        List<String> labels = new ArrayList<>();
        boolean single = limit.bounds().size() == 1;
        for (MoneyAmounts.Bound bound : limit.bounds()) {
            MoneyAmounts.Side side = limit.negative() && single ? bound.side().opposite() : bound.side();
            boolean small = side == MoneyAmounts.Side.AT_MOST || side == MoneyAmounts.Side.LESS;
            // A missing amount compares as the smallest one, so a condition on small amounts asks for one to be there.
            expressions.add((small ? amount + " != null and " : "") + amount + " " + side.operator() + " " + number(bound.amount()));
            labels.add(texts.of("condition.amount." + side.name().toLowerCase(Locale.ROOT).replace('_', '-'), amount, bound.amount()));
        }
        String expression = String.join(" and ", expressions);
        String label = String.join(texts.of("condition.and"), labels);
        return new Written(limit, limit.negative() && !single
                ? new ConditionItem(texts.of("condition.not", label), not(expression), null, true)
                : new ConditionItem(label, expression, null, true), false);
    }

    /** The number as SpEL reads it. The small suffix is on purpose: a lone capital L is taken for the name of an authority. */
    private static String number(BigDecimal amount) {
        String plain = amount.stripTrailingZeros().toPlainString();
        return plain.indexOf('.') < 0 && amount.compareTo(BigDecimal.valueOf(Integer.MAX_VALUE)) > 0 ? plain + "l" : plain;
    }

    private Written owner(Limit limit, String quote) {
        if (!facts.target().method()) {
            return cannot(limit, quote, "owner-of-url");
        }
        if (facts.owners().isEmpty()) {
            return cannot(limit, quote, "owner-of-method");
        }
        TargetFacts.Owner owner = facts.owners().get(0);
        if (facts.owners().size() > 1) {
            String chosen = open.ask(OpenPoints.key("owner", quote), quote, texts.of("owner.which"), null,
                    facts.owners().stream().map(one -> new Option(one.expression(), one.subject())).toList());
            if (chosen == null) {
                return new Written(limit, null, false);
            }
            owner = facts.owners().stream().filter(one -> one.expression().equals(chosen)).findFirst().orElseThrow();
        }
        return new Written(limit, item("owner", limit.negative(), owner.expression(), null, owner.subject()), false);
    }

    private ConditionItem verdict(Limit limit) {
        boolean passed = "ALLOW".equals(limit.addresses().get(0));
        return item(passed ? "verdict-passed" : "verdict-blocked", limit.negative(), passed ? "#ai.isAllowed()" : "#ai.isBlocked()", null);
    }

    /** A condition of the installation is kept as its template; its opposite is an expression of its own. */
    private ConditionItem item(String code, boolean negative, String expression, Long templateId, Object... arguments) {
        return new ConditionItem(label(code, negative, arguments), negative ? not(expression) : expression,
                negative ? null : templateId, true);
    }

    private String label(String code, boolean negative, Object... arguments) {
        return texts.of("condition." + code + (negative ? ".not" : ""), arguments);
    }

    static String not(String expression) {
        return "!(" + expression + ")";
    }

    /**
     * The conditions of a policy out of those of its limits. Two places or two hours are alternatives, since nobody is at
     * two places at once; an amount with two sides is one range. Whether different limits all have to hold is asked when
     * the words leave it open.
     *
     * @param block  whether the policy denies: then two limits can both be meant as reasons to stop, or only together
     * @param joined whether the request joins its limits with an "or"
     */
    List<ConditionItem> combined(List<Written> written, boolean block, boolean joined, String quote) {
        List<ConditionItem> items = new ArrayList<>();
        for (List<Kind> group : List.of(List.of(Kind.NETWORK), List.of(Kind.HOURS, Kind.BUSINESS_HOURS), List.of(Kind.AMOUNT),
                List.of(Kind.OWNER), List.of(Kind.VERDICT))) {
            List<Written> same = written.stream().filter(one -> one.item() != null && group.contains(one.limit().kind())).toList();
            if (same.size() < 2) {
                same.forEach(one -> items.add(one.item()));
            } else if (group.contains(Kind.AMOUNT)) {
                items.add(joined(same.stream().map(Written::item).toList(), true));
            } else if (!group.contains(Kind.OWNER) && !group.contains(Kind.VERDICT)
                    && same.stream().noneMatch(one -> one.limit().negative())) {
                items.add(joined(same.stream().map(Written::item).toList(), false));
            } else {
                open.rewrite(OpenPoints.key("together", quote), quote, texts.of("together"), texts.of("together.instead"));
            }
        }
        if (items.size() < 2 || !block && !joined) {
            return items;
        }
        String chosen = open.ask(OpenPoints.key("join", quote), quote, texts.of(block ? "join.deny" : "join.allow"), null,
                List.of(new Option("ALL", texts.of("join.all")), new Option("ANY", texts.of("join.any"))));
        return "ANY".equals(chosen) ? List.of(joined(items, false)) : items;
    }

    private ConditionItem joined(List<ConditionItem> items, boolean all) {
        return new ConditionItem(items.stream().map(ConditionItem::label).collect(Collectors.joining(texts.of(all ? "condition.and" : "condition.or"))),
                items.stream().map(item -> "(" + item.expression() + ")").collect(Collectors.joining(all ? " and " : " or ")), null, true);
    }
}
