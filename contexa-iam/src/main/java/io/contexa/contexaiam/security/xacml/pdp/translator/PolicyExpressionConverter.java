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
package io.contexa.contexaiam.security.xacml.pdp.translator;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionParsers;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.OpAnd;
import org.springframework.expression.spel.ast.OpOr;
import org.springframework.expression.spel.standard.SpelExpressionParser;

import java.util.List;
import java.util.Set;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Converts policy conditions to valid SpEL expressions.
 * Handles plain authority names, mixed expressions, and permission stripping for URL policies.
 *
 * <p>The produced expression is the policy condition. Its meaning depends on the policy effect:
 * for an ALLOW policy a satisfied condition is Permit and an unsatisfied one is Deny; for a DENY
 * policy a satisfied condition is Deny and an unsatisfied one is NotApplicable. A policy without
 * conditions always applies, so its condition is {@code permitAll} for both effects.</p>
 */
public class PolicyExpressionConverter {

    private static final Pattern AUTHORITY_PATTERN = Pattern.compile("^[A-Z_][A-Z0-9_]*$");
    /** SpEL operator keywords written in upper case, which are no authority names. */
    private static final Set<String> SPEL_KEYWORDS = Set.of("AND", "OR", "NOT", "TRUE", "FALSE", "NULL",
            "INSTANCEOF", "MATCHES", "BETWEEN", "LT", "GT", "LE", "GE", "EQ", "NE", "DIV", "MOD", "T");
    /** The object-level permission check, which is left out of the condition of a URL. */
    public static final String PERMISSION_CHECK = "hasPermission";
    private static final SpelExpressionParser PARSER = PolicyExpressionParsers.create();

    /** Whether the word is an authority name written alone, as {@code ROLE_ADMIN}. */
    public static boolean isAuthorityName(String word) {
        return AUTHORITY_PATTERN.matcher(word).matches() && !SPEL_KEYWORDS.contains(word);
    }

    /**
     * Converts a Policy entity's conditions into a single SpEL condition expression string.
     * The expression is never negated for DENY policies; the caller applies the effect.
     */
    public String toExpression(Policy policy) {
        List<String> conditionExpressions = policy.getRules().stream()
                .flatMap(rule -> rule.getConditions().stream())
                .map(PolicyCondition::getExpression)
                .map(PolicyExpressionConverter::normalize)
                .toList();

        if (conditionExpressions.isEmpty()) {
            return "permitAll";
        }

        String finalExpression;

        if (conditionExpressions.size() == 1) {
            finalExpression = conditionExpressions.get(0);
        } else {
            boolean allAreSimpleAuthorities = conditionExpressions.stream()
                    .allMatch(expr -> AUTHORITY_PATTERN.matcher(expr).matches());

            if (allAreSimpleAuthorities) {
                finalExpression = "hasAnyAuthority(" +
                        conditionExpressions.stream().map(SpelLiteral::quote)
                                .collect(Collectors.joining(",")) + ")";
            } else {
                finalExpression = conditionExpressions.stream()
                        .map(expr -> "(" + expr + ")")
                        .collect(Collectors.joining(" or "));
            }
        }

        boolean deny = policy.getEffect() == Policy.Effect.DENY;
        String stripped = removePermissionChecks(finalExpression, deny);
        if (stripped == null) {
            // Object-level permission checks cannot be evaluated for a URL. Fail closed for both
            // effects: an ALLOW policy never permits and a DENY policy always applies.
            return deny ? "permitAll" : "denyAll";
        }
        return stripped;
    }

    /**
     * Returns why the URL condition of a policy must not be compiled, or {@code null} when it is
     * acceptable. Every stored condition and the converted expression are checked, so a forbidden
     * construct is rejected even when the conversion would have removed it.
     *
     * @param policy     the policy whose stored conditions are checked
     * @param expression the expression produced by {@link #toExpression(Policy)} for the policy
     */
    public String findLoadViolation(Policy policy, String expression) {
        for (PolicyRule rule : policy.getRules()) {
            for (PolicyCondition condition : rule.getConditions()) {
                String rawExpression = condition.getExpression();
                if (rawExpression == null || rawExpression.isBlank()) {
                    continue;
                }
                Optional<String> violation = PolicyExpressionValidator.findViolation(rawExpression);
                if (violation.isPresent()) {
                    return violation.get();
                }
            }
        }
        return PolicyExpressionValidator.findViolation(expression).orElse(null);
    }

    /**
     * Normalizes a condition expression to valid SpEL. Plain authority names like "ROLE_ADMIN" are wrapped in
     * hasAuthority(); in a mixed expression like "ROLE_ADMIN or hasRole('MANAGER')" only those names are wrapped and
     * the expression keeps its structure, so grouping and operator precedence mean what the author wrote.
     */
    public static String normalize(String expression) {
        if (expression == null || expression.isBlank()) return "permitAll";
        String trimmed = expression.trim();

        if ("permitAll".equals(trimmed) || "denyAll".equals(trimmed)
                || "isAuthenticated()".equals(trimmed)) {
            return trimmed;
        }

        if (AUTHORITY_PATTERN.matcher(trimmed).matches()) {
            return SpelLiteral.hasAuthority(trimmed);
        }

        return wrapBareAuthorities(trimmed);
    }

    /**
     * Wraps each bare authority name in hasAuthority(): an upper-case word outside quotes that is neither a SpEL
     * keyword, nor a call, nor a property or a type member. Everything else is copied as it is.
     */
    private static String wrapBareAuthorities(String expression) {
        StringBuilder normalized = new StringBuilder(expression.length() + 16);
        int length = expression.length();
        int index = 0;
        while (index < length) {
            char current = expression.charAt(index);
            if (current == '\'' || current == '"') {
                int end = endOfQuoted(expression, index);
                normalized.append(expression, index, end);
                index = end;
            } else if (Character.isJavaIdentifierStart(current)) {
                int end = index;
                while (end < length && Character.isJavaIdentifierPart(expression.charAt(end))) {
                    end++;
                }
                String word = expression.substring(index, end);
                if (isBareAuthority(expression, index, end, word)) {
                    normalized.append(SpelLiteral.hasAuthority(word));
                } else {
                    normalized.append(word);
                }
                index = end;
            } else {
                normalized.append(current);
                index++;
            }
        }
        return normalized.toString();
    }

    /** The index just past a quoted literal starting at {@code start}; a doubled quote is an escaped one. */
    private static int endOfQuoted(String expression, int start) {
        char quote = expression.charAt(start);
        int index = start + 1;
        while (index < expression.length()) {
            if (expression.charAt(index) == quote) {
                if (index + 1 < expression.length() && expression.charAt(index + 1) == quote) {
                    index += 2;
                    continue;
                }
                return index + 1;
            }
            index++;
        }
        return expression.length();
    }

    private static boolean isBareAuthority(String expression, int start, int end, String word) {
        if (!isAuthorityName(word)) {
            return false;
        }
        char before = start > 0 ? expression.charAt(start - 1) : ' ';
        if (before == '.' || before == '#' || before == '@' || before == '$') {
            return false;
        }
        int next = end;
        while (next < expression.length() && Character.isWhitespace(expression.charAt(next))) {
            next++;
        }
        char after = next < expression.length() ? expression.charAt(next) : ' ';
        return after != '(' && after != '.' && after != '[';
    }

    /**
     * Strips hasPermission() calls from URL-type policy expressions.
     */
    public static String stripHasPermission(String expression) {
        String cleaned = removePermissionChecks(expression, false);
        return cleaned == null ? "denyAll" : cleaned;
    }

    /**
     * The expression without its hasPermission() calls, or {@code null} when nothing of it can be decided for a URL.
     * A check joined by "and" is left out. One joined by "or" lets nobody in by itself under an ALLOW policy, so what
     * stands beside it decides; under a DENY policy it could have applied to anybody, so the whole "or" applies. The
     * syntax tree is read, not the text: cutting the text left "isAuthenticated() or" behind, which nothing parses,
     * and every target of the policy was denied.
     */
    private static String removePermissionChecks(String expression, boolean deny) {
        if (!expression.contains(PERMISSION_CHECK)) {
            return expression.trim();
        }
        SpelNode node;
        try {
            node = PARSER.parseRaw(expression).getAST();
        } catch (RuntimeException e) {
            // An expression that cannot be parsed is refused when the policy is loaded.
            return expression.trim();
        }
        return asksForPermission(node) ? withoutPermissionChecks(node, deny) : expression.trim();
    }

    private static String withoutPermissionChecks(SpelNode node, boolean deny) {
        if (!asksForPermission(node)) {
            return node.toStringAST();
        }
        if (!(node instanceof OpAnd) && !(node instanceof OpOr)) {
            return null;
        }
        String left = withoutPermissionChecks(node.getChild(0), deny);
        String right = withoutPermissionChecks(node.getChild(1), deny);
        if (left == null || right == null) {
            boolean undecided = node instanceof OpOr && deny;
            return undecided ? null : left == null ? right : left;
        }
        return "(" + left + (node instanceof OpAnd ? " and " : " or ") + right + ")";
    }

    private static boolean asksForPermission(SpelNode node) {
        if (node instanceof MethodReference method && PERMISSION_CHECK.equals(method.getName())) {
            return true;
        }
        for (int index = 0; index < node.getChildCount(); index++) {
            if (asksForPermission(node.getChild(index))) {
                return true;
            }
        }
        return false;
    }
}
