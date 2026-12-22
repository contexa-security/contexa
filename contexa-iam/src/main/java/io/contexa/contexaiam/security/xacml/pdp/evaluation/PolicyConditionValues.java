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
package io.contexa.contexaiam.security.xacml.pdp.evaluation;

import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.CustomMethodSecurityExpressionRoot;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.url.CustomWebSecurityExpressionRoot;
import io.contexa.contexaiam.security.xacml.pdp.translator.PolicyExpressionConverter;
import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.CompoundExpression;
import org.springframework.expression.spel.ast.Elvis;
import org.springframework.expression.spel.ast.FunctionReference;
import org.springframework.expression.spel.ast.Indexer;
import org.springframework.expression.spel.ast.InlineMap;
import org.springframework.expression.spel.ast.Literal;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.OpAnd;
import org.springframework.expression.spel.ast.OpOr;
import org.springframework.expression.spel.ast.OperatorMatches;
import org.springframework.expression.spel.ast.OperatorNot;
import org.springframework.expression.spel.ast.Projection;
import org.springframework.expression.spel.ast.PropertyOrFieldReference;
import org.springframework.expression.spel.ast.Selection;
import org.springframework.expression.spel.ast.StringLiteral;
import org.springframework.expression.spel.ast.Ternary;
import org.springframework.expression.spel.ast.TypeReference;
import org.springframework.expression.spel.ast.VariableReference;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;
import org.springframework.security.web.util.matcher.IpAddressMatcher;

import java.beans.Introspector;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * What a new condition says that no request can satisfy: a function or a name the policies do not know, and a fixed value
 * that is none (an IP address or a time written wrongly). Such a condition was saved with a success message and then
 * refused everybody, or let everybody in where its failure was not taken as one.
 *
 * <p>Only a condition being written is asked. A stored one keeps its meaning: a part of it that fails may never be
 * reached, and refusing the whole policy for it would lock out those the rest of it lets in.</p>
 */
final class PolicyConditionValues {

    private static final SpelExpressionParser PARSER = PolicyExpressionParsers.create();
    /** The variable that stands for the expression root itself, as in {@code #ai.isAllowed()}. */
    private static final String ROOT_VARIABLE = "#ai";
    private static final String IP_FUNCTION = "hasIpAddress";
    /** Reads the clock, so what it gives now says nothing of a later request. */
    private static final String CLOCK = "now";
    private static final Map<String, Set<Integer>> FUNCTIONS = new HashMap<>();
    /** Marks a function that takes any number of arguments from the kept count on. */
    private static final Set<String> VARIABLE_ARITY = new HashSet<>();
    private static final Set<String> NAMES = new HashSet<>();
    /** The names that stand for a word given to a function, as {@code read} in {@code hasPermission(#id, read)}. */
    private static final Set<String> WORDS = new HashSet<>();

    static {
        for (Class<?> root : List.of(CustomWebSecurityExpressionRoot.class, CustomMethodSecurityExpressionRoot.class)) {
            for (Method method : root.getMethods()) {
                if (method.getDeclaringClass() == Object.class) {
                    continue;
                }
                FUNCTIONS.computeIfAbsent(method.getName(), name -> new HashSet<>()).add(method.getParameterCount());
                if (method.isVarArgs()) {
                    VARIABLE_ARITY.add(method.getName());
                }
                if (method.getParameterCount() == 0) {
                    propertyOf(method.getName());
                }
            }
            for (Field field : root.getFields()) {
                NAMES.add(field.getName());
                if (field.getType() == String.class) {
                    WORDS.add(field.getName());
                }
            }
        }
    }

    private PolicyConditionValues() {
    }

    private static void propertyOf(String accessor) {
        for (String prefix : List.of("get", "is")) {
            if (accessor.length() > prefix.length() && accessor.startsWith(prefix)) {
                NAMES.add(Introspector.decapitalize(accessor.substring(prefix.length())));
            }
        }
    }

    /**
     * What is wrong with a condition.
     *
     * @param messageKey the message that says it
     * @param value      the part of the condition it is about
     */
    record Violation(String messageKey, String value) {
    }

    /** Why the condition can never do what it says, or null when nothing speaks against it. */
    static Violation findViolation(SpelNode condition) {
        return isWord(condition) ? unknownName(condition) : inspect(condition);
    }

    private static Violation inspect(SpelNode node) {
        if (node instanceof Selection || node instanceof Projection || node instanceof TypeReference) {
            // The names of the first two are those of the elements, which are known only on a request; those of the last
            // are the name of a type, which the validator has allowed.
            return null;
        }
        Violation violation = node instanceof CompoundExpression compound ? inspectCompound(compound)
                : inspectPart(node);
        // The smallest part that fails is told, so the parts are asked before the whole.
        return violation == null && isConstant(node) ? constantViolation(node) : violation;
    }

    private static Violation inspectPart(SpelNode node) {
        Violation violation = rootViolation(node);
        if (violation == null && (node instanceof OpAnd || node instanceof OpOr || node instanceof OperatorNot)) {
            violation = joinedWordViolation(node);
        }
        if (violation == null && node instanceof OperatorMatches && node.getChild(1) instanceof StringLiteral literal) {
            violation = patternViolation(literal);
        }
        return violation != null ? violation : inspectChildren(node);
    }

    /** The first part of a chain is asked of the root; the parts after it of what the part before gave. */
    private static Violation inspectCompound(CompoundExpression compound) {
        Violation violation = inspect(compound.getChild(0));
        if (violation != null) {
            return violation;
        }
        int next = 1;
        if (compound.getChild(0) instanceof VariableReference variable && ROOT_VARIABLE.equals(variable.toStringAST())) {
            violation = inspect(compound.getChild(1));
            next = 2;
        }
        for (int index = next; violation == null && index < compound.getChildCount(); index++) {
            SpelNode part = compound.getChild(index);
            violation = part instanceof Selection || part instanceof Projection ? null : inspectChildren(part);
        }
        return violation;
    }

    private static Violation inspectChildren(SpelNode node) {
        for (int index = 0; index < node.getChildCount(); index++) {
            // The keys of a map are written like names and are none.
            boolean key = node instanceof InlineMap && index % 2 == 0;
            Violation violation = key ? null : inspect(node.getChild(index));
            if (violation != null) {
                return violation;
            }
        }
        return null;
    }

    /** A word is no answer: {@code admin} written for {@code hasRole('ADMIN')} let nobody in. */
    private static Violation joinedWordViolation(SpelNode node) {
        for (int index = 0; index < node.getChildCount(); index++) {
            if (isWord(node.getChild(index))) {
                return unknownName(node.getChild(index));
            }
        }
        return null;
    }

    private static boolean isWord(SpelNode node) {
        return node instanceof PropertyOrFieldReference property && WORDS.contains(property.getName());
    }

    private static Violation unknownName(SpelNode name) {
        return new Violation("msg.policy.spel.unknown.name", name.toStringAST());
    }

    private static Violation rootViolation(SpelNode node) {
        if (node instanceof MethodReference method) {
            Set<Integer> counts = FUNCTIONS.get(method.getName());
            if (counts == null) {
                return new Violation("msg.policy.spel.unknown.function", method.getName());
            }
            int given = method.getChildCount();
            boolean accepted = counts.contains(given) || VARIABLE_ARITY.contains(method.getName())
                    && counts.stream().anyMatch(count -> given >= count - 1);
            if (!accepted) {
                return new Violation("msg.policy.spel.argument.count", method.toStringAST());
            }
            if (IP_FUNCTION.equals(method.getName()) && method.getChild(0) instanceof StringLiteral literal) {
                return ipViolation(String.valueOf(literal.getLiteralValue().getValue()));
            }
            return null;
        }
        if (node instanceof PropertyOrFieldReference property && !NAMES.contains(property.getName())
                && !PolicyExpressionConverter.isAuthorityName(property.getName())) {
            return unknownName(property);
        }
        return null;
    }

    private static Violation ipViolation(String address) {
        try {
            new IpAddressMatcher(address);
            return null;
        } catch (IllegalArgumentException e) {
            return new Violation("msg.policy.spel.ip", address);
        }
    }

    private static Violation patternViolation(StringLiteral literal) {
        String pattern = String.valueOf(literal.getLiteralValue().getValue());
        try {
            Pattern.compile(pattern);
            return null;
        } catch (PatternSyntaxException e) {
            return new Violation("msg.policy.spel.pattern", pattern);
        }
    }

    /** Whether the part asks nothing of the request, so that its value is known now. */
    private static boolean isConstant(SpelNode node) {
        if (node instanceof Literal || node instanceof OpAnd || node instanceof OpOr || node instanceof Ternary
                || node instanceof Elvis) {
            // A literal is its value; the others leave a part of themselves out when they are evaluated.
            return false;
        }
        return asksNothing(node, false);
    }

    private static boolean asksNothing(SpelNode node, boolean follows) {
        if (node instanceof TypeReference) {
            return true;
        }
        if (node instanceof VariableReference || node instanceof FunctionReference
                || !follows && (node instanceof MethodReference || node instanceof PropertyOrFieldReference
                        || node instanceof Indexer)
                || node instanceof MethodReference method && CLOCK.equals(method.getName())) {
            return false;
        }
        for (int index = 0; index < node.getChildCount(); index++) {
            if (!asksNothing(node.getChild(index), node instanceof CompoundExpression && index > 0)) {
                return false;
            }
        }
        return true;
    }

    private static Violation constantViolation(SpelNode node) {
        String expression = node.toStringAST();
        StandardEvaluationContext context = new StandardEvaluationContext();
        PolicyExpressionSandbox.apply(context);
        try {
            PARSER.parseExpression(expression).getValue(context);
            return null;
        } catch (RuntimeException e) {
            return new Violation("msg.policy.spel.value", expression);
        }
    }
}
