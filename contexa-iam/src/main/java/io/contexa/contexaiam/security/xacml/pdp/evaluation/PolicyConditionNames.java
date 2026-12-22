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

import org.springframework.expression.spel.SpelNode;
import org.springframework.expression.spel.ast.CompoundExpression;
import org.springframework.expression.spel.ast.MethodReference;
import org.springframework.expression.spel.ast.Projection;
import org.springframework.expression.spel.ast.PropertyOrFieldReference;
import org.springframework.expression.spel.ast.Selection;
import org.springframework.expression.spel.ast.VariableReference;
import org.springframework.expression.spel.standard.SpelExpressionParser;

import java.util.LinkedHashSet;
import java.util.Set;

/** The names a condition asks its expression root and its variables for, read from its syntax tree. */
public final class PolicyConditionNames {

    private static final SpelExpressionParser PARSER = PolicyExpressionParsers.create();

    private PolicyConditionNames() {
    }

    /**
     * The functions, properties and variables the condition asks for, a variable with its leading {@code #}. Empty for a
     * condition that cannot be parsed.
     */
    public static Set<String> of(String expression) {
        Set<String> names = new LinkedHashSet<>();
        if (expression == null || expression.isBlank()) {
            return names;
        }
        try {
            collect(PARSER.parseRaw(expression).getAST(), false, names);
        } catch (RuntimeException e) {
            names.clear();
        }
        return names;
    }

    /** @param follows whether the node is asked of what the part before it gave, not of the root */
    private static void collect(SpelNode node, boolean follows, Set<String> names) {
        if (node instanceof Selection || node instanceof Projection) {
            return;
        }
        if (node instanceof VariableReference) {
            names.add(node.toStringAST());
        } else if (!follows && node instanceof MethodReference method) {
            names.add(method.getName());
        } else if (!follows && node instanceof PropertyOrFieldReference property) {
            names.add(property.getName());
        }
        boolean chain = node instanceof CompoundExpression;
        boolean root = chain && node.getChildCount() > 0 && "#ai".equals(node.getChild(0).toStringAST());
        for (int index = 0; index < node.getChildCount(); index++) {
            collect(node.getChild(index), chain && index > (root ? 1 : 0), names);
        }
    }
}
