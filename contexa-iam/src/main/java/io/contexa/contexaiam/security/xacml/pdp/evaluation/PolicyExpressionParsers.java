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
import org.springframework.expression.spel.SpelParserConfiguration;
import org.springframework.expression.spel.standard.SpelExpressionParser;

import java.util.ArrayList;
import java.util.List;

/**
 * The parser of policy conditions. SpEL refuses an expression longer than 10,000 characters by default, and the
 * automatic policy of a role names every permission the role holds: a role with some hundred permissions had a
 * condition no parser read, so its policy was not written.
 */
public final class PolicyExpressionParsers {

    /** The longest condition a policy keeps, as long as its column. */
    public static final int CONDITION_MAX = 100_000;
    /** The conditions of one policy are joined into one expression, so what is parsed can be longer than one of them. */
    private static final int EXPRESSION_MAX = 10 * CONDITION_MAX;
    /**
     * How deep the syntax tree of a condition may be. Parts joined in one row, as {@code a or b or c}, stand one below
     * the other, and each is evaluated inside the one above it: a row of some thousand parts uses up the stack of the
     * thread that serves the request.
     */
    static final int DEPTH_MAX = 400;

    private PolicyExpressionParsers() {
    }

    public static SpelExpressionParser create() {
        return new SpelExpressionParser(new SpelParserConfiguration(
                null, null, false, false, Integer.MAX_VALUE, EXPRESSION_MAX));
    }

    /** Whether the syntax tree is deeper than a condition may be. It is walked without calling itself. */
    static boolean isTooDeep(SpelNode root) {
        List<SpelNode> level = List.of(root);
        for (int depth = 0; !level.isEmpty(); depth++) {
            if (depth == DEPTH_MAX) {
                return true;
            }
            List<SpelNode> next = new ArrayList<>();
            for (SpelNode node : level) {
                for (int index = 0; index < node.getChildCount(); index++) {
                    next.add(node.getChild(index));
                }
            }
            level = next;
        }
        return false;
    }
}
