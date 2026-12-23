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

import java.util.List;
import java.util.Objects;

/**
 * What the model read in a policy request: the words of the request, copied, and nothing it worked out itself. It holds
 * no role, no condition and no effect of a policy; {@link PolicyInterpreter} works those out from the words.
 *
 * @param clauses the rules of the request, in its order
 */
public record PolicyReading(List<Clause> clauses) {

    /** The most rules, people and limits read of one request; the answer schema of the model asks for no more. */
    public static final int MAX_CLAUSES = 3;
    public static final int MAX_WORDS = 4;

    public PolicyReading {
        clauses = withoutNulls(clauses);
    }

    /**
     * One rule of the request.
     *
     * @param who    the words that name the people
     * @param limits the words that narrow when the rule holds
     * @param action the words that say what is done
     * @param mode   {@code allow} or {@code block}, as the model read the ending of the rule
     */
    public record Clause(List<String> who, List<Limit> limits, String action, String mode) {

        public Clause {
            who = withoutNulls(who);
            limits = withoutNulls(limits);
            action = action != null ? action : "";
            mode = mode != null ? mode : "";
        }
    }

    /** Words that narrow a rule, with the kind the model took them for. */
    public record Limit(String words, String kind) {

        public Limit {
            words = words != null ? words : "";
            kind = kind != null ? kind : "";
        }
    }

    private static <T> List<T> withoutNulls(List<T> values) {
        return values == null ? List.of() : values.stream().filter(Objects::nonNull).toList();
    }
}
