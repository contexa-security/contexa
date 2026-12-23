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
import java.util.Set;

/**
 * What a policy of the target can check besides who asks and when.
 *
 * @param parameters the names of the values a method is called with; none when they cannot be read
 * @param amounts    the numbers a method is called with, by the expression that reads them, the ones named like money first
 * @param owners     the ways to ask whether the record is one's own
 */
public record TargetFacts(PolicyInterpretation.Target target, Set<String> parameters, List<Amount> amounts, List<Owner> owners) {

    public TargetFacts {
        parameters = Set.copyOf(parameters);
        amounts = List.copyOf(amounts);
        owners = List.copyOf(owners);
    }

    /** A number the method is called with. */
    public record Amount(String expression, boolean namedLikeMoney) {
    }

    /** A check of the owner, with the record it is asked of. */
    public record Owner(String subject, String expression) {
    }
}
