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
package io.contexa.contexaiam.security.xacml.pep;

import org.springframework.expression.EvaluationException;

import java.time.DateTimeException;
import java.util.List;

/**
 * Tells a policy condition that cannot be evaluated (an unknown function, a method on a missing value, a value its function
 * cannot use) from any other failure of a decision. Such a condition decides nothing, so the request it covers is denied instead of failing with a
 * server error; any other failure, as a Zero Trust challenge raised on purpose, is left as it is.
 */
final class PolicyConditionFailure {

    private PolicyConditionFailure() {
    }

    /**
     * What a function of a condition throws for a value it cannot use, as an IP range or a time written wrongly. SpEL
     * passes it on as it is, so on the application's own paths it was taken for a policy that could not be asked and the
     * request went through. A store that cannot be read is none of these.
     */
    private static final List<Class<? extends RuntimeException>> VALUE_FAILURES = List.of(
            IllegalArgumentException.class, DateTimeException.class, ArithmeticException.class, ClassCastException.class,
            NullPointerException.class, IndexOutOfBoundsException.class, UnsupportedOperationException.class);

    /**
     * Whether the failure is the evaluation of a condition expression, directly or wrapped by Spring Security, or a value
     * of the condition its own function cannot use.
     */
    static boolean isConditionFailure(Throwable failure) {
        if (VALUE_FAILURES.stream().anyMatch(type -> type.isInstance(failure))) {
            return true;
        }
        for (Throwable cause = failure; cause != null; cause = cause.getCause()) {
            if (cause instanceof EvaluationException) {
                return true;
            }
            if (cause.getCause() == cause) {
                return false;
            }
        }
        return false;
    }
}
