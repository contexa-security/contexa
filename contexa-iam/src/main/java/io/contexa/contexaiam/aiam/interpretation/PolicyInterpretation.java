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

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

/**
 * What a policy request was read as, for the administrator to check before anything is saved.
 *
 * @param requirement the request as the administrator wrote it
 * @param reading     the words the model copied; the page sends them back with an answer, so the model is asked once
 * @param target      what the policy would guard
 * @param rows        each part of the request beside what it was taken for
 * @param questions   what the request does not say clearly: nothing is saved while one is open
 * @param impossible  what the request asks for and a policy of this target cannot check: nothing is saved while one is open
 * @param notices     what the policy does besides the words of the request
 * @param draft       the policy as far as it is known; null when not even its effect is
 */
public record PolicyInterpretation(String requirement, PolicyReading reading, Target target, List<Row> rows,
                                   List<Open> questions, List<Open> impossible, List<String> notices, Draft draft) {

    /** Whether nothing is left to ask, so that the draft is the whole request. */
    @JsonProperty("complete")
    public boolean complete() {
        return draft != null && questions.isEmpty() && impossible.isEmpty();
    }

    /** What the policy guards. The permission is that of the chosen resource, null for a target typed in. */
    public record Target(String type, String identifier, String httpMethod, String name, Long permissionId, int order) {

        public boolean method() {
            return "METHOD".equals(type);
        }
    }

    /** The part a row is about. */
    public enum Part { EFFECT, WHO, LIMIT, ACTION, NOT_USED }

    /** Words of the request and what they were taken for. */
    public record Row(Part part, String quote, String meaning) {
    }

    /**
     * Something left open.
     *
     * @param key     names it in the answers the page sends back
     * @param quote   the words of the request it is about
     * @param text    what is asked, or why it cannot be made
     * @param hint    what the administrator can do instead; null when there is nothing to add
     * @param options the answers to choose from; empty when the request has to be written again
     */
    public record Open(String key, String quote, String text, String hint, List<Option> options) {
    }

    public record Option(String value, String label) {
    }

    /** A role as the database names it. */
    public record RoleItem(Long id, String name, String description) {
    }

    /**
     * A condition of the draft.
     *
     * @param label       what it asks, in words
     * @param expression  the expression it is saved as
     * @param templateId  the condition template it is, null for one written for the request
     * @param situational whether it depends on the request and not on who asks: the decision table shows both outcomes
     */
    public record ConditionItem(String label, String expression, Long templateId, boolean situational) {
    }

    /** The policy the request makes, in the values the policy center saves. */
    public record Draft(String policyName, String description, String effect, List<RoleItem> roles, boolean everyone,
                        List<String> crudPermissions, List<ConditionItem> conditions) {

        public Draft {
            roles = roles != null ? List.copyOf(roles) : List.of();
            crudPermissions = crudPermissions != null ? List.copyOf(crudPermissions) : List.of();
            conditions = conditions != null ? List.copyOf(conditions) : List.of();
        }
    }
}
