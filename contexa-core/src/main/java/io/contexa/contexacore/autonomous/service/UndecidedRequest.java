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
package io.contexa.contexacore.autonomous.service;

import io.contexa.contexacommon.domain.TruthValues;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.processor.ProcessingResult;

import java.util.Map;

/**
 * A request of a synchronous {@code @Protectable} that no model decided: the model did not answer, or its answer could not
 * be read. The request is refused as undecided and nothing is kept on its user. A step-up settles a doubt about who is
 * asking, and nobody had one here; it could not end the refusal either, because the next call is decided anew and meets the
 * same silent model.
 * <p>
 * An agent's request is none of these: its {@code CHALLENGE} asks the accountable person, whose answer ends it.
 */
public final class UndecidedRequest {

    private UndecidedRequest() {
    }

    /** Whether the facts are those of a synchronous request that a person or a service made. */
    public static boolean canBe(Map<String, Object> facts) {
        return facts != null && Boolean.TRUE.equals(TruthValues.parse(facts.get("protectableSync")))
                && !agent(facts.get("executionSubjectKind"));
    }

    /**
     * Whether the result stands in for the decision of such a request. The {@code CHALLENGE} of a result no model gave does;
     * an action the application chose for that case, such as {@code BLOCK}, is a decision.
     */
    public static boolean is(Map<String, Object> facts, ProcessingResult result) {
        return result != null && Boolean.FALSE.equals(result.getLlmDecisionPresent())
                && ZeroTrustAction.CHALLENGE.name().equalsIgnoreCase(result.getAction()) && canBe(facts);
    }

    private static boolean agent(Object kind) {
        if (kind == null) {
            return false;
        }
        try {
            return SubjectKind.valueOf(kind.toString().trim()).agent();
        } catch (IllegalArgumentException unknownKind) {
            return false;
        }
    }
}
