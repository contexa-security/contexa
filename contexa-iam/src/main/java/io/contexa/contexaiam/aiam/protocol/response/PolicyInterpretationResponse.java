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
package io.contexa.contexaiam.aiam.protocol.response;

import io.contexa.contexacommon.domain.request.AIResponse;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.util.List;

/** The words the model copied from a policy request. */
@Getter
@Setter
@NoArgsConstructor
public class PolicyInterpretationResponse extends AIResponse {

    /** Null when the answer of the model has no reading at all. */
    private List<PolicyReading.Clause> clauses;

    public PolicyInterpretationResponse(List<PolicyReading.Clause> clauses) {
        this.clauses = clauses;
    }

    public PolicyReading reading() {
        return new PolicyReading(clauses);
    }
}
