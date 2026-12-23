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
package io.contexa.contexaiam.security.xacml.pap.dto;

/**
 * What an administrator should know of a policy that can be saved as it is: it does something else than its form says.
 *
 * @param code       the kind of note, for the screens
 * @param policyId   the policy, null for one not saved yet
 * @param policyName the name of the policy
 * @param message    the note in the language of the screen
 */
public record PolicyNoteDto(Code code, Long policyId, String policyName, String message) {

    public enum Code {
        /** An ALLOW policy without a condition opens its URLs to everybody, signed in or not. */
        PUBLIC_ACCESS,
        /** The policy is bound to a method nothing intercepts, so it decides nothing. */
        METHOD_NOT_GUARDED,
        /** The object-level permission check is left out of the condition of a URL. */
        PERMISSION_NOT_CHECKED,
        /** The condition asks for what only a request has, and a method policy denies every call for it. */
        URL_ONLY_CONDITION,
        /** Every condition is asked before the call; one meant for after it is asked without the result. */
        PHASE_NOT_USED,
        /** A method policy does not read an authority written by its name alone. */
        AUTHORITY_NOT_READ
    }
}
