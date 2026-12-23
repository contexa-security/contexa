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

/** A draft that makes no policy. The message is the reason in the language of the page. */
public class PolicyDraftRefusedException extends IllegalArgumentException {

    public PolicyDraftRefusedException(String reason) {
        super(reason);
    }

    public PolicyDraftRefusedException(String reason, Throwable cause) {
        super(reason, cause);
    }
}
