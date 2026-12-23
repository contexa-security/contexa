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

/**
 * The resource a policy is asked for, as the page names it: a permission, a resource without one, or a target typed in.
 */
public record PolicyTargetChoice(Long permissionId, Long resourceId, String type, String identifier, String httpMethod,
                                 Integer order) {

    /** The page chose no resource that exists, or typed in one no policy can guard. The message is the reason. */
    public static class InvalidTargetException extends IllegalArgumentException {

        public InvalidTargetException(String reason) {
            super(reason);
        }
    }
}
