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
package io.contexa.contexaiam.security.xacml.pdp.combining;

import org.springframework.security.authorization.AuthorizationDecision;

/**
 * The decision of the automatic policy of a role. Such a policy says who comes in through one role, not who alone comes
 * in: a resource whose permission two roles hold has one policy for each, and a user holds what any of the roles gives.
 * Its Deny therefore counts only when no other role's automatic policy lets the user in
 * ({@link PolicyCombiningEvaluator#settleRoleGrants}).
 */
public final class RoleGrantDecision extends AuthorizationDecision {

    public RoleGrantDecision(boolean granted) {
        super(granted);
    }
}
