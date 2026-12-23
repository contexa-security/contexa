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

import java.util.List;

/**
 * What the deletion of a policy takes with it.
 *
 * @param policyName         the policy
 * @param removedPermissions the names of the permissions made for its resources that are deleted with it, and so taken
 *                           from the roles that hold them
 * @param keptPermissions    the names of the permissions made for its resources that stay, because an account or a group
 *                           was given them
 * @param namedPermissions   the permissions made for its resources that stay, because another policy names them
 * @param openedTargets      the addresses and methods the policy guards and no other policy does: {@code GET /orders},
 *                           {@code /orders} for one of every HTTP method. Without it every signed-in user reaches them
 */
public record PolicyDeletionImpact(String policyName, List<String> removedPermissions, List<String> keptPermissions,
                                   List<NamedPermission> namedPermissions, List<String> openedTargets) {

    /** A permission and the policies whose conditions name it. */
    public record NamedPermission(String name, List<String> policies) {
    }
}
