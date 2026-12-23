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
package io.contexa.autoconfigure.identity;

/**
 * The accounts the administrator seed reads and writes: the users and their groups are JPA tables
 * (persistence-ownership.yml, JPA_ONLY), written through their repositories by {@link JpaAdministratorAccounts}.
 */
interface AdministratorAccounts {

    /** Whether a user has the username or the e-mail address. */
    boolean exists(String username, String email);

    /** Creates the administrator, enabled and unlocked, signing in with two steps; returns its id. */
    long create(String username, String email, String encodedPassword, String name);

    /**
     * Makes the user an administrator: a member of the administrators group, and given {@code ROLE_ADMIN} itself when the
     * group is gone, is switched off or no longer gives it.
     *
     * @return whether the user is an administrator now; {@code false} when no role that is switched on gives
     *         {@code ROLE_ADMIN}
     */
    boolean makeAdministrator(long userId, long administratorsGroupId);
}
