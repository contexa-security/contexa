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

package io.contexa.contexacommon.security.subject;

import org.springframework.lang.Nullable;

import java.util.Optional;

/**
 * The agents an application approved, looked up by the OAuth2 client their tokens are issued to.
 * The resource server accepts a client's own token without a user account only for a client this directory names,
 * and the delegation stamp reads such a client's tokens as the agent's. Contexa's agent registry answers it with its
 * allowlisted agents in service; an application may declare its own bean instead.
 */
@FunctionalInterface
public interface AgentClientDirectory {

    /** No client is an approved agent. */
    AgentClientDirectory NONE = (tenantId, clientId) -> Optional.empty();

    /**
     * The identifier of the approved agent in service that the client is, or empty when the client is not one: never
     * registered, only observed, suspended or deregistered.
     *
     * @param tenantId the tenant the token names, or {@code null} for a single-tenant deployment
     * @param clientId the client the token was issued to
     * @throws AgentClientStatusUnavailableException when the directory cannot read it (its store failed or did not
     *                                               answer): a failure is no answer of "not an agent", since a caller
     *                                               that read it so would skip what an agent is held to
     */
    Optional<String> activeAgentForClient(@Nullable String tenantId, String clientId);

    /**
     * The identifier of the approved agent in service that signed in with this account, or empty for a person's
     * account. By default an account stands for the agent registered under that identifier or that client.
     * <p>
     * An account names no tenant of its own, so its agent is the one a request in the tenant reads: the tenant's, else
     * the single-tenant deployment's, never another tenant's. When the tenant of the request is not known, it is the
     * single-tenant deployment's, else the one of the only tenant that registered it ({@link #tenantOfClient}).
     *
     * @param tenantId    the tenant of the request, or {@code null} when it is not known or the deployment has one tenant
     * @param accountName the name the request authenticated as
     * @throws AgentClientStatusUnavailableException as {@link #activeAgentForClient} does
     */
    default Optional<String> activeAgentForAccount(@Nullable String tenantId, String accountName) {
        Optional<String> own = activeAgentForClient(tenantId, accountName);
        if (own.isPresent()) {
            return own;
        }
        if (tenantId == null || tenantId.isBlank()) {
            return tenantOfClient(accountName).flatMap(tenant -> activeAgentForClient(tenant, accountName));
        }
        // A registration made without a tenant does not bring back an agent the tenant stopped.
        return activeAgentForClient(null, accountName).filter(agent -> !suspendedAgentClient(tenantId, accountName));
    }

    /**
     * The same question as {@link #activeAgentForClient}, asked to read a request that is going on (the delegation stamp
     * of an authenticated request), not to decide anything: whether to accept a token, to issue one, to refuse a sign-in
     * or to allow an operation stays with {@link #activeAgentForClient}. A directory that can answer from what it holds
     * in memory does so without waiting for its store, so the request does not wait for it; the answer then follows a
     * change made in another server within seconds. By default it is {@link #activeAgentForClient}.
     *
     * @throws AgentClientStatusUnavailableException as {@link #activeAgentForClient} does
     */
    default Optional<String> requestPathActiveAgentForClient(@Nullable String tenantId, String clientId) {
        return activeAgentForClient(tenantId, clientId);
    }

    /**
     * The same question as {@link #activeAgentForAccount}, asked to read a request that is going on, as
     * {@link #requestPathActiveAgentForClient} is for a client. By default it is {@link #activeAgentForAccount}.
     *
     * @throws AgentClientStatusUnavailableException as {@link #activeAgentForClient} does
     */
    default Optional<String> requestPathActiveAgentForAccount(@Nullable String tenantId, String accountName) {
        return activeAgentForAccount(tenantId, accountName);
    }

    /**
     * Whether the client is an agent a security decision or an operator suspended. Its tokens, its own
     * and those issued to it for people, are refused until it is resumed. None by default.
     *
     * @param tenantId the tenant the token names, or {@code null} when it names none, as a token Contexa issues: such a
     *                 token is bound to no tenant, so a suspension of the client in any tenant stops it
     * @param clientId the client the token was issued to
     * @throws AgentClientStatusUnavailableException when the directory cannot read the status (its store failed or did
     *                                               not answer): a failure never reads as "not suspended", so the caller
     *                                               stops the client's tokens until the directory answers again
     */
    default boolean suspendedAgentClient(@Nullable String tenantId, String clientId) {
        return false;
    }

    /**
     * The tenant that registered the agent the client is, as the authorization server issuing the client's tokens knows
     * it: its tokens name no tenant, so the agent and its delegations are read in the tenant this answers. Empty for an
     * agent of the single-tenant deployment. None by default.
     *
     * @throws AgentClientStatusUnavailableException when the directory cannot read it: a failure is no answer of "no
     *                                               tenant", since the agent would then be looked up in the wrong one
     */
    default Optional<String> tenantOfClient(String clientId) {
        return Optional.empty();
    }
}
