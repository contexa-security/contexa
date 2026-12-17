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
package io.contexa.contexacore.autonomous.agent;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * The agents Contexa knows. Every agent request is recorded ({@link #observe}), so an agent appears
 * even before anyone registers it. The life cycle methods ({@link #register}, {@link #deregister},
 * {@link #transferSponsor}) are how an identity provider's events reach Contexa: call them from a SCIM endpoint, a
 * provisioning webhook or a scheduled synchronisation.
 *
 * <p>Agents are kept per tenant; a {@code null} tenant is the single-tenant deployment's.
 */
public interface AgentRegistry {

    Optional<AgentRegistration> find(String tenantId, String agentId);

    /**
     * The tenant's agent whose tokens are issued to the client, or else the agent whose identifier is the client's:
     * how a client's own token is matched to an agent. The tenant is matched exactly; {@code null} is the
     * single-tenant deployment's. The answer reflects a suspension or deregistration at once, since it admits tokens.
     */
    Optional<AgentRegistration> findByClientId(String tenantId, String clientId);

    /**
     * The client's agent in every tenant that holds one, the single-tenant deployment's included: for each tenant, what
     * {@link #findByClientId} answers there. A token that names no tenant, as every token Contexa issues, is matched to
     * an agent with it, so an agent registered in a tenant is found by its client and its suspension stops its tokens.
     * The answer reflects a life cycle change at once, as {@link #findByClientId} does. A registry that does not
     * override it reads every agent it holds.
     */
    default List<AgentRegistration> findAllByClientId(String clientId) {
        if (AgentRegistrations.blank(clientId)) {
            return List.of();
        }
        return AgentRegistrations.eachTenantsForClient(list(null, Integer.MAX_VALUE), clientId.trim());
    }

    /** The tenant's agents (every tenant's for {@code null}), latest seen first, at most {@code limit}. */
    List<AgentRegistration> list(String tenantId, int limit);

    /**
     * How many of the tenant's agents (every tenant's for {@code null}) are in each status: what a summary shows without
     * reading every agent. A status no agent is in is left out. A registry that does not override it reads every agent
     * it holds.
     */
    default Map<AgentStatus, Long> countByStatus(String tenantId) {
        Map<AgentStatus, Long> counts = new EnumMap<>(AgentStatus.class);
        for (AgentRegistration agent : list(tenantId, Integer.MAX_VALUE)) {
            if (agent.status() != null) {
                counts.merge(agent.status(), 1L, Long::sum);
            }
        }
        return counts;
    }

    /**
     * What decides who the registry names as an agent in service, which {@link #findByClientId} answers one client at a
     * time: every approved registration, whatever its status, and every registration that names the client of an approved
     * one or the identifier of one as its client (it would be chosen for that client instead of the approved one). With
     * these the answer of {@link #findByClientId} for any client can be worked out without the registry. A registry that
     * does not override it reads every agent it holds.
     *
     * @throws IllegalStateException when there are more than {@code limit} of them
     */
    default List<AgentApproval> approvals(int limit) {
        return AgentRegistrations.approvals(list(null, Integer.MAX_VALUE), limit);
    }

    /**
     * Tells the listener, on the thread that made the change, what the approval of an agent is after this registry
     * applied a change of it in this JVM (a registration, a deregistration, a suspension, a resumption, a removal); a
     * removal is told as {@link AgentApproval#removed}. A sighting is not a change of approval and is not told. Changes
     * another JVM makes to a shared store are not told. A registry that does not tell leaves its readers to read it again.
     */
    default void onApprovalChange(Consumer<AgentApproval> listener) {
    }

    /** Records a request of the agent: the first one registers it as observed, later ones move its last seen time. */
    AgentRegistration observe(AgentSighting sighting);

    /** The identity provider registered or updated the agent; a deregistered agent becomes active again. */
    AgentRegistration register(AgentRegistrationRequest request);

    /** The identity provider removed the agent. Empty when the registry does not know it. */
    Optional<AgentRegistration> deregister(String tenantId, String agentId, String reason);

    /** The person accountable for the agent changed. Empty when the registry does not know it. */
    Optional<AgentRegistration> transferSponsor(String tenantId, String agentId, String sponsorId);

    /**
     * Stops the agent (a BLOCK on its own requests, an operator, the kill switch): its own tokens and
     * the tokens issued to it for people are refused until it is resumed. Empty when the registry does not know it.
     */
    default Optional<AgentRegistration> suspend(String tenantId, String agentId, String reason) {
        throw new UnsupportedOperationException("Agent suspension is not supported by " + getClass().getSimpleName());
    }

    /** Ends the agent's suspension. Empty when the registry does not know it. */
    default Optional<AgentRegistration> resume(String tenantId, String agentId, String reason) {
        throw new UnsupportedOperationException("Agent suspension is not supported by " + getClass().getSimpleName());
    }

    /**
     * Removes the agent and its history for good (a mistaken registration, the deletion of personal
     * data); a deregistration keeps both. Empty when the registry does not know it.
     */
    default Optional<AgentRegistration> remove(String tenantId, String agentId) {
        throw new UnsupportedOperationException("Agent removal is not supported by " + getClass().getSimpleName());
    }

    /**
     * Suspends every active agent matching {@code tenantId} (all tenants when {@code null}) and {@code agentType}
     * (all types when blank) without an artificial row limit. Implementations backed by a database should perform a
     * bulk update rather than issuing one round trip per agent.
     */
    default List<AgentRegistration> suspendMatching(String tenantId, String agentType, String reason) {
        String type = agentType != null && !agentType.isBlank() ? agentType.trim() : null;
        List<AgentRegistration> suspended = new ArrayList<>();
        for (AgentRegistration agent : list(tenantId, Integer.MAX_VALUE)) {
            if (agent.status() != AgentStatus.ACTIVE) {
                continue;
            }
            if (type != null && !type.equals(agent.agentType())) {
                continue;
            }
            suspend(agent.tenantId(), agent.agentId(), reason).ifPresent(suspended::add);
        }
        return suspended;
    }

    /**
     * Resumes every suspended agent matching {@code tenantId}, {@code agentType}, and whose {@code statusReason} starts
     * with {@code reasonPrefix}.
     */
    default List<AgentRegistration> resumeMatching(String tenantId, String agentType, String reasonPrefix,
                                                   String newReason) {
        String type = agentType != null && !agentType.isBlank() ? agentType.trim() : null;
        List<AgentRegistration> resumed = new ArrayList<>();
        for (AgentRegistration agent : list(tenantId, Integer.MAX_VALUE)) {
            if (agent.status() != AgentStatus.SUSPENDED) {
                continue;
            }
            if (type != null && !type.equals(agent.agentType())) {
                continue;
            }
            if (reasonPrefix != null && (agent.statusReason() == null || !agent.statusReason().startsWith(reasonPrefix))) {
                continue;
            }
            resume(agent.tenantId(), agent.agentId(), newReason).ifPresent(resumed::add);
        }
        return resumed;
    }
}
