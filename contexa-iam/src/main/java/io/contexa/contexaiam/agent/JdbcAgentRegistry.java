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
package io.contexa.contexaiam.agent;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexacore.autonomous.agent.AgentApproval;
import io.contexa.contexacore.autonomous.agent.AgentApprovalListeners;
import io.contexa.contexacore.autonomous.agent.AgentRegistration;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationRequest;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationSource;
import io.contexa.contexacore.autonomous.agent.AgentRegistrations;
import io.contexa.contexacore.autonomous.agent.AgentRegistry;
import io.contexa.contexacore.autonomous.agent.AgentSighting;
import io.contexa.contexacore.autonomous.agent.AgentStatus;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.RowMapper;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * The agent registry kept in the {@code ctxa_agent_registration} table. A request's sighting is one atomic upsert,
 * so concurrent requests of an agent never move its last seen time back; the rarer life cycle changes apply the shared
 * rules of {@link AgentRegistrations}. Lookups are cached briefly, since every agent request reads its sponsor.
 */
public class JdbcAgentRegistry implements AgentRegistry {

    private static final String COLUMNS = "tenant_key, agent_id, display_name, agent_type, client_id, sponsor_id, "
            + "status, allowlisted, source, last_subject_kind, first_seen_at, last_seen_at, registered_at, "
            + "deregistered_at, status_reason";

    private static final String OBSERVE_SQL = """
            insert into ctxa_agent_registration (tenant_key, agent_id, client_id, status, allowlisted, source,
                                            last_subject_kind, first_seen_at, last_seen_at, updated_at)
            values (?, ?, ?, 'ACTIVE', false, 'OBSERVED', ?, ?, ?, ?)
            on conflict (tenant_key, agent_id) do update set
                client_id = coalesce(ctxa_agent_registration.client_id, excluded.client_id),
                last_subject_kind = case
                    when ctxa_agent_registration.last_seen_at is null
                         or excluded.last_seen_at >= ctxa_agent_registration.last_seen_at
                    then coalesce(excluded.last_subject_kind, ctxa_agent_registration.last_subject_kind)
                    else ctxa_agent_registration.last_subject_kind end,
                first_seen_at = case
                    when ctxa_agent_registration.first_seen_at is null
                         or excluded.first_seen_at < ctxa_agent_registration.first_seen_at
                    then excluded.first_seen_at
                    else ctxa_agent_registration.first_seen_at end,
                last_seen_at = greatest(coalesce(ctxa_agent_registration.last_seen_at, excluded.last_seen_at),
                                        excluded.last_seen_at),
                updated_at = excluded.updated_at
            """;

    private static final String SAVE_SQL = """
            insert into ctxa_agent_registration (tenant_key, agent_id, display_name, agent_type, client_id, sponsor_id,
                                            status, allowlisted, source, last_subject_kind, first_seen_at,
                                            last_seen_at, registered_at, deregistered_at, status_reason, updated_at)
            values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            on conflict (tenant_key, agent_id) do update set
                display_name = excluded.display_name,
                agent_type = excluded.agent_type,
                client_id = excluded.client_id,
                sponsor_id = excluded.sponsor_id,
                status = excluded.status,
                allowlisted = excluded.allowlisted,
                source = excluded.source,
                registered_at = excluded.registered_at,
                deregistered_at = excluded.deregistered_at,
                status_reason = excluded.status_reason,
                updated_at = excluded.updated_at
            """;

    /**
     * What decides which clients are approved agents in service ({@link AgentRegistry#approvals}): the approved
     * registrations, and those that name as their client the client or the identifier of an approved one of the same
     * tenant. Each part joins on equality, so the table is read once however many registrations were only observed.
     */
    private static final String APPROVALS_SQL = """
            select tenant_key, agent_id, client_id, status, allowlisted from (
                select tenant_key, agent_id, client_id, status, allowlisted
                  from ctxa_agent_registration where allowlisted
                union
                select r.tenant_key, r.agent_id, r.client_id, r.status, r.allowlisted
                  from ctxa_agent_registration r
                  join ctxa_agent_registration a on a.allowlisted and a.tenant_key = r.tenant_key
                                                and r.client_id = a.client_id
                union
                select r.tenant_key, r.agent_id, r.client_id, r.status, r.allowlisted
                  from ctxa_agent_registration r
                  join ctxa_agent_registration a on a.allowlisted and a.tenant_key = r.tenant_key
                                                and r.client_id = a.agent_id
            ) approvals limit ?
            """;

    private static final Duration LOOKUP_CACHE_TTL = Duration.ofSeconds(30);

    private final JdbcOperations jdbc;
    private final Clock clock;
    private final AgentApprovalListeners approvalListeners = new AgentApprovalListeners();
    private volatile Runnable approvalsChanged = () -> { };
    private final Cache<String, Optional<AgentRegistration>> lookups = ContexaCaffeine.newBuilder()
            .expireAfterWrite(LOOKUP_CACHE_TTL)
            .maximumSize(10_000)
            .build();
    /** Client lookups admit tokens, so every life cycle change clears them; a sighting changes no approval. */
    private final Cache<String, Optional<AgentRegistration>> clientLookups = ContexaCaffeine.newBuilder()
            .expireAfterWrite(LOOKUP_CACHE_TTL)
            .maximumSize(10_000)
            .build();
    /** The client's agent in every tenant, cleared with the client lookups. */
    private final Cache<String, List<AgentRegistration>> everyTenantClientLookups = ContexaCaffeine.newBuilder()
            .expireAfterWrite(LOOKUP_CACHE_TTL)
            .maximumSize(10_000)
            .build();

    public JdbcAgentRegistry(JdbcOperations jdbc) {
        this(jdbc, Clock.systemUTC());
    }

    public JdbcAgentRegistry(JdbcOperations jdbc, Clock clock) {
        if (jdbc == null) {
            throw new IllegalArgumentException("JDBC operations are required");
        }
        this.jdbc = jdbc;
        this.clock = clock != null ? clock : Clock.systemUTC();
    }

    @Override
    public Optional<AgentRegistration> find(String tenantId, String agentId) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        String key = cacheKey(tenantId, agentId);
        Optional<AgentRegistration> cached = lookups.getIfPresent(key);
        if (cached != null) {
            return cached;
        }
        // Perform JDBC outside Caffeine's synchronized compute bin to avoid JDK 21 virtual-thread carrier pinning.
        Optional<AgentRegistration> loaded = read(tenantId, agentId);
        lookups.put(key, loaded);
        return loaded;
    }

    @Override
    public Optional<AgentRegistration> findByClientId(String tenantId, String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return Optional.empty();
        }
        String client = clientId.trim();
        String key = cacheKey(tenantId, client);
        Optional<AgentRegistration> cached = clientLookups.getIfPresent(key);
        if (cached != null) {
            return cached;
        }
        List<AgentRegistration> rows = jdbc.query("select " + COLUMNS + " from ctxa_agent_registration "
                        + "where tenant_key = ? and (client_id = ? or agent_id = ?) "
                        + "order by case when client_id = ? then 0 else 1 end, agent_id limit 1",
                ROW_MAPPER, AgentRegistrations.tenantKey(tenantId), client, client, client);
        Optional<AgentRegistration> loaded = rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
        clientLookups.put(key, loaded);
        return loaded;
    }

    @Override
    public List<AgentRegistration> findAllByClientId(String clientId) {
        if (clientId == null || clientId.isBlank()) {
            return List.of();
        }
        String client = clientId.trim();
        List<AgentRegistration> cached = everyTenantClientLookups.getIfPresent(client);
        if (cached != null) {
            return cached;
        }
        List<AgentRegistration> loaded = AgentRegistrations.eachTenantsForClient(
                jdbc.query("select " + COLUMNS + " from ctxa_agent_registration where client_id = ? or agent_id = ?",
                        ROW_MAPPER, client, client), client);
        everyTenantClientLookups.put(client, loaded);
        return loaded;
    }

    @Override
    public List<AgentRegistration> list(String tenantId, int limit) {
        int rows = Math.max(0, limit);
        if (tenantId == null) {
            return jdbc.query("select " + COLUMNS + " from ctxa_agent_registration "
                    + "order by last_seen_at desc nulls last, agent_id limit ?", ROW_MAPPER, rows);
        }
        return jdbc.query("select " + COLUMNS + " from ctxa_agent_registration where tenant_key = ? "
                        + "order by last_seen_at desc nulls last, agent_id limit ?",
                ROW_MAPPER, AgentRegistrations.tenantKey(tenantId), rows);
    }

    /** One statement that counts by status, instead of reading every agent. */
    @Override
    public Map<AgentStatus, Long> countByStatus(String tenantId) {
        Map<AgentStatus, Long> counts = new EnumMap<>(AgentStatus.class);
        String sql = "select status, count(*) as agents from ctxa_agent_registration"
                + (tenantId == null ? "" : " where tenant_key = ?") + " group by status";
        Object[] arguments = tenantId == null ? new Object[0] : new Object[] {AgentRegistrations.tenantKey(tenantId)};
        jdbc.query(sql, (ResultSet rs) -> {
            AgentStatus status = statusOf(rs.getString("status"));
            if (status != null) {
                counts.merge(status, rs.getLong("agents"), Long::sum);
            }
        }, arguments);
        return counts;
    }

    private static AgentStatus statusOf(String name) {
        for (AgentStatus status : AgentStatus.values()) {
            if (status.name().equals(name)) {
                return status;
            }
        }
        return null;
    }

    @Override
    public List<AgentApproval> approvals(int limit) {
        int rows = Math.max(0, limit);
        List<AgentApproval> approvals = jdbc.query(APPROVALS_SQL, (rs, rowNum) -> {
            String tenantKey = rs.getString("tenant_key");
            return new AgentApproval(tenantKey == null || tenantKey.isEmpty() ? null : tenantKey,
                    rs.getString("agent_id"), rs.getString("client_id"), AgentStatus.valueOf(rs.getString("status")),
                    rs.getBoolean("allowlisted"));
        }, rows + 1);
        if (approvals.size() > rows) {
            throw new IllegalStateException("The registry holds more than " + rows
                    + " registrations that decide which clients are approved agents");
        }
        return approvals;
    }

    @Override
    public void onApprovalChange(Consumer<AgentApproval> listener) {
        approvalListeners.add(listener);
    }

    /** Registers a hook invoked once per committed lifecycle mutation so cluster peers can drop lookup caches. */
    public void onApprovalsChanged(Runnable hook) {
        this.approvalsChanged = hook != null ? hook : () -> { };
    }

    /** Drops all local lookup caches after a peer node announced a registry lifecycle change. */
    public void invalidateLookupCaches() {
        lookups.invalidateAll();
        clientLookups.invalidateAll();
        everyTenantClientLookups.invalidateAll();
    }

    @Override
    public AgentRegistration observe(AgentSighting sighting) {
        if (sighting == null || sighting.agentId() == null || sighting.agentId().isBlank()) {
            throw new IllegalArgumentException("An agent identifier is required");
        }
        String agentId = sighting.agentId().trim();
        Timestamp seenAt = Timestamp.from(sighting.seenAt() != null ? sighting.seenAt() : clock.instant());
        jdbc.update(OBSERVE_SQL, AgentRegistrations.tenantKey(sighting.tenantId()), agentId, text(sighting.clientId()),
                text(sighting.subjectKind()), seenAt, seenAt, Timestamp.from(clock.instant()));
        lookups.invalidate(cacheKey(sighting.tenantId(), agentId));
        if (sighting.clientId() != null && !sighting.clientId().isBlank()) {
            clientLookups.invalidateAll();
            everyTenantClientLookups.invalidateAll();
        }
        return read(sighting.tenantId(), agentId).orElseThrow();
    }

    @Override
    public AgentRegistration register(AgentRegistrationRequest request) {
        if (request == null || request.agentId() == null || request.agentId().isBlank()) {
            throw new IllegalArgumentException("An agent identifier is required");
        }
        AgentRegistration current = read(request.tenantId(), request.agentId().trim()).orElse(null);
        return save(AgentRegistrations.registered(current, request, clock.instant()));
    }

    @Override
    public Optional<AgentRegistration> deregister(String tenantId, String agentId, String reason) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        return read(tenantId, agentId.trim()).map(current -> save(AgentRegistrations.deregistered(current, reason, now)));
    }

    @Override
    public Optional<AgentRegistration> suspend(String tenantId, String agentId, String reason) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        return read(tenantId, agentId.trim()).map(current -> save(AgentRegistrations.suspended(current, reason)));
    }

    @Override
    public Optional<AgentRegistration> resume(String tenantId, String agentId, String reason) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        return read(tenantId, agentId.trim()).map(current -> save(AgentRegistrations.resumed(current, reason)));
    }

    @Override
    public List<AgentRegistration> suspendMatching(String tenantId, String agentType, String reason) {
        String type = text(agentType);
        StringBuilder where = new StringBuilder(" where status = 'ACTIVE'");
        List<Object> selectArgs = new ArrayList<>();
        if (tenantId != null) {
            where.append(" and tenant_key = ?");
            selectArgs.add(AgentRegistrations.tenantKey(tenantId));
        }
        if (type != null) {
            where.append(" and agent_type = ?");
            selectArgs.add(type);
        }
        List<AgentRegistration> targets = jdbc.query("select " + COLUMNS + " from ctxa_agent_registration" + where,
                ROW_MAPPER, selectArgs.toArray());
        if (targets.isEmpty()) {
            return List.of();
        }
        List<Object> updateArgs = new ArrayList<>(selectArgs.size() + 2);
        updateArgs.add(reason);
        updateArgs.add(Timestamp.from(clock.instant()));
        updateArgs.addAll(selectArgs);
        jdbc.update("update ctxa_agent_registration set status = 'SUSPENDED', status_reason = ?, updated_at = ?" + where,
                updateArgs.toArray());
        lookups.invalidateAll();
        clientLookups.invalidateAll();
        everyTenantClientLookups.invalidateAll();
        List<AgentRegistration> suspended = new ArrayList<>(targets.size());
        for (AgentRegistration target : targets) {
            AgentRegistration updated = AgentRegistrations.suspended(target, reason);
            suspended.add(updated);
            if (updated.allowlisted()) {
                approvalListeners.changed(AgentApproval.of(updated));
            }
        }
        approvalsChanged.run();
        return suspended;
    }

    @Override
    public List<AgentRegistration> resumeMatching(String tenantId, String agentType, String reasonPrefix,
                                                  String newReason) {
        String type = text(agentType);
        StringBuilder where = new StringBuilder(" where status = 'SUSPENDED'");
        List<Object> selectArgs = new ArrayList<>();
        if (tenantId != null) {
            where.append(" and tenant_key = ?");
            selectArgs.add(AgentRegistrations.tenantKey(tenantId));
        }
        if (type != null) {
            where.append(" and agent_type = ?");
            selectArgs.add(type);
        }
        if (reasonPrefix != null) {
            where.append(" and status_reason like ?");
            selectArgs.add(reasonPrefix + "%");
        }
        List<AgentRegistration> targets = jdbc.query("select " + COLUMNS + " from ctxa_agent_registration" + where,
                ROW_MAPPER, selectArgs.toArray());
        if (targets.isEmpty()) {
            return List.of();
        }
        List<Object> updateArgs = new ArrayList<>(selectArgs.size() + 2);
        updateArgs.add(newReason);
        updateArgs.add(Timestamp.from(clock.instant()));
        updateArgs.addAll(selectArgs);
        jdbc.update("update ctxa_agent_registration set status = 'ACTIVE', status_reason = ?, updated_at = ?" + where,
                updateArgs.toArray());
        lookups.invalidateAll();
        clientLookups.invalidateAll();
        everyTenantClientLookups.invalidateAll();
        List<AgentRegistration> resumed = new ArrayList<>(targets.size());
        for (AgentRegistration target : targets) {
            AgentRegistration updated = AgentRegistrations.resumed(target, newReason);
            resumed.add(updated);
            if (updated.allowlisted()) {
                approvalListeners.changed(AgentApproval.of(updated));
            }
        }
        approvalsChanged.run();
        return resumed;
    }

    @Override
    public Optional<AgentRegistration> transferSponsor(String tenantId, String agentId, String sponsorId) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        return read(tenantId, agentId.trim()).map(current -> save(AgentRegistrations.withSponsor(current, sponsorId)));
    }

    @Override
    public Optional<AgentRegistration> remove(String tenantId, String agentId) {
        if (agentId == null || agentId.isBlank()) {
            return Optional.empty();
        }
        Optional<AgentRegistration> current = read(tenantId, agentId.trim());
        current.ifPresent(registration -> {
            jdbc.update("delete from ctxa_agent_registration where tenant_key = ? and agent_id = ?",
                    AgentRegistrations.tenantKey(tenantId), agentId.trim());
            lookups.invalidate(cacheKey(tenantId, agentId.trim()));
            clientLookups.invalidateAll();
            everyTenantClientLookups.invalidateAll();
            approvalListeners.changed(AgentApproval.removed(registration.tenantId(), registration.agentId()));
            approvalsChanged.run();
        });
        return current;
    }

    private AgentRegistration save(AgentRegistration registration) {
        jdbc.update(SAVE_SQL,
                AgentRegistrations.tenantKey(registration.tenantId()),
                registration.agentId(),
                registration.displayName(),
                registration.agentType(),
                registration.clientId(),
                registration.sponsorId(),
                registration.status().name(),
                registration.allowlisted(),
                registration.source().name(),
                registration.lastSubjectKind(),
                timestamp(registration.firstSeenAt()),
                timestamp(registration.lastSeenAt()),
                timestamp(registration.registeredAt()),
                timestamp(registration.deregisteredAt()),
                registration.statusReason(),
                Timestamp.from(clock.instant()));
        lookups.invalidate(cacheKey(registration.tenantId(), registration.agentId()));
        clientLookups.invalidateAll();
        everyTenantClientLookups.invalidateAll();
        AgentRegistration saved = read(registration.tenantId(), registration.agentId()).orElseThrow();
        approvalListeners.changed(AgentApproval.of(saved));
        approvalsChanged.run();
        return saved;
    }

    private Optional<AgentRegistration> read(String tenantId, String agentId) {
        List<AgentRegistration> rows = jdbc.query("select " + COLUMNS + " from ctxa_agent_registration "
                + "where tenant_key = ? and agent_id = ?", ROW_MAPPER, AgentRegistrations.tenantKey(tenantId), agentId.trim());
        return rows.isEmpty() ? Optional.empty() : Optional.of(rows.get(0));
    }

    private static final RowMapper<AgentRegistration> ROW_MAPPER = JdbcAgentRegistry::mapRow;

    private static AgentRegistration mapRow(ResultSet rs, int rowNum) throws SQLException {
        String tenantKey = rs.getString("tenant_key");
        return new AgentRegistration(
                tenantKey == null || tenantKey.isEmpty() ? null : tenantKey,
                rs.getString("agent_id"),
                rs.getString("display_name"),
                rs.getString("agent_type"),
                rs.getString("client_id"),
                rs.getString("sponsor_id"),
                AgentStatus.valueOf(rs.getString("status")),
                rs.getBoolean("allowlisted"),
                AgentRegistrationSource.valueOf(rs.getString("source")),
                rs.getString("last_subject_kind"),
                instant(rs.getTimestamp("first_seen_at")),
                instant(rs.getTimestamp("last_seen_at")),
                instant(rs.getTimestamp("registered_at")),
                instant(rs.getTimestamp("deregistered_at")),
                rs.getString("status_reason"));
    }

    private static String cacheKey(String tenantId, String agentId) {
        return AgentRegistrations.tenantKey(tenantId) + "\u0000" + agentId.trim();
    }

    private static Timestamp timestamp(Instant instant) {
        return instant != null ? Timestamp.from(instant) : null;
    }

    private static Instant instant(Timestamp timestamp) {
        return timestamp != null ? timestamp.toInstant() : null;
    }

    private static String text(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
