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

import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacommon.store.ApplicationNamespace;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.service.NewContextDecisionLimit;
import io.contexa.contexacore.autonomous.service.RedisNewContextDecisionLimitStore;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.testsupport.AdjustableClock;
import io.contexa.contexacore.testsupport.RedisTestTemplates;
import io.contexa.contexacore.testsupport.TestStores;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.data.redis.connection.RedisStandaloneConfiguration;
import org.springframework.data.redis.connection.lettuce.LettuceConnectionFactory;
import org.springframework.data.redis.core.RedisCallback;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

/**
 * Multi-node Redis contract tests for the four distributed agent and decision guards:
 * {@link NewContextDecisionLimit}, {@link AgentCallGuard}, {@link AgentAllowReuse}, and {@link AgentDecisionFlights}.
 */
class RedisAgentGuardsContractTest {

    private static LettuceConnectionFactory connectionFactory;
    private static StringRedisTemplate stringRedisTemplate;

    @BeforeAll
    static void startRedis() {
        TestStores.Redis server = TestStores.disposableRedis();
        RedisStandaloneConfiguration config = new RedisStandaloneConfiguration(server.host(), server.port());
        connectionFactory = new LettuceConnectionFactory(config);
        connectionFactory.afterPropertiesSet();
        stringRedisTemplate = RedisTestTemplates.newStringRedisTemplate(connectionFactory);
    }

    @AfterAll
    static void stopRedis() {
        if (connectionFactory != null) {
            connectionFactory.destroy();
        }
    }

    @BeforeEach
    void flushRedis() {
        stringRedisTemplate.execute((RedisCallback<Void>) connection -> {
            connection.serverCommands().flushDb();
            return null;
        });
    }

    @AfterEach
    void clearNamespace() {
        ApplicationNamespace.configure(null);
    }

    @Test
    @DisplayName("NewContextDecisionLimit shares its sliding window and 1-minute report cooldown across nodes")
    void newContextDecisionLimitIsSharedAcrossNodes() {
        AdjustableClock clock = new AdjustableClock();
        CentralAuditFacade auditA = mock(CentralAuditFacade.class);
        CentralAuditFacade auditB = mock(CentralAuditFacade.class);
        SecurityZeroTrustProperties.NewContextLimit settings = new SecurityZeroTrustProperties.NewContextLimit();
        settings.setDecisions(3);
        settings.setWindow(Duration.ofMinutes(1));

        NewContextDecisionLimit nodeA = new NewContextDecisionLimit(settings, auditA, clock,
                new RedisNewContextDecisionLimitStore(stringRedisTemplate));
        NewContextDecisionLimit nodeB = new NewContextDecisionLimit(settings, auditB, clock,
                new RedisNewContextDecisionLimitStore(stringRedisTemplate));

        assertThat(nodeA.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(nodeB.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(nodeA.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(nodeB.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isFalse();
        assertThat(nodeA.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isFalse();

        // Only the first node to hit the limit emits the 1-minute audit report cluster-wide.
        verify(auditB, times(1)).recordAsync(any());
        verify(auditA, times(0)).recordAsync(any());

        clock.advance(Duration.ofSeconds(61));
        assertThat(nodeB.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
    }

    @Test
    @DisplayName("AgentCallGuard shares per-delegation limits, per-agent limits, recentCalls, and denial alarms across nodes")
    void agentCallGuardIsSharedAcrossNodes() {
        AdjustableClock clock = new AdjustableClock();
        CentralAuditFacade auditA = mock(CentralAuditFacade.class);
        CentralAuditFacade auditB = mock(CentralAuditFacade.class);

        SecurityZeroTrustProperties.CallLimit limits = new SecurityZeroTrustProperties.CallLimit();
        limits.setPerDelegationPerMinute(2);
        limits.setPerAgentPerMinute(3);

        SecurityZeroTrustProperties.DenialAlarm alarm = new SecurityZeroTrustProperties.DenialAlarm();
        alarm.setMinRequests(4);
        alarm.setRate(0.5);
        alarm.setWindow(Duration.ofMinutes(5));

        AgentCallGuard nodeA = new AgentCallGuard(limits, alarm, null, null, auditA, clock,
                new RedisAgentCallGuardStore(stringRedisTemplate));
        AgentCallGuard nodeB = new AgentCallGuard(limits, alarm, null, null, auditB, clock,
                new RedisAgentCallGuardStore(stringRedisTemplate));

        ZeroTrustSubject alice = new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT, "agent-1", null);
        ZeroTrustSubject bob = new ZeroTrustSubject(null, "bob", SubjectKind.DELEGATED_AGENT, "agent-1", null);

        assertThat(nodeA.admit(alice, "client-1").admitted()).isTrue();
        assertThat(nodeB.admit(alice, "client-1").admitted()).isTrue();
        assertThat(nodeB.recentCalls(alice)).isEqualTo(2);

        AgentCallGuard.Admission refusedDelegation = nodeA.admit(alice, "client-1");
        assertThat(refusedDelegation.admitted()).isFalse();
        assertThat(refusedDelegation.scope()).isEqualTo("DELEGATION");
        assertThat(refusedDelegation.retryAfterSeconds()).isPositive();

        // Alice's rejected 3rd call (DELEGATION limit) does NOT burn the shared agent-1 bucket (B-05 DoS fix):
        // bob's 1st call succeeds (total 3 = alice 2 + bob 1), and bob's 2nd call hits the cluster-wide AGENT limit.
        assertThat(nodeB.admit(bob, "client-1").admitted()).isTrue();
        AgentCallGuard.Admission refusedAgent = nodeB.admit(bob, "client-1");
        assertThat(refusedAgent.admitted()).isFalse();
        assertThat(refusedAgent.scope()).isEqualTo("AGENT");

        // Denial alarm triggers across nodes after 4 combined outcomes with >= 50% refused (and cooldown suppresses repeat).
        nodeA.outcome(alice, true);
        nodeB.outcome(alice, true);
        nodeA.outcome(alice, false);
        nodeB.outcome(alice, true);
        nodeA.outcome(alice, true);

        ArgumentCaptor<AuditRecord> nodeBAudits = ArgumentCaptor.forClass(AuditRecord.class);
        verify(auditB, times(2)).recordSync(nodeBAudits.capture());
        assertThat(nodeBAudits.getAllValues())
                .extracting(AuditRecord::getEventCategory)
                .containsExactly(AuditEventCategory.AGENT_CALL_LIMIT_EXCEEDED, AuditEventCategory.AGENT_DENIAL_RATE_ALARM);
        // Cooldown prevented nodeA from firing a duplicate denial alarm.
        ArgumentCaptor<AuditRecord> nodeAAudits = ArgumentCaptor.forClass(AuditRecord.class);
        verify(auditA, times(1)).recordSync(nodeAAudits.capture());
        assertThat(nodeAAudits.getValue().getEventCategory()).isEqualTo(AuditEventCategory.AGENT_CALL_LIMIT_EXCEEDED);

        clock.advance(Duration.ofSeconds(61));
        assertThat(nodeA.recentCalls(alice)).isZero();
    }

    @Test
    @DisplayName("AgentAllowReuse shares sensitive and general anchors atomically across nodes")
    void agentAllowReuseIsSharedAcrossNodes() {
        AgentAllowReuse nodeA = new AgentAllowReuse(4, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));
        AgentAllowReuse nodeB = new AgentAllowReuse(4, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));

        String subject = "alice:agent-7";
        nodeA.decided(subject, "ctx-1", ActionFamily.READ, "CUS-1", true);

        // Node B reads node A's sensitive anchor: same sensitive resource allowed, second sensitive resource denied.
        assertThat(nodeB.answers(subject, "ctx-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(nodeB.answers(subject, "ctx-1", ActionFamily.READ, "CUS-2", true)).isFalse();
        // General resources answered by sensitive anchor within general distinct limit (3) and shared request limit (4).
        assertThat(nodeA.answers(subject, "ctx-1", ActionFamily.READ, "DOC-1", false)).isTrue();
        assertThat(nodeB.answers(subject, "ctx-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        // 4 requests consumed (1 initial + 3 answered): 5th counted request is refused on either node.
        assertThat(nodeA.answers(subject, "ctx-1", ActionFamily.READ, "CUS-1", true)).isFalse();
        // Joined request does not count against request limit while still enforcing distinct resource limits.
        assertThat(nodeB.answersJoined(subject, "ctx-1", ActionFamily.READ, "CUS-1", true)).isTrue();
        assertThat(nodeB.answersJoined(subject, "ctx-1", ActionFamily.READ, "CUS-2", true)).isFalse();

        // General anchor recorded on node B never answers a sensitive request on node A,
        // allows up to maxDistinctResources (3) general resources (DOC-1, DOC-2, DOC-3), and forces re-analysis on the 4th (DOC-4).
        String other = "bob:agent-7";
        nodeB.decided(other, "ctx-1", ActionFamily.READ, "DOC-1", false);
        assertThat(nodeA.answers(other, "ctx-1", ActionFamily.READ, "CUS-1", true)).isFalse();
        assertThat(nodeA.answers(other, "ctx-1", ActionFamily.READ, "DOC-2", false)).isTrue();
        assertThat(nodeB.answers(other, "ctx-1", ActionFamily.READ, "DOC-3", false)).isTrue();
        assertThat(nodeA.answers(other, "ctx-1", ActionFamily.READ, "DOC-4", false)).isFalse();
    }

    @Test
    @DisplayName("AgentDecisionFlights deduplicates concurrent requests across two nodes and shares concurrency/pass budgets")
    void agentDecisionFlightsCoordinatesAcrossNodes() throws Exception {
        AgentAllowReuse reuseA = new AgentAllowReuse(10, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));
        AgentAllowReuse reuseB = new AgentAllowReuse(10, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));

        AgentDecisionFlights.Settings settings = new AgentDecisionFlights.Settings(
                true, 1, 0, Duration.ofSeconds(5), 3, Set.of(ActionFamily.READ));
        AgentDecisionFlights nodeA = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));
        AgentDecisionFlights nodeB = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));

        AtomicReference<ZeroTrustAction> restriction = new AtomicReference<>();
        AgentDecisionFlights.Ground groundA = sharedGround(reuseA, restriction);
        AgentDecisionFlights.Ground groundB = sharedGround(reuseB, restriction);

        AgentDecisionFlights.Request req = new AgentDecisionFlights.Request(
                "alice:agent-7", "ctx-1", ActionFamily.READ, "/api/customers/1", true, false, false);
        AgentDecisionFlights.Request differentSensitive = new AgentDecisionFlights.Request(
                "alice:agent-7", "ctx-1", ActionFamily.READ, "/api/customers/2", true, false, false);
        AgentDecisionFlights.Request passCandidate = new AgentDecisionFlights.Request(
                "alice:agent-7", "ctx-1", ActionFamily.READ, "/api/docs/1", false, true, false);

        CountDownLatch leaderStarted = new CountDownLatch(1);
        CountDownLatch releaseLeader = new CountDownLatch(1);
        AtomicInteger analyses = new AtomicInteger();

        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            Future<AgentDecisionFlights.Result<ZeroTrustAction>> leaderFuture = pool.submit(() ->
                    nodeA.execute(req, groundA, () -> {
                        analyses.incrementAndGet();
                        leaderStarted.countDown();
                        assertThat(releaseLeader.await(5, TimeUnit.SECONDS)).isTrue();
                        reuseA.decided(req.subjectKey(), req.contextHash(), req.operation(), req.resource(), true);
                        return ZeroTrustAction.ALLOW;
                    }));

            assertThat(leaderStarted.await(5, TimeUnit.SECONDS)).isTrue();

            // While node A runs a sensitive analysis:
            // 1) Node B cannot pre-pass non-sensitive requests.
            assertThat(nodeB.tryPass(passCandidate, groundB)).isEqualTo(AgentDecisionFlights.Pass.NONE);
            // 2) A distinct flight key on node B hits maxInFlight=1 with queueCapacity=0 -> BUSY immediately.
            AgentDecisionFlights.Result<ZeroTrustAction> busyResult = nodeB.execute(differentSensitive, groundB, () -> {
                analyses.incrementAndGet();
                return ZeroTrustAction.ALLOW;
            });
            assertThat(busyResult.kind()).isEqualTo(AgentDecisionFlights.Kind.BUSY);

            // 3) Same flight key on node B joins node A's leader as a remote follower.
            Future<AgentDecisionFlights.Result<ZeroTrustAction>> followerFuture = pool.submit(() ->
                    nodeB.execute(req, groundB, () -> {
                        analyses.incrementAndGet();
                        return ZeroTrustAction.ALLOW;
                    }));

            Thread.sleep(60);
            releaseLeader.countDown();

            AgentDecisionFlights.Result<ZeroTrustAction> leaderResult = leaderFuture.get(5, TimeUnit.SECONDS);
            AgentDecisionFlights.Result<ZeroTrustAction> followerResult = followerFuture.get(5, TimeUnit.SECONDS);

            assertThat(leaderResult.kind()).isEqualTo(AgentDecisionFlights.Kind.LED);
            assertThat(followerResult.kind()).isEqualTo(AgentDecisionFlights.Kind.COVERED);
            assertThat(analyses.get()).isEqualTo(1);
            assertThat(nodeB.counters().followers()).isEqualTo(1);

            // After leader finishes, default pass budget (3) is shared across node A and node B, then reset by verdictSeen.
            assertThat(nodeA.tryPass(passCandidate, groundA)).isEqualTo(AgentDecisionFlights.Pass.LEAD);
            assertThat(nodeB.tryPass(passCandidate, groundB)).isEqualTo(AgentDecisionFlights.Pass.FOLLOW);
            assertThat(nodeA.tryPass(passCandidate, groundA)).isEqualTo(AgentDecisionFlights.Pass.FOLLOW);
            assertThat(nodeB.tryPass(passCandidate, groundB)).isEqualTo(AgentDecisionFlights.Pass.NONE);

            nodeB.verdictSeen(passCandidate.subjectKey());
            assertThat(nodeA.tryPass(passCandidate, groundA)).isEqualTo(AgentDecisionFlights.Pass.LEAD);
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("AgentDecisionFlights propagates remote leader failures to followers on another node")
    void agentDecisionFlightsPropagatesRemoteLeaderFailure() throws Exception {
        AgentDecisionFlights.Settings settings = new AgentDecisionFlights.Settings(
                true, 2, 5, Duration.ofSeconds(5), 0, Set.of());
        AgentDecisionFlights nodeA = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));
        AgentDecisionFlights nodeB = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));

        AgentDecisionFlights.Ground emptyGround = sharedGround(
                new AgentAllowReuse(10, 3, 1, null, new RedisAgentAllowReuseStore(stringRedisTemplate)),
                new AtomicReference<>());
        AgentDecisionFlights.Request req = new AgentDecisionFlights.Request(
                "alice:agent-9", "ctx-1", ActionFamily.READ, "/api/secret/1", true, false, false);

        CountDownLatch leaderStarted = new CountDownLatch(1);
        CountDownLatch failLeader = new CountDownLatch(1);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<?> leaderFuture = pool.submit(() -> {
                try {
                    nodeA.execute(req, emptyGround, () -> {
                        leaderStarted.countDown();
                        failLeader.await(5, TimeUnit.SECONDS);
                        throw new IllegalStateException("model-timeout");
                    });
                } catch (Exception expected) {
                    return expected;
                }
                return null;
            });

            assertThat(leaderStarted.await(5, TimeUnit.SECONDS)).isTrue();
            Future<AgentDecisionFlights.Result<ZeroTrustAction>> followerFuture = pool.submit(() ->
                    nodeB.execute(req, emptyGround, () -> ZeroTrustAction.ALLOW));

            Thread.sleep(60);
            failLeader.countDown();

            assertThat(leaderFuture.get(5, TimeUnit.SECONDS)).isInstanceOf(IllegalStateException.class);
            AgentDecisionFlights.Result<ZeroTrustAction> follower = followerFuture.get(5, TimeUnit.SECONDS);
            assertThat(follower.kind()).isEqualTo(AgentDecisionFlights.Kind.FAILED);
            assertThat(follower.failure()).hasMessageContaining("model-timeout");
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("Distributed guard keys honor ApplicationNamespace isolation")
    void distributedGuardsHonorApplicationNamespace() {
        RedisNewContextDecisionLimitStore limitStore = new RedisNewContextDecisionLimitStore(stringRedisTemplate);
        SecurityZeroTrustProperties.NewContextLimit settings = new SecurityZeroTrustProperties.NewContextLimit();
        settings.setDecisions(1);
        settings.setWindow(Duration.ofMinutes(1));
        NewContextDecisionLimit limit = new NewContextDecisionLimit(settings, null, null, limitStore);

        ApplicationNamespace.configure("service-a");
        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isFalse();

        ApplicationNamespace.configure("service-b");
        assertThat(limit.take("alice", NewContextDecisionLimit.Kind.CHANGED_CONTEXT)).isTrue();
    }

    @Test
    @DisplayName("Q-A5: exportSensitive=true promotes GENERAL resource to sensitive 1-resource cap and forces AgentDecisionFlights re-analysis on second distinct resource")
    void exportSensitiveTrueEnforcesOneResourceCapAndFlightsReentryOnSecondResource() throws Exception {
        AgentAllowReuse reuseNodeA = new AgentAllowReuse(10, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));
        AgentAllowReuse reuseNodeB = new AgentAllowReuse(10, 3, 1, null,
                new RedisAgentAllowReuseStore(stringRedisTemplate));
        AgentDecisionFlights.Settings settings = new AgentDecisionFlights.Settings(
                true, 2, 4, Duration.ofSeconds(5), 3, Set.of(ActionFamily.READ));
        AgentDecisionFlights flightsNodeA = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));
        AgentDecisionFlights flightsNodeB = new AgentDecisionFlights(settings,
                new RedisAgentDecisionFlightsStore(stringRedisTemplate));

        // Payload matching QualProtectableController.exportSensitiveOnly: sensitivity=GENERAL + exportSensitive=true
        Map<String, Object> exportSensitivePayload = Map.of(
                "resourceSensitivity", "GENERAL",
                "exportSensitive", true,
                "protectableActionFamily", "EXPORT");
        boolean promotedSensitive = AgentAllowReuse.sensitive(exportSensitivePayload);
        assertThat(promotedSensitive).isTrue();

        AtomicReference<ZeroTrustAction> restriction = new AtomicReference<>();
        AgentDecisionFlights.Ground groundA = sharedGround(reuseNodeA, restriction);
        AgentDecisionFlights.Ground groundB = sharedGround(reuseNodeB, restriction);
        AtomicInteger analyses = new AtomicInteger();

        AgentDecisionFlights.Request d1 = new AgentDecisionFlights.Request(
                "s2020010::agent::svc_agt_exp01", "ctx-qa5", ActionFamily.EXPORT,
                "/plm/drawing/qual-export-only?docId=DOC-1", promotedSensitive, false, false);
        AgentDecisionFlights.Request d2 = new AgentDecisionFlights.Request(
                "s2020010::agent::svc_agt_exp01", "ctx-qa5", ActionFamily.EXPORT,
                "/plm/drawing/qual-export-only?docId=DOC-2", promotedSensitive, false, false);

        // 1) First resource d1 enters AgentDecisionFlights and receives genuine ALLOW
        AgentDecisionFlights.Result<ZeroTrustAction> r1 = flightsNodeA.execute(d1, groundA, () -> {
            analyses.incrementAndGet();
            groundA.allowed(d1);
            return ZeroTrustAction.ALLOW;
        });
        assertThat(r1.kind()).isEqualTo(AgentDecisionFlights.Kind.LED);
        assertThat(r1.value()).isEqualTo(ZeroTrustAction.ALLOW);
        assertThat(analyses.get()).isEqualTo(1);

        // 2) Repeat SAME resource d1 on another node -> covered by 1-resource AgentAllowReuse (no LLM call!)
        assertThat(groundB.covered(d1)).isTrue();
        assertThat(analyses.get()).isEqualTo(1);

        // 3) Distinct resource d2 (doc1 != doc2) -> NOT covered under 1-resource cap; forces genuine flights re-entry!
        assertThat(groundB.covered(d2)).isFalse();
        AgentDecisionFlights.Result<ZeroTrustAction> r2 = flightsNodeB.execute(d2, groundB, () -> {
            analyses.incrementAndGet();
            return ZeroTrustAction.ALLOW;
        });
        assertThat(r2.kind()).isEqualTo(AgentDecisionFlights.Kind.LED);
        assertThat(analyses.get()).isEqualTo(2);

        // Control: identical GENERAL resource with exportSensitive=false allows 3 distinct resources before miss
        Map<String, Object> generalPayload = Map.of(
                "resourceSensitivity", "GENERAL",
                "exportSensitive", false);
        assertThat(AgentAllowReuse.sensitive(generalPayload)).isFalse();
        reuseNodeA.decided("s2020010::agent::svc_agt_gen", "ctx-gen", ActionFamily.READ, "/api/gen/1", false);
        assertThat(reuseNodeB.answers("s2020010::agent::svc_agt_gen", "ctx-gen", ActionFamily.READ, "/api/gen/2", false)).isTrue();
        assertThat(reuseNodeB.answers("s2020010::agent::svc_agt_gen", "ctx-gen", ActionFamily.READ, "/api/gen/3", false)).isTrue();
        assertThat(reuseNodeB.answers("s2020010::agent::svc_agt_gen", "ctx-gen", ActionFamily.READ, "/api/gen/4", false)).isFalse();
    }

    private static AgentDecisionFlights.Ground sharedGround(AgentAllowReuse reuse,
                                                            AtomicReference<ZeroTrustAction> restriction) {
        return new AgentDecisionFlights.Ground() {
            @Override
            public ZeroTrustAction restriction(AgentDecisionFlights.Request request) {
                return restriction.get();
            }

            @Override
            public boolean covered(AgentDecisionFlights.Request request) {
                return !request.sync() && reuse.answers(request.subjectKey(), request.contextHash(),
                        request.operation(), request.resource(), request.sensitive());
            }

            @Override
            public boolean coveredJoined(AgentDecisionFlights.Request request) {
                return !request.sync() && reuse.answersJoined(request.subjectKey(), request.contextHash(),
                        request.operation(), request.resource(), request.sensitive());
            }

            @Override
            public boolean decisionLanded(AgentDecisionFlights.Request request) {
                return restriction.get() != null;
            }

            @Override
            public void allowed(AgentDecisionFlights.Request leader) {
                reuse.decided(leader.subjectKey(), leader.contextHash(), leader.operation(), leader.resource(),
                        leader.sensitive());
            }
        };
    }
}
