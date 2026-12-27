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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import io.contexa.contexacommon.security.authority.AuthorityResolver;
import io.contexa.contexacommon.repository.RolePermissionRepository;
import io.contexa.contexacommon.repository.GroupRolePermissionRepository;
import io.contexa.contexacommon.repository.UserRolePermissionRepository;
import io.contexa.contexacommon.entity.*;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationReport;
import io.contexa.contexaiam.security.xacml.pap.dto.SimulationTestCase;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;

import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicySimulatorTest {

    @Mock private UserRepository userRepository;
    @Mock private PolicyRepository policyRepository;
    @Mock private RoleHierarchy roleHierarchy;

    private PolicySimulator simulator;
    private PolicyCombiningProperties combiningProperties;

    @BeforeEach
    void setUp() {
        combiningProperties = new PolicyCombiningProperties();
        simulator = new PolicySimulator(userRepository, policyRepository,
                new AuthorityResolver(mock(UserRolePermissionRepository.class), mock(GroupRolePermissionRepository.class),
                        mock(RolePermissionRepository.class), roleHierarchy),
                new PolicyDecisionEvaluator(roleHierarchy, new PolicyCombiningEvaluator(), combiningProperties));
        when(roleHierarchy.getReachableGrantedAuthorities(anyCollection()))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    private Policy buildPolicy(Long id, String name, Policy.Effect effect,
                                String path, String condition) {
        Policy policy = Policy.builder().id(id).name(name).effect(effect).priority(100).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.APPROVED).build();
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("URL").targetIdentifier(path).build();
        policy.getTargets().add(target);
        if (condition != null) {
            PolicyRule rule = PolicyRule.builder().policy(policy).build();
            PolicyCondition cond = PolicyCondition.builder().rule(rule).expression(condition).build();
            rule.setConditions(Set.of(cond));
            policy.getRules().add(rule);
        }
        return policy;
    }

    private Users buildUser(Long id, String username, String roleName) {
        Users user = mock(Users.class);
        when(user.getId()).thenReturn(id);
        when(user.getUsername()).thenReturn(username);

        Role role = mock(Role.class);
        when(role.getId()).thenReturn(id);
        when(role.getRoleName()).thenReturn(roleName);
        when(role.isEnabled()).thenReturn(true);
        when(role.getRolePermissions()).thenReturn(Collections.emptySet());

        GroupRole groupRole = mock(GroupRole.class);
        when(groupRole.getRole()).thenReturn(role);
        Group group = mock(Group.class);
        when(group.isEnabled()).thenReturn(true);
        when(group.getGroupRoles()).thenReturn(Set.of(groupRole));
        UserGroup userGroup = mock(UserGroup.class);
        when(userGroup.getGroup()).thenReturn(group);

        when(user.getUserGroups()).thenReturn(Set.of(userGroup));
        when(user.getUserRoles()).thenReturn(Collections.emptySet());
        return user;
    }

    // ── 1. Basic simulation ─────────────────────────────────────

    @Nested
    @DisplayName("Basic simulation")
    class BasicSimulation {

        @Test
        @DisplayName("Only the current policies are evaluated without a candidate policy")
        void simulateCurrentPoliciesOnly() {
            Policy existing = buildPolicy(1L, "allow-users", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(null,
                    List.of(new SimulationTestCase(1L, "/api/users", "GET")));

            assertThat(report.results()).hasSize(1);
            assertThat(report.results().get(0).currentResult().decision()).isEqualTo("ALLOW");
            assertThat(report.results().get(0).changed()).isFalse();
            assertThat(report.summary().unchanged()).isEqualTo(1);
        }

        @Test
        @DisplayName("Adding a candidate DENY policy detects the ALLOW -> DENY change")
        void candidateDenyChangesAllowToDeny() {
            Policy existing = buildPolicy(1L, "allow-users", Policy.Effect.ALLOW,
                    "/api/data", "hasAuthority('ROLE_USER')");
            Policy candidate = buildPolicy(null, "deny-data", Policy.Effect.DENY,
                    "/api/data", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(candidate,
                    List.of(new SimulationTestCase(1L, "/api/data", "GET")));

            assertThat(report.results()).hasSize(1);
            assertThat(report.results().get(0).changed()).isTrue();
            assertThat(report.results().get(0).changeType()).isEqualTo("ALLOW_TO_DENY");
            assertThat(report.summary().allowToDeny()).isEqualTo(1);
        }

        @Test
        @DisplayName("No-matching default DENY followed by a candidate ALLOW policy is DENY -> ALLOW")
        void candidateAllowGrantsAccess() {
            combiningProperties.setNoMatchingUrlPolicyDecision(NoPolicyDecision.DENY);
            Policy candidate = buildPolicy(null, "allow-new", Policy.Effect.ALLOW,
                    "/api/new", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(candidate,
                    List.of(new SimulationTestCase(1L, "/api/new", "GET")));

            assertThat(report.results().get(0).changed()).isTrue();
            assertThat(report.results().get(0).changeType()).isEqualTo("DENY_TO_ALLOW");
            assertThat(report.summary().denyToAllow()).isEqualTo(1);
            assertThat(report.results().get(0).currentResult().noPolicyDecisionApplied()).isTrue();
            assertThat(report.results().get(0).currentResult().noPolicyDecision()).isEqualTo("DENY");
        }

        @Test
        @DisplayName("By default a URL no policy names is ALLOW for the simulated user, who is signed in")
        void theDefaultGrantsTheSignedInSimulatedUser() {
            Users user = buildUser(1L, "testuser", "ROLE_USER");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(null,
                    List.of(new SimulationTestCase(1L, "/api/unnamed", "GET")));

            assertThat(report.results().get(0).currentResult().decision()).isEqualTo("ALLOW");
            assertThat(report.results().get(0).currentResult().noPolicyDecisionApplied()).isTrue();
            assertThat(report.results().get(0).currentResult().noPolicyDecision()).isEqualTo("AUTHENTICATED");
        }
    }

    // ── 2. Several test cases ───────────────────────────────────

    @Nested
    @DisplayName("Several test cases")
    class MultipleTestCases {

        @Test
        @DisplayName("Each user and path combination gets its own simulation result")
        void multipleTestCases() {
            Policy existing = buildPolicy(1L, "allow-users", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority('ROLE_USER')");
            Policy candidate = buildPolicy(null, "deny-admin", Policy.Effect.DENY,
                    "/api/admin", "hasAuthority('ROLE_ADMIN')");
            Users user = buildUser(1L, "user", "ROLE_USER");
            Users admin = buildUser(2L, "admin", "ROLE_ADMIN");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(2L)).thenReturn(Optional.of(admin));

            SimulationReport report = simulator.simulate(candidate, List.of(
                    new SimulationTestCase(1L, "/api/users", "GET"),
                    new SimulationTestCase(2L, "/api/admin", "POST")));

            assertThat(report.results()).hasSize(2);
        }
    }

    // ── 3. Unknown users ────────────────────────────────────────

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("An unknown user ID is left out of the results")
        void nonExistentUserSkipped() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findByIdWithGroupsRolesAndPermissions(999L)).thenReturn(Optional.empty());

            SimulationReport report = simulator.simulate(null,
                    List.of(new SimulationTestCase(999L, "/api/test", "GET")));

            assertThat(report.results()).isEmpty();
        }

        @Test
        @DisplayName("An empty test case list gives an empty result")
        void emptyTestCases() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());

            SimulationReport report = simulator.simulate(null, List.of());

            assertThat(report.results()).isEmpty();
            assertThat(report.summary().unchanged()).isEqualTo(0);
        }

        @Test
        @DisplayName("The result holds the user's authorities")
        void resultIncludesUserAuthorities() {
            Policy existing = buildPolicy(1L, "allow", Policy.Effect.ALLOW,
                    "/api/test", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(null,
                    List.of(new SimulationTestCase(1L, "/api/test", "GET")));

            assertThat(report.results().get(0).currentResult().userAuthorities())
                    .contains("ROLE_USER");
        }

        @Test
        @DisplayName("The result holds the matched policy name and expression")
        void resultIncludesPolicyDetails() {
            Policy existing = buildPolicy(1L, "my-policy", Policy.Effect.ALLOW,
                    "/api/test", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findByIdWithGroupsRolesAndPermissions(1L)).thenReturn(Optional.of(user));

            SimulationReport report = simulator.simulate(null,
                    List.of(new SimulationTestCase(1L, "/api/test", "GET")));

            assertThat(report.results().get(0).currentResult().matchedPolicyName())
                    .isEqualTo("my-policy");
            assertThat(report.results().get(0).currentResult().matchedExpression())
                    .contains("hasAuthority('ROLE_USER')");
        }
    }
}
