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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties.NoPolicyDecision;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexacommon.entity.*;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.authority.AuthorityResolver;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyImpactReport;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyImpactAnalyzerTest {

    @Mock private UserRepository userRepository;
    @Mock private PolicyRepository policyRepository;
    @Mock private RoleHierarchy roleHierarchy;
    @Mock private AuthorityResolver authorityResolver;

    private PolicyCombiningProperties settings;
    private PolicyImpactAnalyzer analyzer;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        settings = new PolicyCombiningProperties();
        analyzer = new PolicyImpactAnalyzer(userRepository, policyRepository, authorityResolver,
                new PolicyDecisionEvaluator(roleHierarchy, new PolicyCombiningEvaluator(), settings));
        // RoleHierarchy returns input as-is by default (no hierarchy expansion)
        when(roleHierarchy.getReachableGrantedAuthorities(anyCollection()))
                .thenAnswer(inv -> inv.getArgument(0));
        // AuthorityResolver delegates to buildUser's role setup
        when(authorityResolver.resolveAuthorities(any(Users.class))).thenAnswer(inv -> {
            Users u = inv.getArgument(0);
            Set<GrantedAuthority> auths = new HashSet<>();
            if (u.getUserGroups() != null) {
                u.getUserGroups().forEach(ug -> {
                    if (ug.getGroup() != null && ug.getGroup().getGroupRoles() != null) {
                        ug.getGroup().getGroupRoles().forEach(gr -> {
                            if (gr.getRole() != null && gr.getRole().isEnabled()) {
                                auths.add(new RoleAuthority(gr.getRole()));
                                if (gr.getRole().getRolePermissions() != null) {
                                    gr.getRole().getRolePermissions().forEach(rp -> {
                                        if (rp.getPermission() != null) auths.add(new PermissionAuthority(rp.getPermission()));
                                    });
                                }
                            }
                        });
                    }
                });
            }
            if (u.getUserRoles() != null) {
                u.getUserRoles().forEach(ur -> {
                    if (ur.getRole() != null && ur.getRole().isEnabled()) {
                        auths.add(new RoleAuthority(ur.getRole()));
                    }
                });
            }
            return auths;
        });
    }

    private Policy buildPolicy(Long id, String name, Policy.Effect effect,
                                String targetPath, String httpMethod, String condition) {
        Policy policy = Policy.builder().id(id).name(name).effect(effect).priority(100).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.APPROVED).build();
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("URL").targetIdentifier(targetPath).httpMethod(httpMethod).build();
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
        when(group.getName()).thenReturn("TestGroup");
        when(group.getGroupRoles()).thenReturn(Set.of(groupRole));

        UserGroup userGroup = mock(UserGroup.class);
        when(userGroup.getGroup()).thenReturn(group);

        when(user.getUserGroups()).thenReturn(Set.of(userGroup));
        when(user.getUserRoles()).thenReturn(Collections.emptySet());

        return user;
    }

    // ── 1. Basic impact analysis ────────────────────────────────

    @Nested
    @DisplayName("Basic impact analysis")
    class BasicImpact {

        @Test
        @DisplayName("A policy without targets has no impact")
        void noTargetsNoImpact() {
            Policy candidate = Policy.builder().name("empty").effect(Policy.Effect.ALLOW).priority(100).build();
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(0);
            assertThat(report.affectedUsers()).isEmpty();
            assertThat(report.affectedResources()).isEmpty();
        }

        @Test
        @DisplayName("a policy of any method is compared with a method no other policy decides, which HEAD is not beside GET")
        void aMethodNoPolicyDecidesIsCompared() {
            List<Policy> stored = new ArrayList<>();
            for (String method : List.of("GET", "POST", "PUT", "PATCH", "DELETE")) {
                Policy allow = buildPolicy(10L + stored.size(), "allow-" + method, Policy.Effect.ALLOW,
                        "/api/users", method, "permitAll");
                allow.setPriority(10);
                stored.add(allow);
            }
            Policy candidate = buildPolicy(null, "deny-the-rest", Policy.Effect.DENY, "/api/users", "ANY", "permitAll");
            Users user = buildUser(1L, "testuser", "ROLE_USER");
            when(policyRepository.findAllWithDetails()).thenReturn(stored);
            when(userRepository.findAll()).thenReturn(List.of(user));

            assertThat(analyzer.analyze(candidate).accessChangeSummary().lost()).isEqualTo(1);
        }

        @Test
        @DisplayName("Where a URL without a policy is denied, a new ALLOW policy gives access to the users who meet it")
        void newAllowPolicyGrantsAccess() {
            settings.setNoMatchingUrlPolicyDecision(NoPolicyDecision.DENY);
            Policy candidate = buildPolicy(null, "allow-users", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_USER')");
            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(1);
            assertThat(report.affectedUsers().get(0).changeType()).isEqualTo("ACCESS_GAINED");
            assertThat(report.accessChangeSummary().gained()).isEqualTo(1);
        }

        @Test
        @DisplayName("a user of a role without the ROLE_ prefix gains access from a policy that asks for the authority the role gives")
        void aRoleWithoutThePrefixGainsAccessByItsAuthority() {
            settings.setNoMatchingUrlPolicyDecision(NoPolicyDecision.DENY);
            Policy byAuthority = buildPolicy(null, "allow-oneil", Policy.Effect.ALLOW,
                    "/api/users", "GET", SpelLiteral.hasRoleAuthority("O'Neil"));
            Policy byBareName = buildPolicy(null, "allow-oneil-bare", Policy.Effect.ALLOW,
                    "/api/users", "GET", SpelLiteral.hasAuthority("O'Neil"));
            Users user = buildUser(1L, "testuser", "O'Neil");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            assertThat(analyzer.analyze(byAuthority).accessChangeSummary().gained()).isEqualTo(1);
            assertThat(analyzer.analyze(byBareName).accessChangeSummary().gained())
                    .as("nobody holds the bare name of the role").isZero();
        }

        @Test
        @DisplayName("Where every signed-in user is let through without a policy, a new ALLOW policy takes access from those who do not meet it")
        void aNewAllowPolicyTakesAccessFromTheOthers() {
            Policy candidate = buildPolicy(null, "allow-managers", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_MANAGER')");
            Users manager = buildUser(1L, "manager", "ROLE_MANAGER");
            Users user = buildUser(2L, "user", "ROLE_USER");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(manager, user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.accessChangeSummary().lost()).isEqualTo(1);
            assertThat(report.accessChangeSummary().gained()).isZero();
            assertThat(report.accessChangeSummary().unchanged()).isEqualTo(1);
            assertThat(report.affectedUsers()).singleElement()
                    .satisfies(affected -> assertThat(affected.username()).isEqualTo("user"));
        }

        @Test
        @DisplayName("An edited policy is compared with what it was, not added beside itself")
        void anEditedPolicyReplacesItself() {
            Policy stored = buildPolicy(7L, "deny-users", Policy.Effect.DENY,
                    "/api/users", "GET", "hasAuthority('ROLE_USER')");
            Policy edited = buildPolicy(7L, "deny-users", Policy.Effect.DENY,
                    "/api/users", "GET", "hasAuthority('ROLE_GUEST')");
            Users user = buildUser(1L, "user", "ROLE_USER");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(stored));
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(edited);

            assertThat(report.accessChangeSummary().gained()).isEqualTo(1);
            assertThat(report.accessChangeSummary().lost()).isZero();
        }

        @Test
        @DisplayName("Adding DENY where an ALLOW policy exists takes access away")
        void denyOverridesExistingAllow() {
            Policy existing = buildPolicy(1L, "allow-existing", Policy.Effect.ALLOW,
                    "/api/data", "GET", "hasAuthority('ROLE_USER')");
            Policy candidate = buildPolicy(null, "deny-new", Policy.Effect.DENY,
                    "/api/data", "GET", "hasAuthority('ROLE_USER')");

            Users user = buildUser(1L, "testuser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(1);
            assertThat(report.affectedUsers().get(0).changeType()).isEqualTo("ACCESS_LOST");
            assertThat(report.accessChangeSummary().lost()).isEqualTo(1);
        }
    }

    // ── 2. Role hierarchy ───────────────────────────────────────

    @Nested
    @DisplayName("Role hierarchy")
    class RoleHierarchyImpact {

        @Test
        @SuppressWarnings("unchecked")
        @DisplayName("Through the role hierarchy, a lower role's policy also affects users of a higher role")
        void hierarchyExpandsImpact() {
            Policy candidate = buildPolicy(null, "deny-user", Policy.Effect.DENY,
                    "/api/reports", "GET", "hasAuthority('ROLE_USER')");
            Policy existing = buildPolicy(1L, "allow-reports", Policy.Effect.ALLOW,
                    "/api/reports", "GET", "hasAuthority('ROLE_USER')");

            // admin user has ROLE_ADMIN, but hierarchy expands to include ROLE_USER
            Users admin = buildUser(1L, "admin", "ROLE_ADMIN");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing));
            when(userRepository.findAll()).thenReturn(List.of(admin));

            // Override authorityResolver to simulate role hierarchy: ROLE_ADMIN -> ROLE_USER
            when(authorityResolver.resolveAuthorities(any(Users.class))).thenAnswer(inv -> {
                Users u = inv.getArgument(0);
                Set<GrantedAuthority> auths = new HashSet<>();
                if (u.getUserGroups() != null) {
                    u.getUserGroups().forEach(ug -> {
                        if (ug.getGroup() != null && ug.getGroup().getGroupRoles() != null) {
                            ug.getGroup().getGroupRoles().forEach(gr -> {
                                if (gr.getRole() != null && gr.getRole().isEnabled()) {
                                    auths.add(new RoleAuthority(gr.getRole()));
                                }
                            });
                        }
                    });
                }
                // Hierarchy: ROLE_ADMIN includes ROLE_USER
                if (auths.stream().anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()))) {
                    Role userRole = mock(Role.class);
                    when(userRole.getRoleName()).thenReturn("ROLE_USER");
                    when(userRole.getId()).thenReturn(99L);
                    auths.add(new RoleAuthority(userRole));
                }
                return auths;
            });

            PolicyImpactReport report = analyzer.analyze(candidate);

            // admin should be affected because hierarchy gives them ROLE_USER
            assertThat(report.affectedUserCount()).isEqualTo(1);
            assertThat(report.affectedUsers().get(0).username()).isEqualTo("admin");
        }
    }

    // ── 3. Accurate unchanged count ─────────────────────────────

    @Nested
    @DisplayName("Accurate unchanged count")
    class UnchangedCount {

        @Test
        @DisplayName("Unaffected users are counted as unchanged")
        void unchangedUserCounted() {
            Policy candidate = buildPolicy(null, "deny-admin", Policy.Effect.DENY,
                    "/api/admin", "GET", "hasAuthority('ROLE_ADMIN')");

            Users admin = buildUser(1L, "admin", "ROLE_ADMIN");
            Users user = buildUser(2L, "normaluser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(admin, user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            // Only admin is affected, normaluser is unchanged
            assertThat(report.accessChangeSummary().unchanged()).isEqualTo(1);
        }

        @Test
        @DisplayName("With several target paths, each user is counted as unchanged only once")
        void unchangedNotDuplicatedForMultipleTargets() {
            Policy candidate = Policy.builder().name("multi-target").effect(Policy.Effect.DENY).priority(100).build();
            candidate.getTargets().add(PolicyTarget.builder()
                    .policy(candidate).targetType("URL").targetIdentifier("/api/path1").build());
            candidate.getTargets().add(PolicyTarget.builder()
                    .policy(candidate).targetType("URL").targetIdentifier("/api/path2").build());
            PolicyRule rule = PolicyRule.builder().policy(candidate).build();
            rule.setConditions(Set.of(PolicyCondition.builder().rule(rule)
                    .expression("hasAuthority('ROLE_ADMIN')").build()));
            candidate.getRules().add(rule);

            Users user = buildUser(1L, "normaluser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            // normaluser not affected by either path -> unchanged = 1 (not 2)
            assertThat(report.accessChangeSummary().unchanged()).isEqualTo(1);
        }
    }

    // ── 4. Affected resource analysis ───────────────────────────

    @Nested
    @DisplayName("Affected resource analysis")
    class AffectedResources {

        @Test
        @DisplayName("An existing policy guarding the same target is in matchedPolicyNames")
        void existingPoliciesListed() {
            Policy existing1 = buildPolicy(1L, "policy-a", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_USER')");
            Policy existing2 = buildPolicy(2L, "policy-b", Policy.Effect.DENY,
                    "/api/users", "POST", "hasAuthority('ROLE_ADMIN')");
            Policy candidate = buildPolicy(null, "new-policy", Policy.Effect.ALLOW,
                    "/api/users", "GET", "hasAuthority('ROLE_USER')");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(existing1, existing2));
            when(userRepository.findAll()).thenReturn(List.of());

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedResources()).hasSize(1);
            // Both existing policies have /api/users target
            assertThat(report.affectedResources().get(0).matchedPolicyNames())
                    .contains("policy-a", "policy-b");
        }

        @Test
        @DisplayName("Empty matchedPolicyNames without existing policies")
        void noExistingPolicies() {
            Policy candidate = buildPolicy(null, "new", Policy.Effect.ALLOW,
                    "/api/new", "GET", "permitAll");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of());

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedResources()).hasSize(1);
            assertThat(report.affectedResources().get(0).matchedPolicyNames()).isEmpty();
        }
    }

    // ── 5. Condition evaluation ─────────────────────────────────

    @Nested
    @DisplayName("SpEL condition evaluation")
    class ConditionEvaluation {

        @Test
        @DisplayName("No impact when the user lacks the authority the condition needs")
        void userWithoutRequiredAuthority() {
            Policy candidate = buildPolicy(null, "admin-only", Policy.Effect.DENY,
                    "/api/admin", "GET", "hasAuthority('ROLE_ADMIN')");
            Users user = buildUser(1L, "normaluser", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(0);
            assertThat(report.accessChangeSummary().unchanged()).isEqualTo(1);
        }

        @Test
        @DisplayName("A permitAll condition matches every user")
        void permitAllMatchesEveryone() {
            Policy candidate = buildPolicy(null, "public-deny", Policy.Effect.DENY,
                    "/api/public", "GET", "permitAll");
            Users user = buildUser(1L, "anyone", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(1);
        }

        @Test
        @DisplayName("An AI condition (#ai.) counts as a match in the impact analysis")
        void aiConditionAssumedMatch() {
            settings.setNoMatchingUrlPolicyDecision(NoPolicyDecision.DENY);
            Policy candidate = buildPolicy(null, "ai-policy", Policy.Effect.ALLOW,
                    "/api/secured", "GET", "#ai.isAllowed()");
            Users user = buildUser(1L, "user", "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(1);
        }

        @Test
        @DisplayName("A condition on the HTTP method takes access away for the methods it does not name")
        void aConditionOnTheHttpMethodIsCompared() {
            Users user = buildUser(1L, "user", "ROLE_USER");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(user));

            Policy onlyGet = buildPolicy(null, "only-get", Policy.Effect.ALLOW, "/api/users", "ANY", "httpMethod == 'GET'");
            assertThat(analyzer.analyze(onlyGet).accessChangeSummary().lost()).isEqualTo(1);

            Policy getOfGet = buildPolicy(null, "get-of-get", Policy.Effect.ALLOW, "/api/users", "GET", "httpMethod == 'GET'");
            assertThat(analyzer.analyze(getOfGet).accessChangeSummary().lost()).isZero();

            Policy denyDelete = buildPolicy(null, "no-delete", Policy.Effect.DENY, "/api/users", "ANY", "httpMethod == 'DELETE'");
            assertThat(analyzer.analyze(denyDelete).accessChangeSummary().lost()).isEqualTo(1);
        }

        @Test
        @DisplayName("hasRole('ADMIN') is evaluated the same as hasAuthority('ROLE_ADMIN')")
        void hasRoleEquivalent() {
            Policy candidate = buildPolicy(null, "role-deny", Policy.Effect.DENY,
                    "/api/admin", "GET", "hasRole('ADMIN')");
            Users admin = buildUser(1L, "admin", "ROLE_ADMIN");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of(admin));

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(1);
        }
    }

    // ── 6. Edge cases ───────────────────────────────────────────

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("Without users the impact analysis result is empty")
        void noUsers() {
            Policy candidate = buildPolicy(null, "policy", Policy.Effect.ALLOW,
                    "/api/test", "GET", "permitAll");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(userRepository.findAll()).thenReturn(List.of());

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(0);
            assertThat(report.accessChangeSummary().unchanged()).isEqualTo(0);
        }

        @Test
        @DisplayName("METHOD targets are ignored by the impact analysis (only URLs are analysed)")
        void methodTargetIgnored() {
            Policy candidate = Policy.builder().name("method-policy").effect(Policy.Effect.ALLOW).priority(100).build();
            candidate.getTargets().add(PolicyTarget.builder()
                    .policy(candidate).targetType("METHOD")
                    .targetIdentifier("com.example.Service.method()").build());

            when(policyRepository.findAllWithDetails()).thenReturn(List.of());

            PolicyImpactReport report = analyzer.analyze(candidate);

            assertThat(report.affectedUserCount()).isEqualTo(0);
            assertThat(report.affectedResources()).isEmpty();
        }
    }
}
