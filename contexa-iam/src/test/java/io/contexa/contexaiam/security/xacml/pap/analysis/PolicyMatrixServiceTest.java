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

import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningEvaluator;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.RoleRepository;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyMatrixReport;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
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
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.Collection;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PolicyMatrixServiceTest {

    @Mock private PolicyRepository policyRepository;
    @Mock private RoleRepository roleRepository;
    @Mock private RoleHierarchy roleHierarchy;

    private PolicyMatrixService service;

    @BeforeEach
    void setUp() {
        service = new PolicyMatrixService(policyRepository, roleRepository, roleHierarchy,
                new PolicyDecisionEvaluator(roleHierarchy, new PolicyCombiningEvaluator(), new PolicyCombiningProperties()));
        when(roleHierarchy.getReachableGrantedAuthorities(anyCollection()))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    private Policy buildPolicy(Long id, String name, Policy.Effect effect,
                                String path, String condition) {
        Policy policy = Policy.builder().id(id).name(name).effect(effect).priority(100).isActive(true)
                .approvalStatus(Policy.ApprovalStatus.APPROVED).build();
        PolicyTarget target = PolicyTarget.builder()
                .policy(policy).targetType("URL").targetIdentifier(path).httpMethod("GET").build();
        policy.getTargets().add(target);
        PolicyRule rule = PolicyRule.builder().policy(policy).build();
        PolicyCondition cond = PolicyCondition.builder().rule(rule).expression(condition).build();
        rule.setConditions(Set.of(cond));
        policy.getRules().add(rule);
        return policy;
    }

    private Role buildRole(Long id, String name) {
        return Role.builder().id(id).roleName(name).enabled(true).build();
    }

    @Nested
    @DisplayName("Basic matrix creation")
    class BasicMatrix {

        @Test
        @DisplayName("a role whose name has a quote is read from the literal that holds it")
        void aRoleWithAQuoteIsReadFromItsLiteral() {
            Policy policy = buildPolicy(1L, "allow-oneil", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority(" + SpelLiteral.quote("ROLE_O'NEIL") + ")");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "O'Neil"), buildRole(2L, "O")));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.roles()).containsExactly("O'Neil", "O");
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("ALLOW");
            var other = report.cells().get(0).get(1);
            assertThat(other == null || !"ALLOW".equals(other.access())).as("a role named O is not O'Neil").isTrue();
        }

        @Test
        @DisplayName("a condition that asks for the bare name of a role without the prefix lets nobody through, and the matrix says so")
        void aBareNameOfARoleWithoutThePrefixIsNotAnAllow() {
            Policy policy = buildPolicy(1L, "allow-oneil", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority(" + SpelLiteral.quote("O'Neil") + ")");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "O'Neil")));

            var cell = service.generateMatrix(null, null).cells().get(0).get(0);

            assertThat(cell == null || !"ALLOW".equals(cell.access())).isTrue();
        }

        @Test
        @DisplayName("a row of HEAD shows the policy of GET that decides it, and a row of GET none of HEAD")
        void aHeadRowShowsTheGetPolicy() {
            Policy get = buildPolicy(1L, "deny-get", Policy.Effect.DENY, "/api/users", "permitAll");
            Policy head = buildPolicy(2L, "allow-head", Policy.Effect.ALLOW, "/api/users", "permitAll");
            head.getTargets().forEach(target -> target.setHttpMethod("HEAD"));
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(get, head));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_USER")));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.resources()).extracting(PolicyMatrixReport.ResourceEntry::httpMethod)
                    .containsExactly("GET", "HEAD");
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("DENY");
            assertThat(report.cells().get(1).get(0).access()).isEqualTo("DENY");
            assertThat(report.conflictCells()).extracting(PolicyMatrixReport.ConflictCell::row)
                    .as("only a HEAD request is named by both").containsExactly(1);
        }

        @Test
        @DisplayName("the matrix tells what a request of a person who holds the role's authority is told")
        void theMatrixAgreesWithTheRequest() {
            for (String roleName : List.of("O'Neil", "O", "sales", "R&D", "ROLE_SALES", "ROLE_O'Neil", "ROLE_sales")) {
                String authority = new RoleAuthority(Role.builder().id(1L).roleName(roleName).build()).getAuthority();
                for (String condition : List.of(
                        SpelLiteral.hasAuthority(authority),
                        SpelLiteral.hasAuthority(roleName),
                        "hasAnyAuthority(" + SpelLiteral.quote(authority) + "," + SpelLiteral.quote("X") + ")",
                        "hasAnyAuthority(" + SpelLiteral.quote(roleName) + ")",
                        "hasRole(" + SpelLiteral.quote(roleName) + ")",
                        "(" + SpelLiteral.hasAuthority(authority) + ") and (" + SpelLiteral.hasAuthority("READ") + ")",
                        "(" + SpelLiteral.hasAuthority(roleName) + ") and (" + SpelLiteral.hasAuthority("READ") + ")")) {
                    Policy policy = buildPolicy(1L, "p", Policy.Effect.ALLOW, "/api/users", condition);
                    when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
                    when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, roleName)));

                    var cell = service.generateMatrix(null, null).cells().get(0).get(0);

                    boolean matrixAllows = cell != null && "ALLOW".equals(cell.access());
                    boolean requestAllowed = AuthorityProbe.evaluate(condition, authority, "READ").granted();
                    assertThat(matrixAllows)
                            .as("role " + roleName + " (authority " + authority + ") against " + condition)
                            .isEqualTo(requestAllowed);
                }
            }
        }

        @Test
        @DisplayName("Matrix cells are created when there are policies and roles")
        void matrixWithPoliciesAndRoles() {
            Policy policy = buildPolicy(1L, "allow-users", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority('ROLE_USER')");
            Role role = buildRole(1L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(role));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.resources()).hasSize(1);
            assertThat(report.roles()).containsExactly("ROLE_USER");
            assertThat(report.cells()).hasSize(1);
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("ALLOW");
            assertThat(report.cells().get(0).get(0).inherited()).isFalse();
        }

        @Test
        @DisplayName("An empty matrix without policies")
        void emptyMatrix() {
            when(policyRepository.findAllWithDetails()).thenReturn(List.of());
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_USER")));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.resources()).isEmpty();
            assertThat(report.cells()).isEmpty();
        }
    }

    @Nested
    @DisplayName("Role hierarchy inheritance")
    class HierarchyInheritance {

        @Test
        @SuppressWarnings("unchecked")
        @DisplayName("A ROLE_USER policy shows as inherited for ROLE_ADMIN")
        void inheritedAccess() {
            Policy policy = buildPolicy(1L, "allow-users", Policy.Effect.ALLOW,
                    "/api/users", "hasAuthority('ROLE_USER')");
            Role admin = buildRole(1L, "ROLE_ADMIN");
            Role user = buildRole(2L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(admin, user));

            // ROLE_ADMIN inherits ROLE_USER
            when(roleHierarchy.getReachableGrantedAuthorities(anyCollection()))
                    .thenAnswer(inv -> {
                        Collection<GrantedAuthority> input = (Collection<GrantedAuthority>) inv.getArgument(0);
                        if (input.stream().anyMatch(a -> "ROLE_ADMIN".equals(a.getAuthority()))) {
                            return List.of(new SimpleGrantedAuthority("ROLE_ADMIN"),
                                    new SimpleGrantedAuthority("ROLE_USER"));
                        }
                        return input;
                    });

            PolicyMatrixReport report = service.generateMatrix(null, null);

            // ROLE_ADMIN cell should show inherited=true
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("ALLOW");
            assertThat(report.cells().get(0).get(0).inherited()).isTrue();
            // ROLE_USER cell should show inherited=false (direct)
            assertThat(report.cells().get(0).get(1).access()).isEqualTo("ALLOW");
            assertThat(report.cells().get(0).get(1).inherited()).isFalse();
        }
    }

    @Nested
    @DisplayName("Conflict detection")
    class ConflictDetection {

        @Test
        @DisplayName("A conflict cell shows when a resource has both ALLOW and DENY")
        void conflictCellDetected() {
            Policy allow = buildPolicy(1L, "allow", Policy.Effect.ALLOW,
                    "/api/data", "hasAuthority('ROLE_USER')");
            Policy deny = buildPolicy(2L, "deny", Policy.Effect.DENY,
                    "/api/data", "hasAuthority('ROLE_USER')");
            Role role = buildRole(1L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(allow, deny));
            when(roleRepository.findAll()).thenReturn(List.of(role));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.conflictCells()).isNotEmpty();
        }
    }

    @Nested
    @DisplayName("Filtering")
    class Filtering {

        @Test
        @DisplayName("With a resource filter only the matching resources show")
        void resourceFilter() {
            Policy p1 = buildPolicy(1L, "p1", Policy.Effect.ALLOW, "/api/users", "hasAuthority('ROLE_USER')");
            Policy p2 = buildPolicy(2L, "p2", Policy.Effect.ALLOW, "/api/orders", "hasAuthority('ROLE_USER')");
            Role role = buildRole(1L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(p1, p2));
            when(roleRepository.findAll()).thenReturn(List.of(role));

            PolicyMatrixReport report = service.generateMatrix("users", null);

            assertThat(report.resources()).hasSize(1);
            assertThat(report.resources().get(0).identifier()).contains("users");
        }

        @Test
        @DisplayName("With a role filter only the matching roles show")
        void roleFilter() {
            Policy policy = buildPolicy(1L, "p1", Policy.Effect.ALLOW, "/api/users", "hasAuthority('ROLE_USER')");
            Role admin = buildRole(1L, "ROLE_ADMIN");
            Role user = buildRole(2L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(admin, user));

            PolicyMatrixReport report = service.generateMatrix(null, "ADMIN");

            assertThat(report.roles()).hasSize(1);
            assertThat(report.roles().get(0)).isEqualTo("ROLE_ADMIN");
        }
    }

    @Nested
    @DisplayName("What the enforcement point would decide")
    class Enforced {

        @Test
        @DisplayName("a role a condition excludes is not shown as allowed")
        void aNegatedConditionExcludesItsRole() {
            Policy policy = buildPolicy(1L, "all-but-guests", Policy.Effect.ALLOW,
                    "/api/users", "!hasAuthority('ROLE_GUEST')");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_GUEST"), buildRole(2L, "ROLE_USER")));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.cells().get(0).get(0)).isNull();
            assertThat(report.cells().get(0).get(1).access()).isEqualTo("ALLOW");
        }

        @Test
        @DisplayName("GET and POST of one address are rows of their own, each with its own decision")
        void eachMethodIsARow() {
            Policy get = buildPolicy(1L, "read", Policy.Effect.ALLOW, "/api/users", "hasAuthority('ROLE_USER')");
            Policy post = buildPolicy(2L, "write", Policy.Effect.ALLOW, "/api/users", "hasAuthority('ROLE_ADMIN')");
            post.getTargets().forEach(target -> target.setHttpMethod("POST"));
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(get, post));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_USER")));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.resources()).extracting(PolicyMatrixReport.ResourceEntry::httpMethod)
                    .containsExactly("GET", "POST");
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("ALLOW");
            assertThat(report.cells().get(1).get(0)).isNull();
        }

        @Test
        @DisplayName("a policy that is not approved shows nothing")
        void aPolicyInApprovalIsNotShown() {
            Policy pending = buildPolicy(1L, "pending", Policy.Effect.ALLOW, "/api/users", "permitAll");
            pending.setApprovalStatus(Policy.ApprovalStatus.PENDING);
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(pending));
            when(roleRepository.findAll()).thenReturn(List.of(buildRole(1L, "ROLE_USER")));

            assertThat(service.generateMatrix(null, null).resources()).isEmpty();
        }
    }

    @Nested
    @DisplayName("Edge cases")
    class EdgeCases {

        @Test
        @DisplayName("A null cell when the role does not match the policy condition")
        void unmatchedRoleNullCell() {
            Policy policy = buildPolicy(1L, "admin-only", Policy.Effect.ALLOW,
                    "/api/admin", "hasAuthority('ROLE_ADMIN')");
            Role user = buildRole(1L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(user));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.cells().get(0).get(0)).isNull();
        }

        @Test
        @DisplayName("A permitAll condition matches every role")
        void permitAllMatchesAllRoles() {
            Policy policy = buildPolicy(1L, "public", Policy.Effect.ALLOW,
                    "/api/public", "permitAll");
            Role role = buildRole(1L, "ROLE_USER");

            when(policyRepository.findAllWithDetails()).thenReturn(List.of(policy));
            when(roleRepository.findAll()).thenReturn(List.of(role));

            PolicyMatrixReport report = service.generateMatrix(null, null);

            assertThat(report.cells().get(0).get(0)).isNotNull();
            assertThat(report.cells().get(0).get(0).access()).isEqualTo("ALLOW");
        }
    }
}
