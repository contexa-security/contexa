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
package io.contexa.contexaiam.admin.web.center.service;

import io.contexa.contexaiam.repository.SecuritySpelRepository;
import io.contexa.contexaiam.domain.entity.SecuritySpel;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.entity.Role;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.security.authority.RoleAuthority;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.center.dto.BatchCreateRequest;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.*;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterPolicyRequest;
import io.contexa.contexaiam.admin.web.center.dto.QuickPolicyRequest;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyValidationService;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import org.mockito.ArgumentCaptor;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyEnrichmentService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyVersionService;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import org.mockito.InOrder;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;
import org.springframework.dao.DataIntegrityViolationException;

import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@DisplayName("PolicyCenterCommandService")
class PolicyCenterCommandServiceTest {

    @Mock private ResourceRegistryService resourceRegistryService;
    @Mock private PolicyService policyService;
    @Mock private PolicyRepository policyRepository;
    @Mock private RoleService roleService;
    @Mock private BusinessPolicyService businessPolicyService;
    @Mock private ManagedResourceRepository managedResourceRepository;
    @Mock private PermissionRepository permissionRepository;
    @Mock private PolicyValidationService policyValidationService;
    @Mock private PolicyEnrichmentService policyEnrichmentService;
    @Mock private PolicyVersionService policyVersionService;
    @Mock private CustomDynamicAuthorizationManager authorizationManager;
    @Mock private CentralAuditFacade centralAuditFacade;
    @Mock private MessageSource messageSource;

    @InjectMocks
    private PolicyCenterCommandService service;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(anyString(), any(), any(Locale.class)))
                .thenAnswer(inv -> inv.getArgument(0));
    }

    /** Policies created in a batch reach every node, as a policy changed in the policy service does. */
    @Test
    @DisplayName("batch-created policies are reloaded here and broadcast to the other nodes")
    void batchCreatedPoliciesAreBroadcastToTheOtherNodes() {
        PolicyReloadBroadcaster broadcaster = mock(PolicyReloadBroadcaster.class);
        service.setPolicyReloadBroadcaster(broadcaster);
        BatchCreateRequest.BatchItem item = new BatchCreateRequest.BatchItem();
        item.setResourceIdentifier("/api/test");
        item.setCrudPermissions(Set.of("READ"));
        BatchCreateRequest request = new BatchCreateRequest();
        request.setItems(List.of(item));
        request.setRoleIds(Set.of(10L));
        request.setEffect(Policy.Effect.ALLOW);
        when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName("USER").build());
        when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());
        PolicyValidationReport report = mock(PolicyValidationReport.class);
        when(report.canCreate()).thenReturn(true);
        when(policyValidationService.validate(any(), any())).thenReturn(report);
        when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

        assertThat(service.batchCreatePolicies(request).created()).isEqualTo(1);

        InOrder order = inOrder(authorizationManager, broadcaster);
        order.verify(authorizationManager).reload();
        order.verify(broadcaster).broadcastReload();
    }

    @Nested
    @DisplayName("refreshResources")
    class RefreshResources {
        @Test
        @DisplayName("should refresh resources and enrich policies with null description")
        void success() {
            Policy policy = new Policy();
            when(policyRepository.findByFriendlyDescriptionIsNull()).thenReturn(List.of(policy));

            service.refreshResources();

            verify(resourceRegistryService).refreshAndSynchronizeResources();
            verify(policyEnrichmentService).enrichPolicyWithFriendlyDescription(policy);
            verify(policyRepository).save(policy);
        }

        @Test
        @DisplayName("should tell how many resources are new and which the code no longer has, those with a policy first")
        void tellsWhatTheLoadFound() {
            ManagedResource unguarded = missing(1L, ManagedResource.Status.NEEDS_DEFINITION);
            ManagedResource guarded = missing(2L, ManagedResource.Status.POLICY_CONNECTED);
            ManagedResource excluded = missing(3L, ManagedResource.Status.EXCLUDED);
            List<ManagedResource> registered = List.of(unguarded, guarded, excluded);
            when(managedResourceRepository.count()).thenReturn(5L, 8L);
            when(managedResourceRepository.findAll()).thenReturn(registered);
            when(resourceRegistryService.notInCode(registered)).thenReturn(registered);

            PolicyResourceRefreshResponse response = service.refreshResources();

            assertThat(response.success()).isTrue();
            assertThat(response.message()).isEqualTo("msg.policy.resources.refreshed.found");
            assertThat(response.added()).isEqualTo(3L);
            assertThat(response.missing()).isEqualTo(2);
            assertThat(response.missingResources()).extracting(PolicyMissingResource::resourceId, PolicyMissingResource::policyConnected)
                    .containsExactly(tuple(2L, true), tuple(1L, false));
        }

        private static ManagedResource missing(Long id, ManagedResource.Status status) {
            return ManagedResource.builder().id(id).resourceType(ManagedResource.ResourceType.METHOD)
                    .resourceIdentifier("com.example.Orders.gone" + id + "()").status(status).build();
        }
    }

    @Nested
    @DisplayName("createPolicyFromCenter")
    class CreatePolicy {
        @Test
        @DisplayName("should return success when creation succeeds")
        void success() {
            PolicyCenterPolicyRequest request = new PolicyCenterPolicyRequest();
            request.setName("P1");
            request.setTargets(List.of());

            PolicyActionResponse res = service.createPolicyFromCenter(request);

            assertThat(res.success()).isTrue();
            assertThat(res.message()).isEqualTo("msg.policy.created");
        }

        @Test
        @DisplayName("should return duplicate warning on DataIntegrityViolationException")
        void duplicateName() {
            PolicyCenterPolicyRequest request = new PolicyCenterPolicyRequest();
            request.setTargets(List.of());
            doThrow(new DataIntegrityViolationException("")).when(policyService).createPolicy(any());

            PolicyActionResponse res = service.createPolicyFromCenter(request);

            assertThat(res.success()).isFalse();
            assertThat(res.message()).isEqualTo("msg.policy.name.duplicate");
        }
    }

    @Nested
    @DisplayName("quickCreatePolicy")
    class QuickCreate {
        @Test
        @DisplayName("should create policy and check duplicate warning")
        void success() {
            QuickPolicyRequest request = new QuickPolicyRequest();
            request.setPolicyName("Q1");
            request.setRoleIds(Set.of(10L));
            request.setPermissionIds(Set.of());

            Role role = Role.builder().id(10L).roleName("USER").build();
            when(roleService.getRole(10L)).thenReturn(role);
            when(policyRepository.findByName("AUTO_POLICY_FOR_USER")).thenReturn(Optional.of(new Policy()));
            when(businessPolicyService.createPolicyFromBusinessRule(any())).thenReturn(Policy.builder().id(5L).build());

            PolicyQuickCreateResponse res = service.quickCreatePolicy(request);

            assertThat(res.success()).isTrue();
            assertThat(res.policyId()).isEqualTo(5L);
            assertThat(res.warning()).isEqualTo("msg.policy.auto.duplicate.warning");
        }
    }

    @Nested
    @DisplayName("resetPolicyStatus")
    class ResetPolicyStatus {
        @Test
        @DisplayName("should skip when resourceIds is empty")
        void empty() {
            PolicyActionResponse res = service.resetPolicyStatus(Collections.emptyList());
            assertThat(res.success()).isFalse();
        }

        @Test
        @DisplayName("should reset status to NEEDS_DEFINITION and delete linked permissions")
        void success() {
            Permission perm = Permission.builder().id(100L).name("URL_A").build();
            ManagedResource resource = ManagedResource.builder()
                    .id(1L)
                    .status(ManagedResource.Status.PERMISSION_CREATED)
                    .permission(perm)
                    .build();

            when(managedResourceRepository.findById(1L)).thenReturn(Optional.of(resource));

            PolicyActionResponse res = service.resetPolicyStatus(List.of(1L));

            assertThat(res.success()).isTrue();
            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.NEEDS_DEFINITION);
            verify(permissionRepository).deleteById(100L);
        }
    }

    @Nested
    @DisplayName("batchCreatePolicies")
    class BatchCreate {
        @Test
        @DisplayName("should validate empty request")
        void empty() {
            PolicyBatchCreateResponse res = service.batchCreatePolicies(new BatchCreateRequest());
            assertThat(res.success()).isFalse();
            assertThat(res.message()).isEqualTo("msg.policy.validation.target.required");
        }

        @Test
        @DisplayName("should create batch policies successfully and skip duplicates")
        void success() {
            BatchCreateRequest.BatchItem item1 = new BatchCreateRequest.BatchItem();
            item1.setResourceIdentifier("/api/test");
            item1.setCrudPermissions(Set.of("READ"));

            BatchCreateRequest.BatchItem item2 = new BatchCreateRequest.BatchItem();
            item2.setResourceIdentifier("/api/test2");
            item2.setCrudPermissions(Set.of("WRITE"));

            BatchCreateRequest request = new BatchCreateRequest();
            request.setItems(List.of(item1, item2));
            request.setRoleIds(Set.of(10L));
            request.setEffect(Policy.Effect.ALLOW);

            Role role = Role.builder().id(10L).roleName("USER").build();
            when(roleService.getRole(10L)).thenReturn(role);
            when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());

            PolicyValidationReport rep1 = mock(PolicyValidationReport.class);
            when(rep1.canCreate()).thenReturn(true);
            PolicyValidationReport rep2 = mock(PolicyValidationReport.class);
            when(rep2.canCreate()).thenReturn(false);
            when(rep2.blockedReason()).thenReturn("Blocked duplicate");

            when(policyValidationService.validate(any(), any()))
                    .thenReturn(rep1)
                    .thenReturn(rep2);

            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            PolicyBatchCreateResponse res = service.batchCreatePolicies(request);

            assertThat(res.success()).isTrue();
            assertThat(res.warning()).isNull();
            assertThat(res.created()).isEqualTo(1);
            assertThat(res.results()).hasSize(2);
            assertThat(res.results().get(0).status()).isEqualTo("CREATED");
            assertThat(res.results().get(1).status()).isEqualTo("SKIPPED");
        }

        @Test
        @DisplayName("a CRUD permission that carries SpEL stays one name: the policy asks for it as it is and runs nothing")
        void aCrudPermissionThatCarriesSpelStaysOneName() {
            String injected = "READ') or T(java.lang.Runtime).getRuntime().exec('calc') != null or hasAuthority('X";

            String expression = batchCreatedExpression("ROLE_USER", injected);

            AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, "ROLE_USER", "READ", "X");
            assertThat(holder.granted()).isFalse();
            assertThat(holder.asked()).containsExactly("ROLE_USER", injected.toUpperCase(Locale.ROOT));
        }

        @Test
        @DisplayName("a CRUD permission is asked for as its holders are given it, in upper case")
        void aCrudPermissionIsAskedForAsItIsGranted() {
            assertThat(AuthorityProbe.evaluate(batchCreatedExpression("ROLE_USER", "read"), "ROLE_USER", "READ")
                    .granted()).isTrue();
        }

        @Test
        @DisplayName("a role that was deleted since refuses the whole batch with its number: no policy is made without it")
        void aDeletedRoleRefusesTheBatch() {
            BatchCreateRequest request = twoResources();
            request.setRoleIds(new LinkedHashSet<>(List.of(1200L, 10L, 11L)));
            when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName("USER").build());
            when(roleService.getRole(11L)).thenThrow(new IllegalArgumentException("Role not found"));
            when(roleService.getRole(1200L)).thenThrow(new IllegalArgumentException("Role not found"));

            PolicyBatchCreateResponse res = service.batchCreatePolicies(request);

            assertThat(res.success()).isFalse();
            assertThat(res.message()).isEqualTo("msg.policy.validation.role.gone");
            verify(messageSource).getMessage(eq("msg.policy.validation.role.gone"), eq(new Object[]{"11, 1200"}),
                    any(Locale.class));
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("a resource whose permission was deleted since is an error of the batch, the other is made")
        void aDeletedPermissionIsAnErrorOfItsItem() {
            BatchCreateRequest request = twoResources();
            request.setRoleIds(Set.of(10L));
            request.getItems().get(0).setPermissionId(70L);
            request.getItems().get(1).setPermissionId(71L);
            when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName("USER").build());
            when(permissionRepository.findById(70L)).thenReturn(Optional.empty());
            when(permissionRepository.findById(71L)).thenReturn(Optional.of(Permission.builder().id(71L).build()));

            PolicyBatchCreateResponse res = service.batchCreatePolicies(request);

            assertThat(res.results()).extracting(PolicyBatchItemResponse::status).containsExactly("ERROR", "CREATED");
            verify(messageSource).getMessage(eq("msg.policy.validation.permission.gone"), eq(new Object[]{"70"}),
                    any(Locale.class));
            verify(policyRepository).save(any());
        }

        private BatchCreateRequest twoResources() {
            List<BatchCreateRequest.BatchItem> items = new ArrayList<>();
            for (String address : List.of("/api/one", "/api/two")) {
                BatchCreateRequest.BatchItem item = new BatchCreateRequest.BatchItem();
                item.setResourceIdentifier(address);
                item.setCrudPermissions(Set.of("READ"));
                items.add(item);
            }
            BatchCreateRequest request = new BatchCreateRequest();
            request.setItems(items);
            request.setEffect(Policy.Effect.ALLOW);
            when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());
            PolicyValidationReport report = mock(PolicyValidationReport.class);
            when(report.canCreate()).thenReturn(true);
            when(policyValidationService.validate(any(), any())).thenReturn(report);
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            return request;
        }

        @Test
        @DisplayName("a role named to end its literal is asked for as the authority it gives, never always true")
        void aRoleNamedToEndItsLiteralIsAskedForAsItIs() {
            String expression = batchCreatedExpression(AuthorityProbe.ALWAYS_TRUE_NAME, "READ");
            String given = RoleAuthority.authorityOf(AuthorityProbe.ALWAYS_TRUE_NAME);

            AuthorityProbe.Outcome nobody = AuthorityProbe.evaluate(expression, "R&D", "Ops", "READ");
            assertThat(nobody.granted()).isFalse();
            assertThat(nobody.asked()).containsExactly(given);
            assertThat(AuthorityProbe.evaluate(expression, given, "READ").granted()).isTrue();
        }

        @Test
        @DisplayName("a role that does not start with ROLE_ is asked for as the authority it gives its users")
        void aRoleWithoutThePrefixIsAskedForAsTheAuthorityItGives() {
            for (String roleName : List.of("O'Neil", "USER", "sales team")) {
                String given = new RoleAuthority(Role.builder().id(10L).roleName(roleName).build()).getAuthority();
                String expression = batchCreatedExpression(roleName, "READ");

                AuthorityProbe.Outcome holder = AuthorityProbe.evaluate(expression, given, "READ");
                assertThat(holder.granted()).as("a user who holds " + given).isTrue();
                assertThat(holder.asked()).containsExactly(given, "READ");
                assertThat(AuthorityProbe.evaluate(expression, "ROLE_OTHER", "READ").granted())
                        .as("a user without the role").isFalse();
            }
        }

        @Test
        @DisplayName("a role that starts with ROLE_ is asked for by its name, as before")
        void aRoleWithThePrefixIsAskedForByItsName() {
            String expression = batchCreatedExpression("ROLE_O'Neil", "READ");

            assertThat(AuthorityProbe.evaluate(expression, "ROLE_O'Neil", "READ").granted()).isTrue();
            assertThat(AuthorityProbe.evaluate(expression, "ROLE_O'NEIL", "READ").granted()).isFalse();
        }

        private String batchCreatedExpression(String roleName, String crud) {
            clearInvocations(policyRepository);
            BatchCreateRequest.BatchItem item = new BatchCreateRequest.BatchItem();
            item.setResourceIdentifier("/api/test");
            item.setCrudPermissions(Set.of(crud));
            BatchCreateRequest request = new BatchCreateRequest();
            request.setItems(List.of(item));
            request.setRoleIds(Set.of(10L));
            request.setEffect(Policy.Effect.ALLOW);
            when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName(roleName).build());
            when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());
            PolicyValidationReport report = mock(PolicyValidationReport.class);
            when(report.canCreate()).thenReturn(true);
            when(policyValidationService.validate(any(), any())).thenReturn(report);
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            PolicyBatchCreateResponse res = service.batchCreatePolicies(request);

            assertThat(res.results()).extracting(PolicyBatchItemResponse::status).containsExactly("CREATED");
            ArgumentCaptor<Policy> saved = ArgumentCaptor.forClass(Policy.class);
            verify(policyRepository).save(saved.capture());
            return saved.getValue().getRules().iterator().next().getConditions().iterator().next().getExpression();
        }
    }

    @Nested
    @DisplayName("cleanupOldAutoCreatedPermissions")
    class CleanupPermissions {
        @Test
        @DisplayName("should remove autoCreated old permissions")
        void success() {
            Permission perm1 = Permission.builder().id(1L).name("URL_GET_TEST").autoCreated(true).build();
            Permission perm2 = Permission.builder().id(2L).name("READ_USER").autoCreated(false).build();

            when(permissionRepository.findAll()).thenReturn(List.of(perm1, perm2));

            PolicyCleanupResponse res = service.cleanupOldAutoCreatedPermissions();

            assertThat(res.success()).isTrue();
            assertThat(res.deleted()).isEqualTo(1);
            verify(permissionRepository).deleteAllByIds(List.of(1L));
        }

        @Test
        @DisplayName("A permission still linked, granted or named by a policy is kept, and no grant goes with it")
        void permissionsInUseAreKept() {
            ManagedResource resource = ManagedResource.builder().id(9L).build();
            Permission linked = Permission.builder().id(1L).name("URL_LINKED").autoCreated(true)
                    .managedResource(resource).build();
            Permission granted = Permission.builder().id(2L).name("URL_GRANTED").autoCreated(true).build();
            Permission grantedToAGroup = Permission.builder().id(3L).name("URL_GROUP").autoCreated(true).build();
            Permission named = Permission.builder().id(4L).name("METHOD_NAMED").autoCreated(true).build();
            Permission unused = Permission.builder().id(5L).name("URL_UNUSED").autoCreated(true).build();
            when(permissionRepository.findAll()).thenReturn(List.of(linked, granted, grantedToAGroup, named, unused));
            when(permissionRepository.countRoleAssignments(2L)).thenReturn(1L);
            when(permissionRepository.countGroupAssignments(3L)).thenReturn(1L);
            when(policyRepository.findAllWithDetails())
                    .thenReturn(List.of(policyWith("P", "hasAuthority('METHOD_NAMED')")));

            PolicyCleanupResponse res = service.cleanupOldAutoCreatedPermissions();

            assertThat(res.success()).isTrue();
            assertThat(res.deleted()).isEqualTo(1);
            assertThat(res.message()).isEqualTo("msg.policy.cleanup.kept");
            verify(permissionRepository).deleteAllByIds(List.of(5L));
            verify(permissionRepository, never()).saveAll(any());
            assertThat(linked.getManagedResource()).isSameAs(resource);
        }
    }

    @Nested
    @DisplayName("migratePolicyExpressionsToCrud")
    class Migration {

        @Test
        @DisplayName("An unknown authority is kept, the policy gets a version first, and role policies are left")
        void unknownAuthorityIsKeptAndTheChangeIsVersioned() {
            Policy manual = policyWith("MANUAL",
                    "hasAuthority('URL_KNOWN') or hasAuthority('METHOD_NOT_A_PERMISSION')");
            Policy rolePolicy = policyWith("AUTO_POLICY_FOR_ROLE_X",
                    "hasAuthority('ROLE_X') and (hasAuthority('URL_KNOWN'))");
            when(policyRepository.findAllWithDetails()).thenReturn(List.of(manual, rolePolicy));
            ManagedResource get = ManagedResource.builder().httpMethod(ManagedResource.HttpMethod.GET).build();
            when(permissionRepository.findByName("URL_KNOWN"))
                    .thenReturn(Optional.of(Permission.builder().name("URL_KNOWN").managedResource(get).build()));
            when(permissionRepository.findByName("METHOD_NOT_A_PERMISSION")).thenReturn(Optional.empty());
            List<String> versioned = new ArrayList<>();
            doAnswer(inv -> {
                versioned.add(expressionOf(inv.getArgument(0)));
                return null;
            }).when(policyVersionService).createVersion(any(), any(), any());

            PolicyMigrationResponse res = service.migratePolicyExpressionsToCrud();

            assertThat(res.success()).isTrue();
            assertThat(res.migrated()).isEqualTo(1);
            assertThat(expressionOf(manual))
                    .isEqualTo("hasAuthority('READ') or hasAuthority('METHOD_NOT_A_PERMISSION')");
            assertThat(expressionOf(rolePolicy)).isEqualTo("hasAuthority('ROLE_X') and (hasAuthority('URL_KNOWN'))");
            assertThat(versioned)
                    .containsExactly("hasAuthority('URL_KNOWN') or hasAuthority('METHOD_NOT_A_PERMISSION')");
            verify(policyVersionService).createVersion(manual, PolicyVersion.ChangeType.UPDATED,
                    "msg.policy.migration.version.reason");
            verify(authorizationManager).reload();
        }
    }

    private static Policy policyWith(String name, String expression) {
        Policy policy = Policy.builder().id((long) name.hashCode()).name(name).effect(Policy.Effect.ALLOW).build();
        PolicyRule rule = PolicyRule.builder().build();
        rule.addCondition(PolicyCondition.builder().expression(expression).build());
        policy.addRule(rule);
        return policy;
    }

    private static String expressionOf(Policy policy) {
        return policy.getRules().iterator().next().getConditions().iterator().next().getExpression();
    }

    @Nested
    @DisplayName("rollbackPolicy")
    class RollbackPolicy {
        @Test
        @DisplayName("should invoke policyService.rollbackPolicy")
        void success() {
            PolicyRollbackRequest request = new PolicyRollbackRequest("My Reason");

            PolicyActionResponse res = service.rollbackPolicy(1L, 3, request);

            assertThat(res.success()).isTrue();
            verify(policyService).rollbackPolicy(1L, 3, "My Reason");
        }
    }

    @Test
    @DisplayName("a batch for a role with an automatic policy says so as a single policy does, when a policy was made")
    void aBatchTellsOfAutomaticPolicies() {
        BatchCreateRequest.BatchItem item = new BatchCreateRequest.BatchItem();
        item.setResourceIdentifier("/api/test");
        item.setCrudPermissions(Set.of("READ"));
        BatchCreateRequest request = new BatchCreateRequest();
        request.setItems(List.of(item));
        request.setRoleIds(Set.of(10L));
        request.setEffect(Policy.Effect.ALLOW);
        when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName("USER").build());
        when(policyRepository.findByName("AUTO_POLICY_FOR_USER")).thenReturn(Optional.of(new Policy()));
        when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());
        when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
        PolicyValidationReport report = mock(PolicyValidationReport.class);
        when(report.canCreate()).thenReturn(true, false);
        when(policyValidationService.validate(any(), any())).thenReturn(report);

        PolicyBatchCreateResponse made = service.batchCreatePolicies(request);
        PolicyBatchCreateResponse skipped = service.batchCreatePolicies(request);

        assertThat(made.created()).isEqualTo(1);
        assertThat(made.warning()).isEqualTo("msg.policy.auto.duplicate.warning");
        assertThat(skipped.created()).isZero();
        assertThat(skipped.warning()).isNull();
    }

    @Nested
    @DisplayName("What was typed for a batch")
    class TypedForABatch {

        private List<Policy> created(BatchCreateRequest request) {
            PolicyValidationReport report = mock(PolicyValidationReport.class);
            when(report.canCreate()).thenReturn(true);
            when(policyValidationService.validate(any(), any())).thenReturn(report);
            when(policyRepository.findAllWithDetails()).thenReturn(new ArrayList<>());
            List<Policy> saved = new ArrayList<>();
            when(policyRepository.save(any())).thenAnswer(inv -> {
                saved.add(inv.getArgument(0));
                return inv.getArgument(0);
            });
            assertThat(service.batchCreatePolicies(request).success()).isTrue();
            return saved;
        }

        private BatchCreateRequest request(String... addresses) {
            BatchCreateRequest request = new BatchCreateRequest();
            request.setEffect(Policy.Effect.ALLOW);
            request.setPolicyName("Sales");
            request.setDescription("For sales");
            request.setItems(Arrays.stream(addresses).map(address -> {
                BatchCreateRequest.BatchItem item = new BatchCreateRequest.BatchItem();
                item.setResourceIdentifier(address);
                item.setCrudPermissions(Set.of("READ"));
                return item;
            }).toList());
            return request;
        }

        @Test
        @DisplayName("the name and the description are kept, each policy told apart by its resource")
        void theNameAndTheDescriptionAreKept() {
            when(roleService.getRole(10L)).thenReturn(Role.builder().id(10L).roleName("USER").build());
            BatchCreateRequest request = request("/api/one", "/api/two");
            request.setRoleIds(Set.of(10L));

            assertThat(created(request)).allSatisfy(policy ->
                            assertThat(policy.getDescription()).isEqualTo("For sales"))
                    .extracting(Policy::getName).containsExactly("Sales_API_ONE", "Sales_API_TWO");
        }

        @Test
        @DisplayName("a chosen expression is the condition of each policy")
        void aChosenExpressionIsTheCondition() {
            SecuritySpelRepository expressions = mock(SecuritySpelRepository.class);
            SecuritySpel spel = mock(SecuritySpel.class);
            when(spel.getName()).thenReturn("Office");
            when(spel.getExpression()).thenReturn("hasIpAddress('10.0.0.0/8')");
            when(expressions.findById(4L)).thenReturn(Optional.of(spel));
            service.setSecuritySpelRepository(expressions);
            BatchCreateRequest request = request("/api/one");
            request.setSpelId(4L);

            assertThat(created(request)).singleElement().satisfies(policy ->
                    assertThat(policy.getRules().iterator().next().getConditions().iterator().next().getExpression())
                            .isEqualTo("hasIpAddress('10.0.0.0/8')"));
        }
    }

    @Test
    @DisplayName("a reset of a resource whose permission is in use is reported as failed and changes nothing")
    void aResetOfAUsedPermissionIsReportedAsFailed() {
        Permission used = Permission.builder().id(5L).name("URL_A").build();
        ManagedResource resource = ManagedResource.builder().id(1L).resourceIdentifier("/a")
                .status(ManagedResource.Status.PERMISSION_CREATED).build();
        resource.setPermission(used);
        when(managedResourceRepository.findById(1L)).thenReturn(Optional.of(resource));
        when(permissionRepository.countAccountAssignments(5L)).thenReturn(2L);

        PolicyActionResponse response = service.resetPolicyStatus(List.of(1L));

        assertThat(response.success()).isFalse();
        assertThat(response.message()).isEqualTo("msg.policy.reset.failed");
        assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
        verify(permissionRepository, never()).deleteById(any());

        // a role holds it
        when(permissionRepository.countAccountAssignments(5L)).thenReturn(0L);
        when(permissionRepository.countRoleAssignments(5L)).thenReturn(1L);
        assertThat(service.resetPolicyStatus(List.of(1L)).success()).isFalse();
        // a policy names it, active or not
        when(permissionRepository.countRoleAssignments(5L)).thenReturn(0L);
        when(policyRepository.findPoliciesReferencing(List.of("URL_A", "URL_A")))
                .thenReturn(List.of(Policy.builder().id(9L).name("report").build()));
        assertThat(service.resetPolicyStatus(List.of(1L)).success()).isFalse();
        verify(permissionRepository, never()).deleteById(any());
        assertThat(resource.getPermission()).isSameAs(used);

        // nobody uses it: what groups were left with after losing the role goes before they are counted
        when(policyRepository.findPoliciesReferencing(any())).thenReturn(List.of());
        clearInvocations(permissionRepository);
        assertThat(service.resetPolicyStatus(List.of(1L)).success()).isTrue();
        InOrder order = inOrder(permissionRepository);
        order.verify(permissionRepository).deleteGroupAssignmentsOfRolesNotHeld(5L);
        order.verify(permissionRepository).countGroupAssignments(5L);
        order.verify(permissionRepository).deleteById(5L);
    }
}
