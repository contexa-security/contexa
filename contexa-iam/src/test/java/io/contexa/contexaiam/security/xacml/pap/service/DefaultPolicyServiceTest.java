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
package io.contexa.contexaiam.security.xacml.pap.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.context.ApplicationEventPublisher;
import io.contexa.contexaiam.security.xacml.pap.dto.PolicyDeletionImpact;
import io.contexa.contexaiam.domain.entity.policy.PolicyVersion;
import io.contexa.contexacommon.security.UserAuthoritiesChangedEvent;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.security.authority.PermissionAuthority;
import io.contexa.contexacommon.repository.PermissionRepository;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexaiam.common.event.dto.PolicyChangedEvent;
import io.contexa.contexaiam.common.event.service.IntegrationEventBus;
import io.contexa.contexaiam.domain.dto.ConditionDto;
import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.dto.RuleDto;
import io.contexa.contexaiam.domain.dto.TargetDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.security.xacml.pap.analysis.AIPolicyValidator;
import io.contexa.contexaiam.security.xacml.pap.analysis.UnprotectedTargetFinder;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.AuthorityProbe;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.SpelLiteral;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyConflictAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyImpactAnalyzer;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicySimulator;
import io.contexa.contexaiam.security.xacml.pap.analysis.PolicyValidationService;
import io.contexa.contexaiam.security.xacml.pap.dto.AIPolicyValidationReport;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import io.contexa.contexaiam.security.xacml.prp.PolicyRetrievalPoint;
import java.time.LocalDateTime;
import java.util.*;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.IntStream;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.ArgumentCaptor;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.Mock;
import org.mockito.quality.Strictness;
import org.springframework.context.MessageSource;
import org.springframework.dao.OptimisticLockingFailureException;

@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class DefaultPolicyServiceTest {

    @Mock
    private PolicyRepository policyRepository;

    @Mock
    private PolicyRetrievalPoint policyRetrievalPoint;

    @Mock
    private CustomDynamicAuthorizationManager authorizationManager;

    @Mock
    private PolicyEnrichmentService policyEnrichmentService;

    @Mock
    private IntegrationEventBus eventBus;

    @Mock
    private PermissionRepository permissionRepository;

    @Mock
    private ManagedResourceRepository managedResourceRepository;

    @Mock
    private CentralAuditFacade centralAuditFacade;

    @Mock
    private PolicyConflictAnalyzer policyConflictAnalyzer;

    @Mock
    private PolicyValidationService policyValidationService;

    @Mock
    private PolicyVersionService policyVersionService;

    @Mock
    private PolicyImpactAnalyzer policyImpactAnalyzer;

    @Mock
    private PolicySimulator policySimulator;

    @Mock
    private MessageSource messageSource;

    @Mock
    private AIPolicyValidator aiPolicyValidator;

    private DefaultPolicyService policyService;

    @BeforeEach
    void setUp() {
        when(messageSource.getMessage(any(String.class), any(), any(Locale.class)))
                .thenAnswer(inv -> inv.getArgument(0));
        policyService = new DefaultPolicyService(
                policyRepository, policyRetrievalPoint, authorizationManager,
                policyEnrichmentService, eventBus, permissionRepository,
                managedResourceRepository, centralAuditFacade, policyConflictAnalyzer,
                policyValidationService, policyVersionService, policyImpactAnalyzer,
                policySimulator, messageSource, aiPolicyValidator);
    }

    @Nested
    @DisplayName("Policy creation")
    class PolicyCreation {

        @Test
        @DisplayName("should create policy from DTO and save to repository")
        void shouldCreatePolicyFromDto() {
            // given
            PolicyDto dto = createSimplePolicyDto("test-policy", "Test description");
            Policy savedPolicy = createPolicyEntity(1L, "test-policy");
            when(policyRepository.save(any(Policy.class))).thenReturn(savedPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            Policy result = policyService.createPolicy(dto);

            // then
            assertThat(result).isNotNull();
            assertThat(result.getName()).isEqualTo("test-policy");
            verify(policyRepository).save(any(Policy.class));
            verify(policyEnrichmentService).enrichPolicyWithFriendlyDescription(any(Policy.class));
        }

        /**
         * The rule of the business rule path ("AI-generated policies require admin approval, manual policies
         * don't") holds for a policy created through the policy service: a manual policy (or one that names no
         * source) is active without approval, an AI policy waits for approval, and the source given is kept.
         */
        @ParameterizedTest
        @EnumSource(Policy.PolicySource.class)
        @DisplayName("a created policy waits for approval only when an AI wrote it")
        void createdPolicyWaitsForApprovalOnlyWhenAnAiWroteIt(Policy.PolicySource source) {
            PolicyDto dto = createSimplePolicyDto("source-" + source, "Source " + source);
            dto.setSource(source);
            when(policyRepository.save(any(Policy.class))).thenAnswer(inv -> inv.getArgument(0));
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            Policy created = policyService.createPolicy(dto);

            boolean ai = source == Policy.PolicySource.AI_GENERATED || source == Policy.PolicySource.AI_EVOLVED;
            assertThat(created.getSource()).isEqualTo(source);
            assertThat(created.getApprovalStatus())
                    .isEqualTo(ai ? Policy.ApprovalStatus.PENDING : Policy.ApprovalStatus.NOT_REQUIRED);
            assertThat(created.getIsActive()).isTrue();
        }

        @Test
        @DisplayName("a created policy that names no source is a manual one")
        void createdPolicyWithoutSourceIsManual() {
            PolicyDto dto = createSimplePolicyDto("no-source", "No source");
            dto.setSource(null);
            when(policyRepository.save(any(Policy.class))).thenAnswer(inv -> inv.getArgument(0));
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            Policy created = policyService.createPolicy(dto);

            assertThat(created.getSource()).isEqualTo(Policy.PolicySource.MANUAL);
            assertThat(created.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.NOT_REQUIRED);
            assertThat(created.getIsActive()).isTrue();
        }

        @Test
        @DisplayName("should reload authorization system after policy creation")
        void shouldReloadAuthorizationAfterCreate() {
            // given
            PolicyDto dto = createSimplePolicyDto("reload-test", "Reload test");
            Policy savedPolicy = createPolicyEntity(2L, "reload-test");
            when(policyRepository.save(any(Policy.class))).thenReturn(savedPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.createPolicy(dto);

            // then
            verify(policyRetrievalPoint).clearUrlPoliciesCache();
            verify(policyRetrievalPoint).clearMethodPoliciesCache();
            verify(authorizationManager).reload();
        }

        @Test
        @DisplayName("should publish PolicyChangedEvent with extracted permission IDs")
        void shouldPublishPolicyChangedEventWithPermissions() {
            // given
            PolicyDto dto = createPolicyDtoWithCondition("perm-policy", "hasAuthority('READ_USER')");

            Policy savedPolicy = createPolicyWithCondition(3L, "perm-policy", "hasAuthority('READ_USER')");
            when(policyRepository.save(any(Policy.class))).thenReturn(savedPolicy);

            Permission perm = mock(Permission.class);
            when(perm.getId()).thenReturn(100L);
            when(permissionRepository.findAllByNameIn(Set.of("READ_USER"))).thenReturn(List.of(perm));

            // when
            policyService.createPolicy(dto);

            // then
            ArgumentCaptor<PolicyChangedEvent> eventCaptor = ArgumentCaptor.forClass(PolicyChangedEvent.class);
            verify(eventBus).publish(eventCaptor.capture());
            PolicyChangedEvent event = eventCaptor.getValue();
            assertThat(event.getPolicyId()).isEqualTo(3L);
            assertThat(event.getPermissionIds()).contains(100L);
        }

        @Test
        @DisplayName("should not publish event when no permissions found in conditions")
        void shouldNotPublishEventWithoutPermissions() {
            // given
            PolicyDto dto = createSimplePolicyDto("no-perm-policy", "No permissions");
            Policy savedPolicy = createPolicyEntity(4L, "no-perm-policy");
            when(policyRepository.save(any(Policy.class))).thenReturn(savedPolicy);

            // when
            policyService.createPolicy(dto);

            // then
            verify(eventBus, never()).publish(any(PolicyChangedEvent.class));
        }
    }

    @Nested
    @DisplayName("Policy update")
    class PolicyUpdate {

        @Test
        @DisplayName("should find existing policy and update from DTO")
        void shouldFindExistingAndUpdate() {
            // given
            PolicyDto dto = createSimplePolicyDto("update-policy", "Updated desc");
            dto.setId(10L);

            Policy existingPolicy = createPolicyEntityWithCollections(10L, "old-name");
            when(policyRepository.findByIdWithDetails(10L)).thenReturn(Optional.of(existingPolicy));
            when(policyRepository.save(any(Policy.class))).thenReturn(existingPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.updatePolicy(dto);

            // then
            verify(policyRepository).findByIdWithDetails(10L);
            verify(policyRepository).save(existingPolicy);
            verify(policyEnrichmentService).enrichPolicyWithFriendlyDescription(existingPolicy);
            assertThat(existingPolicy.getName()).isEqualTo("update-policy");
            assertThat(existingPolicy.getDescription()).isEqualTo("Updated desc");
        }

        @Test
        @DisplayName("should throw exception when updating non-existent policy")
        void shouldThrowWhenPolicyNotFound() {
            // given
            PolicyDto dto = createSimplePolicyDto("missing", "desc");
            dto.setId(999L);
            when(policyRepository.findByIdWithDetails(999L)).thenReturn(Optional.empty());

            // when/then
            assertThatThrownBy(() -> policyService.updatePolicy(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.not.found");
        }

        @Test
        @DisplayName("should reload authorization system after policy update")
        void shouldReloadAfterUpdate() {
            // given
            PolicyDto dto = createSimplePolicyDto("reload-update", "desc");
            dto.setId(11L);
            Policy existing = createPolicyEntityWithCollections(11L, "reload-update");
            when(policyRepository.findByIdWithDetails(11L)).thenReturn(Optional.of(existing));
            when(policyRepository.save(any(Policy.class))).thenReturn(existing);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.updatePolicy(dto);

            // then
            verify(policyRetrievalPoint).clearUrlPoliciesCache();
            verify(policyRetrievalPoint).clearMethodPoliciesCache();
            verify(authorizationManager).reload();
        }
    }

    @Nested
    @DisplayName("A policy another administrator saved first")
    class SavedByAnotherFirst {

        private final LocalDateTime created = LocalDateTime.of(2026, 12, 1, 9, 0, 0, 123456000);
        private final LocalDateTime updated = LocalDateTime.of(2026, 12, 2, 10, 0, 0, 654321000);

        private Policy stored(LocalDateTime updatedAt) {
            Policy policy = createPolicyEntityWithCollections(10L, "stored");
            policy.setCreatedAt(created);
            policy.setUpdatedAt(updatedAt);
            when(policyRepository.findByIdWithDetails(10L)).thenReturn(Optional.of(policy));
            when(policyRepository.save(any(Policy.class))).thenAnswer(inv -> inv.getArgument(0));
            return policy;
        }

        private PolicyDto openedAt(LocalDateTime time) {
            PolicyDto dto = createSimplePolicyDto("stored", "mine");
            dto.setId(10L);
            dto.setUpdatedAt(time);
            return dto;
        }

        @Test
        @DisplayName("an edit of the policy as it was before the other's save is refused, and nothing is written")
        void anEditOfAnOlderStateIsRefused() {
            Policy policy = stored(updated);

            for (LocalDateTime opened : List.of(created, updated.minusNanos(1000))) {
                assertThatThrownBy(() -> policyService.updatePolicy(openedAt(opened)))
                        .isInstanceOf(OptimisticLockingFailureException.class);
            }

            assertThat(policy.getDescription()).isNotEqualTo("mine");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("an edit of the policy as it stands is saved, and moves its time even when only a target changed")
        void anEditOfTheCurrentStateIsSaved() {
            Policy policy = stored(updated);

            policyService.updatePolicy(openedAt(updated));

            assertThat(policy.getUpdatedAt()).isAfter(updated);
            assertThatThrownBy(() -> policyService.updatePolicy(openedAt(updated)))
                    .isInstanceOf(OptimisticLockingFailureException.class);
        }

        @Test
        @DisplayName("a policy never edited is told by the time it was made")
        void aPolicyNeverEditedIsToldByItsCreation() {
            Policy policy = stored(null);

            policyService.updatePolicy(openedAt(created));

            assertThat(policy.getDescription()).isEqualTo("mine");
            assertThatThrownBy(() -> policyService.updatePolicy(openedAt(created)))
                    .isInstanceOf(OptimisticLockingFailureException.class);
        }

        @Test
        @DisplayName("a caller that does not say what it edited is taken as before")
        void aCallerThatDoesNotSayIsTakenAsBefore() {
            Policy policy = stored(updated);

            policyService.updatePolicy(openedAt(null));

            assertThat(policy.getDescription()).isEqualTo("mine");
        }

        @Test
        @DisplayName("a rollback moves the time too, so an edit opened before it is refused")
        void aRollbackMovesTheTime() {
            Policy policy = stored(updated);
            PolicyVersion version = mock(PolicyVersion.class);
            when(policyVersionService.getVersion(10L, 1)).thenReturn(Optional.of(version));
            when(policyVersionService.deserializeSnapshot(version))
                    .thenReturn(Optional.of(createSimplePolicyDto("former", "former")));

            policyService.rollbackPolicy(10L, 1, null);

            assertThat(policy.getUpdatedAt()).isAfter(updated);
        }
    }

    @Nested
    @DisplayName("Policy deletion")
    class PolicyDeletion {

        private AuditRecord recordedDeletion() {
            ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
            verify(centralAuditFacade).recordAsync(recorded.capture());
            assertThat(recorded.getValue().getEventCategory()).isEqualTo(AuditEventCategory.POLICY_DELETED);
            return recorded.getValue();
        }

        @Test
        @DisplayName("the reason typed for the deletion is kept in the audit record")
        void theReasonIsKeptInTheAuditRecord() {
            when(policyRepository.findByIdWithDetails(52L)).thenReturn(Optional.of(createPolicyEntity(52L, "gone")));

            policyService.deletePolicy(52L, " Replaced by the new rule ");

            AuditRecord deletion = recordedDeletion();
            assertThat(deletion.getReason()).isEqualTo("Replaced by the new rule");
            assertThat(deletion.getDetails()).containsEntry("reason", "Replaced by the new rule")
                    .containsEntry("policyName", "gone");
        }

        @Test
        @DisplayName("a deletion without a reason is recorded without one")
        void aDeletionWithoutAReasonIsRecordedWithoutOne() {
            when(policyRepository.findByIdWithDetails(53L)).thenReturn(Optional.of(createPolicyEntity(53L, "gone")));

            policyService.deletePolicy(53L);

            AuditRecord deletion = recordedDeletion();
            assertThat(deletion.getReason()).isNull();
            assertThat(deletion.getDetails()).doesNotContainKey("reason");
        }

        @Test
        @DisplayName("the deletion of an automatic policy records why it went")
        void theDeletionOfAnAutomaticPolicyRecordsWhy() {
            when(policyRepository.findByIdWithDetails(54L)).thenReturn(Optional.of(createPolicyEntity(54L, "auto")));

            policyService.deleteAutomaticPolicy(54L, "Auto-cleanup: role renamed");

            assertThat(recordedDeletion().getReason()).isEqualTo("Auto-cleanup: role renamed");
        }

        @Test
        @DisplayName("should delete policy by ID and publish event")
        void shouldDeleteAndPublishEvent() {
            Policy policy = createPolicyWithCondition(50L, "test-delete", "hasAuthority('ROLE_USER')");
            when(policyRepository.findByIdWithDetails(50L)).thenReturn(Optional.of(policy));

            policyService.deletePolicy(50L);

            verify(policyRepository).deleteById(50L);
            ArgumentCaptor<PolicyChangedEvent> captor = ArgumentCaptor.forClass(PolicyChangedEvent.class);
            verify(eventBus).publish(captor.capture());
            assertThat(captor.getValue().getPolicyId()).isEqualTo(50L);
        }

        @Test
        @DisplayName("should reload authorization system after deletion")
        void shouldReloadAfterDelete() {
            Policy policy = createPolicyWithCondition(51L, "test-reload", "hasAuthority('ROLE_USER')");
            when(policyRepository.findByIdWithDetails(51L)).thenReturn(Optional.of(policy));

            policyService.deletePolicy(51L);

            verify(policyRetrievalPoint).clearUrlPoliciesCache();
            verify(policyRetrievalPoint).clearMethodPoliciesCache();
            verify(authorizationManager).reload();
        }
    }

    @Nested
    @DisplayName("A role's automatic policy that loses targets keeps the permissions and their resources")
    class AutomaticPolicyTargets {

        private ManagedResource connected(String identifier) {
            return ManagedResource.builder().resourceIdentifier(identifier)
                    .resourceType(ManagedResource.ResourceType.URL)
                    .status(ManagedResource.Status.POLICY_CONNECTED).build();
        }

        private Policy automaticPolicy(long id, String... identifiers) {
            Policy policy = createPolicyWithCondition(id, "AUTO_POLICY_FOR_ROLE_SALES",
                    "hasAuthority('ROLE_SALES') and (hasAuthority('URL_A'))");
            policy.setTargets(new HashSet<>());
            policy.setRules(new HashSet<>(policy.getRules()));
            for (String identifier : identifiers) {
                policy.addTarget(PolicyTarget.builder().targetType("URL").targetIdentifier(identifier)
                        .httpMethod("GET").build());
            }
            return policy;
        }

        @Test
        @DisplayName("the last permission removed: the policy is gone, the permission stays, the resource is PERMISSION_CREATED")
        void theLastPermissionRemoved() {
            ManagedResource resource = connected("/rc/a");
            when(policyRepository.findByIdWithDetails(41L)).thenReturn(Optional.of(automaticPolicy(41L, "/rc/a")));
            when(managedResourceRepository.findByResourceIdentifier("/rc/a")).thenReturn(Optional.of(resource));

            policyService.deleteAutomaticPolicy(41L, "Auto-cleanup");

            verify(policyRepository).deleteById(41L);
            verify(permissionRepository, never()).deleteAllByIds(any());
            verify(permissionRepository, never()).saveAll(any());
            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
            verify(managedResourceRepository).save(resource);
        }

        @Test
        @DisplayName("one of several permissions removed: the policy stays, the resource it left is PERMISSION_CREATED")
        void oneOfSeveralPermissionsRemoved() {
            ManagedResource kept = connected("/rc/a");
            ManagedResource left = connected("/rc/b");
            Policy existing = automaticPolicy(42L, "/rc/a", "/rc/b");
            when(policyRepository.findByIdWithDetails(42L)).thenReturn(Optional.of(existing));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            when(managedResourceRepository.findByResourceIdentifier("/rc/a")).thenReturn(Optional.of(kept));
            when(managedResourceRepository.findByResourceIdentifier("/rc/b")).thenReturn(Optional.of(left));
            PolicyDto dto = PolicyDto.builder()
                    .name("AUTO_POLICY_FOR_ROLE_SALES")
                    .effect(Policy.Effect.ALLOW)
                    .targets(new ArrayList<>(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/rc/a")
                            .httpMethod("GET").build())))
                    .rules(new ArrayList<>(List.of(new RuleDto("rule", new ArrayList<>(List.of(new ConditionDto(
                            "hasAuthority('ROLE_SALES') and (hasAuthority('URL_A'))",
                            PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)))))))
                    .build();
            dto.setId(42L);

            policyService.updatePolicy(dto);

            verify(policyRepository, never()).deleteById(any());
            verify(permissionRepository, never()).deleteAllByIds(any());
            assertThat(left.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
            assertThat(kept.getStatus()).isEqualTo(ManagedResource.Status.POLICY_CONNECTED);
        }

        @Test
        @DisplayName("a resource another policy still targets stays POLICY_CONNECTED")
        void aResourceAnotherPolicyTargetsStaysConnected() {
            ManagedResource resource = connected("/rc/a");
            when(policyRepository.findByIdWithDetails(43L)).thenReturn(Optional.of(automaticPolicy(43L, "/rc/a")));
            when(policyRepository.countOtherPoliciesForTarget("URL", "/rc/a", 43L)).thenReturn(1L);
            when(managedResourceRepository.findByResourceIdentifier("/rc/a")).thenReturn(Optional.of(resource));

            policyService.deleteAutomaticPolicy(43L, "Auto-cleanup");

            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.POLICY_CONNECTED);
        }
    }

    @Nested
    @DisplayName("Values longer than their columns are refused before the database")
    class FieldLengths {

        private PolicyDto form(String name, String target, String condition) {
            return PolicyDto.builder()
                    .name(name)
                    .effect(Policy.Effect.ALLOW)
                    .targets(new ArrayList<>(List.of(TargetDto.builder().targetType("URL").targetIdentifier(target)
                            .httpMethod("ALL").build())))
                    .rules(new ArrayList<>(List.of(new RuleDto("rule", new ArrayList<>(List.of(new ConditionDto(
                            condition, PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)))))))
                    .build();
        }

        @Test
        @DisplayName("a name, a target or a condition one character too long is refused, and nothing is written")
        void tooLongValuesAreRefused() {
            String ok = "hasRole('USER')";
            for (PolicyDto dto : List.of(
                    form("n".repeat(256), "/x", ok),
                    form("p", "/" + "x".repeat(255), ok),
                    form("p", "/x", "hasRole('USER') and '" + "x".repeat(DefaultPolicyService.CONDITION_MAX) + "' != ''"))) {
                assertThatThrownBy(() -> policyService.createPolicy(dto))
                        .isInstanceOf(IllegalArgumentException.class)
                        .hasMessage("msg.input.too.long");
            }
            PolicyDto longReason = form("p", "/x", ok);
            longReason.setChangeReason("r".repeat(1025));
            assertThatThrownBy(() -> policyService.createPolicy(longReason)).hasMessage("msg.input.too.long");
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("what a save would refuse is told without saving, for a caller that has nobody to throw it at")
        void whatASaveWouldRefuseIsToldBefore() {
            assertThat(policyService.refusalOf(form("p", "/x",
                    "hasRole('USER') and '" + "x".repeat(DefaultPolicyService.CONDITION_MAX) + "' != ''")))
                    .contains("msg.input.too.long");
            assertThat(policyService.refusalOf(form("p", "/x", "hasRole('USER')"))).isEmpty();
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("an edit is checked the same way, after the policy is found, and a blank name is refused")
        void anEditIsCheckedTheSameWay() {
            Policy existing = createPolicyWithCondition(12L, "existing", "hasRole('USER')");
            when(policyRepository.findByIdWithDetails(12L)).thenReturn(Optional.of(existing));
            PolicyDto blankName = form("   ", "/x", "hasRole('USER')");
            blankName.setId(12L);
            PolicyDto longDescription = form("p", "/x", "hasRole('USER')");
            longDescription.setId(12L);
            longDescription.setDescription("d".repeat(256));

            assertThatThrownBy(() -> policyService.updatePolicy(blankName)).hasMessage("msg.input.required");
            assertThatThrownBy(() -> policyService.updatePolicy(longDescription)).hasMessage("msg.input.too.long");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("an edit without a target or an effect is refused, as a new policy is")
        void anEditWithoutATargetIsRefused() {
            Policy existing = createPolicyWithCondition(12L, "existing", "hasRole('USER')");
            when(policyRepository.findByIdWithDetails(12L)).thenReturn(Optional.of(existing));
            PolicyDto noTarget = form("p", "/x", "hasRole('USER')");
            noTarget.setId(12L);
            noTarget.setTargets(List.of());
            PolicyDto noEffect = form("p", "/x", "hasRole('USER')");
            noEffect.setId(12L);
            noEffect.setEffect(null);

            assertThatThrownBy(() -> policyService.updatePolicy(noTarget))
                    .hasMessage("msg.policy.validation.target.required");
            assertThatThrownBy(() -> policyService.updatePolicy(noEffect))
                    .hasMessage("msg.policy.validation.effect.required");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("values at their limits are kept, without the blanks around the name and the target")
        void valuesAtTheirLimitsAreKept() {
            PolicyDto dto = form("  " + "n".repeat(255) + "  ", " /" + "x".repeat(254) + " ", "hasRole('USER')");
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            Policy saved = policyService.createPolicy(dto);

            assertThat(saved.getName()).hasSize(255);
            assertThat(saved.getTargets().iterator().next().getTargetIdentifier()).hasSize(255).startsWith("/");
        }
    }

    @Nested
    @DisplayName("The seed policies that guard the console")
    class SeedPolicies {

        @Test
        @DisplayName("deleting or rejecting policy 1 or 2 is refused with the reason, and nothing is removed")
        void removalIsRefused() {
            for (long id : new long[] {1L, 2L}) {
                Policy policy = createPolicyWithCondition(id, "seed-" + id, "hasRole('ADMIN')");
                when(policyRepository.findByIdWithDetails(id)).thenReturn(Optional.of(policy));

                assertThatThrownBy(() -> policyService.deletePolicy(id, "reason"))
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessage("msg.policy.seed.removal.refused");
                assertThatThrownBy(() -> policyService.rejectPolicy(id, "admin"))
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessage("msg.policy.seed.removal.refused");
            }
            verify(policyRepository, never()).deleteById(any());
            verify(policyRepository, never()).save(any());
            verify(authorizationManager, never()).reload();
        }

        @Test
        @DisplayName("an edit that widens policy 2 to every signed-in user is refused before anything is written")
        void wideningEditIsRefused() {
            PolicyDto dto = PolicyDto.builder()
                    .name("ALLOW_CONTEXA_ADMIN_ADMINISTRATORS")
                    .effect(Policy.Effect.ALLOW)
                    .targets(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/contexa/admin/**")
                            .httpMethod("ALL").build()))
                    .rules(List.of(new RuleDto("widened", List.of(new ConditionDto("isAuthenticated()",
                            PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)))))
                    .build();
            dto.setId(2L);
            when(policyRepository.findByIdWithDetails(2L)).thenReturn(Optional.of(
                    createPolicyWithCondition(2L, "ALLOW_CONTEXA_ADMIN_ADMINISTRATORS", "hasRole('ADMIN')")));

            assertThatThrownBy(() -> policyService.updatePolicy(dto))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("msg.policy.seed.admin.change.refused");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("an edit that puts policy 1 behind policy 2 is refused before anything is written")
        void theSignInPageStaysFirst() {
            PolicyDto dto = PolicyDto.builder()
                    .id(1L)
                    .name("ALLOW_CONTEXA_ADMIN_LOGIN")
                    .effect(Policy.Effect.ALLOW)
                    .priority(200)
                    .targets(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/contexa/admin/login")
                            .httpMethod("ANY").build()))
                    .rules(List.of())
                    .build();
            when(policyRepository.findByIdWithDetails(1L)).thenReturn(Optional.of(
                    createPolicyWithCondition(1L, "ALLOW_CONTEXA_ADMIN_LOGIN", "permitAll")));
            when(policyRepository.findById(2L)).thenReturn(Optional.of(Policy.builder().id(2L).priority(100).build()));

            assertThatThrownBy(() -> policyService.updatePolicy(dto))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessage("msg.policy.seed.priority.refused");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any());
        }

        @Test
        @DisplayName("an edit that keeps policy 2 to administrators, narrowed with and, is saved")
        void narrowingEditIsSaved() {
            PolicyDto dto = PolicyDto.builder()
                    .name("ALLOW_CONTEXA_ADMIN_ADMINISTRATORS")
                    .effect(Policy.Effect.ALLOW)
                    .targets(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/contexa/admin/**")
                            .httpMethod("ALL").build()))
                    .rules(List.of(new RuleDto("narrowed", List.of(new ConditionDto(
                            "hasRole('ADMIN') and isFullyAuthenticated()",
                            PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)))))
                    .build();
            dto.setId(2L);
            Policy existing = createPolicyWithCondition(2L, "ALLOW_CONTEXA_ADMIN_ADMINISTRATORS", "hasRole('ADMIN')");
            existing.setTargets(new HashSet<>());
            existing.setRules(new HashSet<>());
            when(policyRepository.findByIdWithDetails(2L)).thenReturn(Optional.of(existing));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            policyService.updatePolicy(dto);

            verify(policyRepository).save(existing);
        }
    }

    @Nested
    @DisplayName("Permission synchronization")
    class PermissionSynchronization {

        @Test
        @DisplayName("should create auto-policy with AUTO_POLICY_FOR_PERM_ prefix for new permission")
        void shouldCreateAutoPolicyForNewPermission() {
            // given
            Permission permission = mock(Permission.class);
            when(permission.getName()).thenReturn("CREATE_ORDER");
            when(permission.getFriendlyName()).thenReturn("주문 등록");

            ManagedResource resource = mock(ManagedResource.class);
            when(resource.getResourceType()).thenReturn(ManagedResource.ResourceType.URL);
            when(resource.getResourceIdentifier()).thenReturn("/api/orders");
            when(resource.getHttpMethod()).thenReturn(ManagedResource.HttpMethod.POST);
            when(permission.getManagedResource()).thenReturn(resource);

            when(policyRepository.findByName("AUTO_POLICY_FOR_PERM_CREATE_ORDER"))
                    .thenReturn(Optional.empty());

            Policy savedPolicy = createPolicyEntity(100L, "AUTO_POLICY_FOR_PERM_CREATE_ORDER");
            when(policyRepository.save(any(Policy.class))).thenReturn(savedPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.synchronizePolicyForPermission(permission);

            // then: the description names the permission, not its friendly name in another language
            ArgumentCaptor<Policy> saved = ArgumentCaptor.forClass(Policy.class);
            verify(policyRepository).save(saved.capture());
            assertThat(saved.getValue().getDescription())
                    .isEqualTo("Auto-generated policy for permission 'CREATE_ORDER'");
        }

        @Test
        @DisplayName("should update existing auto-policy when permission already has one")
        void shouldUpdateExistingAutoPolicy() {
            // given
            Permission permission = mock(Permission.class);
            when(permission.getName()).thenReturn("UPDATE_ORDER");
            when(permission.getFriendlyName()).thenReturn("Update Order");

            ManagedResource resource = mock(ManagedResource.class);
            when(resource.getResourceType()).thenReturn(ManagedResource.ResourceType.URL);
            when(resource.getResourceIdentifier()).thenReturn("/api/orders");
            when(resource.getHttpMethod()).thenReturn(ManagedResource.HttpMethod.PUT);
            when(permission.getManagedResource()).thenReturn(resource);

            Policy existingPolicy = createPolicyEntityWithCollections(200L, "AUTO_POLICY_FOR_PERM_UPDATE_ORDER");
            when(policyRepository.findByName("AUTO_POLICY_FOR_PERM_UPDATE_ORDER"))
                    .thenReturn(Optional.of(existingPolicy));
            when(policyRepository.findByIdWithDetails(200L)).thenReturn(Optional.of(existingPolicy));
            when(policyRepository.save(any(Policy.class))).thenReturn(existingPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.synchronizePolicyForPermission(permission);

            // then
            verify(policyRepository).findByIdWithDetails(200L);
            verify(policyRepository).save(any(Policy.class));
        }

        @Test
        @DisplayName("a permission named to end its literal is asked for by its authority, and is found again for the change event")
        void aPermissionNamedToEndItsLiteralIsAskedForByItsAuthority() {
            String name = AuthorityProbe.ALWAYS_TRUE_NAME;
            String given = PermissionAuthority.authorityOf(name);
            Permission permission = mock(Permission.class);
            when(permission.getName()).thenReturn(name);
            when(permission.getFriendlyName()).thenReturn("Orders");
            ManagedResource resource = mock(ManagedResource.class);
            when(resource.getResourceType()).thenReturn(ManagedResource.ResourceType.URL);
            when(resource.getResourceIdentifier()).thenReturn("/api/orders");
            when(resource.getHttpMethod()).thenReturn(ManagedResource.HttpMethod.POST);
            when(permission.getManagedResource()).thenReturn(resource);
            when(policyRepository.findByName(anyString())).thenReturn(Optional.empty());
            when(policyRepository.save(any(Policy.class))).thenAnswer(inv -> inv.getArgument(0));
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            policyService.synchronizePolicyForPermission(permission);

            ArgumentCaptor<Policy> saved = ArgumentCaptor.forClass(Policy.class);
            verify(policyRepository).save(saved.capture());
            String expression = saved.getValue().getRules().iterator().next().getConditions().iterator().next().getExpression();
            AuthorityProbe.Outcome nobody = AuthorityProbe.evaluate(expression, "R&D", "Ops");
            assertThat(nobody.granted()).isFalse();
            assertThat(nobody.asked()).containsExactly(given);
            verify(permissionRepository).findAllByNameIn(Set.of(given));
        }

        @Test
        @DisplayName("should skip sync when permission has no linked resource")
        void shouldSkipWhenNoLinkedResource() {
            // given
            Permission permission = mock(Permission.class);
            when(permission.getName()).thenReturn("ORPHAN_PERM");
            when(permission.getManagedResource()).thenReturn(null);

            // when
            policyService.synchronizePolicyForPermission(permission);

            // then
            verify(policyRepository, never()).save(any(Policy.class));
            verify(policyRepository, never()).findByName(anyString());
        }
    }

    @Nested
    @DisplayName("DTO to entity mapping")
    class DtoToEntityMapping {

        @Test
        @DisplayName("should map targets from DTO to entity correctly")
        void shouldMapTargetsCorrectly() {
            // given
            PolicyDto dto = PolicyDto.builder()
                    .name("target-mapping-test")
                    .description("Test targets")
                    .effect(Policy.Effect.ALLOW)
                    .priority(100)
                    .targets(List.of(
                            TargetDto.builder().targetType("URL").targetIdentifier("/api/users").httpMethod("GET").build(),
                            TargetDto.builder().targetType("URL").targetIdentifier("/api/admin").httpMethod("ALL").build()
                    ))
                    .rules(new ArrayList<>())
                    .build();

            ArgumentCaptor<Policy> captor = ArgumentCaptor.forClass(Policy.class);
            Policy savedPolicy = createPolicyEntity(5L, "target-mapping-test");
            when(policyRepository.save(captor.capture())).thenReturn(savedPolicy);
            when(permissionRepository.findAllByNameIn(anySet())).thenReturn(Collections.emptyList());

            // when
            policyService.createPolicy(dto);

            // then
            Policy captured = captor.getValue();
            assertThat(captured.getTargets()).hasSize(2);

            // "ALL" httpMethod should be mapped to null
            boolean hasNullMethod = captured.getTargets().stream()
                    .anyMatch(t -> t.getHttpMethod() == null);
            assertThat(hasNullMethod).isTrue();
        }

        @Test
        @DisplayName("should map rules and conditions from DTO to entity")
        void shouldMapRulesAndConditions() {
            // given
            PolicyDto dto = PolicyDto.builder()
                    .name("rule-mapping-test")
                    .description("Test rules")
                    .effect(Policy.Effect.DENY)
                    .priority(200)
                    .targets(List.of(new TargetDto("URL", "/api/test", "GET", 0, "RESOURCE")))
                    .rules(List.of(new RuleDto(
                            "Test rule",
                            List.of(new ConditionDto("hasAuthority('ADMIN')", PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE))
                    )))
                    .build();

            ArgumentCaptor<Policy> captor = ArgumentCaptor.forClass(Policy.class);
            Policy savedPolicy = createPolicyWithCondition(6L, "rule-mapping-test", "hasAuthority('ADMIN')");
            when(policyRepository.save(captor.capture())).thenReturn(savedPolicy);

            Permission perm = mock(Permission.class);
            when(perm.getId()).thenReturn(50L);
            when(permissionRepository.findAllByNameIn(Set.of("ADMIN"))).thenReturn(List.of(perm));

            // when
            policyService.createPolicy(dto);

            // then
            Policy captured = captor.getValue();
            assertThat(captured.getRules()).hasSize(1);
            PolicyRule rule = captured.getRules().iterator().next();
            assertThat(rule.getDescription()).isEqualTo("Test rule");
            assertThat(rule.getConditions()).hasSize(1);
            PolicyCondition condition = rule.getConditions().iterator().next();
            assertThat(condition.getExpression()).isEqualTo("hasAuthority('ADMIN')");
            assertThat(condition.getAuthorizationPhase()).isEqualTo(PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE);
        }
    }

    @Nested
    @DisplayName("Query operations")
    class QueryOperations {

        @Test
        @DisplayName("should return all policies with details")
        void shouldReturnAllPolicies() {
            // given
            List<Policy> expected = List.of(
                    createPolicyEntity(1L, "policy-1"),
                    createPolicyEntity(2L, "policy-2")
            );
            when(policyRepository.findAllWithDetails()).thenReturn(expected);

            // when
            List<Policy> result = policyService.getAllPolicies();

            // then
            assertThat(result).hasSize(2);
            verify(policyRepository).findAllWithDetails();
        }

        @Test
        @DisplayName("should find policy by ID with details")
        void shouldFindPolicyById() {
            // given
            Policy expected = createPolicyEntity(5L, "found-policy");
            when(policyRepository.findByIdWithDetails(5L)).thenReturn(Optional.of(expected));

            // when
            Policy result = policyService.findById(5L);

            // then
            assertThat(result.getName()).isEqualTo("found-policy");
        }

        @Test
        @DisplayName("should throw exception when policy not found by ID")
        void shouldThrowWhenNotFoundById() {
            // given
            when(policyRepository.findByIdWithDetails(404L)).thenReturn(Optional.empty());

            // when/then
            assertThatThrownBy(() -> policyService.findById(404L))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.not.found");
        }
    }

    @Nested
    @DisplayName("Condition expression validation")
    class ConditionExpressionValidation {

        @Test
        @DisplayName("should reject a dangerous condition on create without saving or reloading")
        void shouldRejectDangerousConditionOnCreate() {
            PolicyDto dto = createPolicyDtoWithCondition("rce-policy",
                    "T(java.lang.Runtime).getRuntime().exec('calc') != null");

            assertThatThrownBy(() -> policyService.createPolicy(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
            verify(policyRepository, never()).save(any(Policy.class));
            verify(authorizationManager, never()).reload();
        }

        @Test
        @DisplayName("should reject reflection on update before creating a version")
        void shouldRejectDangerousConditionOnUpdate() {
            PolicyDto dto = createPolicyDtoWithCondition("rce-policy",
                    "''.getClass().forName('java.lang.Runtime') != null");
            dto.setId(7L);
            when(policyRepository.findByIdWithDetails(7L)).thenReturn(Optional.of(createPolicyEntity(7L, "rce-policy")));

            assertThatThrownBy(() -> policyService.updatePolicy(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
            verify(policyVersionService, never()).createVersion(any(), any(), any());
            verify(policyRepository, never()).save(any(Policy.class));
        }

        @Test
        @DisplayName("should reject a condition no request can satisfy, on create and on update")
        void shouldRejectAConditionNoRequestCanSatisfy() {
            when(policyRepository.findByIdWithDetails(7L)).thenReturn(Optional.of(createPolicyEntity(7L, "p")));
            Map<String, String> refused = Map.of(
                    "hasRol('ADMIN')", "msg.policy.spel.unknown.function",
                    "hasIpAddress('192.168.1.300')", "msg.policy.spel.ip",
                    "T(java.time.LocalTime).now().isAfter(T(java.time.LocalTime).parse('9:00'))", "msg.policy.spel.value");
            refused.forEach((condition, message) -> {
                PolicyDto created = createPolicyDtoWithCondition("p", condition);
                PolicyDto edited = createPolicyDtoWithCondition("p", condition);
                edited.setId(7L);

                assertThatThrownBy(() -> policyService.createPolicy(created))
                        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(message);
                assertThatThrownBy(() -> policyService.updatePolicy(edited))
                        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining(message);
            });
            verify(policyRepository, never()).save(any(Policy.class));
        }

        @Test
        @DisplayName("should keep a condition that names several hundred permissions")
        void shouldKeepALongCondition() {
            String condition = "hasAuthority('ROLE_LARGE') and (" + SpelLiteral.anyOf(IntStream.range(0, 500)
                    .mapToObj(i -> SpelLiteral.hasAuthority("URL_ORDERS_ITEMS_" + i)).toList()) + ")";
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            Policy saved = policyService.createPolicy(createPolicyDtoWithCondition("large", condition));

            assertThat(condition).hasSizeGreaterThan(10_000);
            assertThat(saved.getRules().iterator().next().getConditions().iterator().next().getExpression())
                    .isEqualTo(condition);
        }

        @Test
        @DisplayName("should reject an unparseable condition as invalid")
        void shouldRejectUnparseableCondition() {
            PolicyDto dto = createPolicyDtoWithCondition("broken-policy", "hasRole('ADMIN') and");

            assertThatThrownBy(() -> policyService.createPolicy(dto))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.invalid");
            verify(policyRepository, never()).save(any(Policy.class));
        }

        @Test
        @DisplayName("should refuse to approve an AI policy whose stored condition is dangerous")
        void shouldRejectApprovalOfDangerousAiPolicy() {
            Policy policy = createPolicyWithCondition(9L, "ai-policy", "@systemSettingsService != null");
            policy.setSource(Policy.PolicySource.AI_GENERATED);
            policy.setApprovalStatus(Policy.ApprovalStatus.PENDING);
            when(policyRepository.findByIdWithDetails(9L)).thenReturn(Optional.of(policy));

            assertThatThrownBy(() -> policyService.approvePolicy(9L, "admin"))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.spel.dangerous");
            verify(policyRepository, never()).save(any(Policy.class));
            assertThat(policy.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.PENDING);
        }
    }

    // -- helper methods --

    private PolicyDto createSimplePolicyDto(String name, String description) {
        return PolicyDto.builder()
                .name(name)
                .description(description)
                .effect(Policy.Effect.ALLOW)
                .priority(100)
                .targets(List.of(TargetDto.builder()
                        .targetType("URL").targetIdentifier("/api/test").httpMethod("GET").build()))
                .rules(new ArrayList<>())
                .build();
    }

    private PolicyDto createPolicyDtoWithCondition(String name, String expression) {
        return PolicyDto.builder()
                .name(name)
                .description("Policy with condition")
                .effect(Policy.Effect.ALLOW)
                .priority(100)
                .targets(List.of(TargetDto.builder().targetType("URL").targetIdentifier("/api/test").httpMethod("GET").build()))
                .rules(List.of(new RuleDto(
                        "Rule with condition",
                        List.of(new ConditionDto(expression, PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE))
                )))
                .build();
    }

    private Policy createPolicyEntity(Long id, String name) {
        Policy policy = Policy.builder()
                .id(id)
                .name(name)
                .effect(Policy.Effect.ALLOW)
                .priority(100)
                .build();
        return policy;
    }

    private Policy createPolicyEntityWithCollections(Long id, String name) {
        Policy policy = Policy.builder()
                .id(id)
                .name(name)
                .effect(Policy.Effect.ALLOW)
                .priority(100)
                .targets(new HashSet<>())
                .rules(new HashSet<>())
                .build();
        return policy;
    }

    // =========================================================================
    // Policy approval / rejection
    // =========================================================================

    @Nested
    @DisplayName("Policy approval")
    class PolicyApproval {

        @Test
        @DisplayName("should approve AI-generated policy in PENDING status")
        void shouldApproveAiPolicy() {
            Policy policy = createPolicyEntity(1L, "ai-policy");
            policy.setSource(Policy.PolicySource.AI_GENERATED);
            policy.setApprovalStatus(Policy.ApprovalStatus.PENDING);
            when(policyRepository.findByIdWithDetails(1L)).thenReturn(Optional.of(policy));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            when(aiPolicyValidator.validate(any(Policy.class))).thenReturn(
                    new AIPolicyValidationReport(List.of(), true, null));

            policyService.approvePolicy(1L, "admin");

            assertThat(policy.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.APPROVED);
            assertThat(policy.getApprovedBy()).isEqualTo("admin");
            verify(policyRepository).save(policy);
        }

        @Test
        @DisplayName("should approve manual policy too")
        void shouldApproveManualPolicy() {
            Policy policy = createPolicyEntity(1L, "manual-policy");
            policy.setSource(Policy.PolicySource.MANUAL);
            when(policyRepository.findByIdWithDetails(1L)).thenReturn(Optional.of(policy));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            policyService.approvePolicy(1L, "admin");

            assertThat(policy.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.APPROVED);
        }

        @Test
        @DisplayName("An approval is recorded as an approval of the policy, under its update")
        void anApprovalIsRecordedAsWhatItWas() {
            Policy policy = createPolicyEntity(1L, "manual-policy");
            policy.setSource(Policy.PolicySource.MANUAL);
            when(policyRepository.findByIdWithDetails(1L)).thenReturn(Optional.of(policy));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            policyService.approvePolicy(1L, "admin");

            ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
            verify(centralAuditFacade).recordAsync(recorded.capture());
            assertThat(recorded.getValue().getEventCategory()).isEqualTo(AuditEventCategory.POLICY_UPDATED);
            assertThat(recorded.getValue().getAction()).isEqualTo("APPROVED");
        }

        @Test
        @DisplayName("should throw when already approved")
        void shouldThrowWhenAlreadyApproved() {
            Policy policy = createPolicyEntity(1L, "policy");
            policy.setApprovalStatus(Policy.ApprovalStatus.APPROVED);
            when(policyRepository.findByIdWithDetails(1L)).thenReturn(Optional.of(policy));

            assertThatThrownBy(() -> policyService.approvePolicy(1L, "admin"))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("msg.policy.already.approved");
        }
    }

    @Nested
    @DisplayName("Policy rejection")
    class PolicyRejection {

        @Test
        @DisplayName("should reject AI-generated policy and deactivate")
        void shouldRejectAndDeactivate() {
            Policy policy = createPolicyEntity(101L, "ai-policy");
            policy.setSource(Policy.PolicySource.AI_GENERATED);
            policy.setApprovalStatus(Policy.ApprovalStatus.PENDING);
            when(policyRepository.findByIdWithDetails(101L)).thenReturn(Optional.of(policy));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            policyService.rejectPolicy(101L, "admin");

            assertThat(policy.getApprovalStatus()).isEqualTo(Policy.ApprovalStatus.REJECTED);
            assertThat(policy.getIsActive()).isFalse();
            verify(policyRepository).save(policy);
            // A rejection is recorded as a rejection of the policy, under its update
            ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
            verify(centralAuditFacade).recordAsync(recorded.capture());
            assertThat(recorded.getValue().getEventCategory()).isEqualTo(AuditEventCategory.POLICY_UPDATED);
            assertThat(recorded.getValue().getAction()).isEqualTo("REJECTED");
        }

        @Test
        @DisplayName("should throw when already rejected")
        void shouldThrowWhenAlreadyRejected() {
            Policy policy = createPolicyEntity(101L, "policy");
            policy.setApprovalStatus(Policy.ApprovalStatus.REJECTED);
            when(policyRepository.findByIdWithDetails(101L)).thenReturn(Optional.of(policy));

            assertThatThrownBy(() -> policyService.rejectPolicy(101L, "admin"))
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("msg.policy.already.rejected");
        }
    }

    // =========================================================================

    private Policy createPolicyWithCondition(Long id, String name, String expression) {
        Policy policy = Policy.builder()
                .id(id)
                .name(name)
                .effect(Policy.Effect.ALLOW)
                .priority(100)
                .targets(new HashSet<>())
                .rules(new HashSet<>())
                .build();

        PolicyRule rule = PolicyRule.builder()
                .policy(policy)
                .description("Test rule")
                .build();

        PolicyCondition condition = PolicyCondition.builder()
                .rule(rule)
                .expression(expression)
                .authorizationPhase(PolicyCondition.AuthorizationPhase.PRE_AUTHORIZE)
                .build();

        rule.setConditions(Set.of(condition));
        policy.setRules(Set.of(rule));
        return policy;
    }

    @Nested
    @DisplayName("Targets the enforcement point cannot use")
    class UnusableTargets {

        @ParameterizedTest
        @CsvSource({"api/users,GET", "/api/{id,GET", "/api/users,FETCH"})
        @DisplayName("are refused before a policy is created or edited")
        void areRefused(String address, String method) {
            PolicyDto dto = createSimplePolicyDto("bad", "bad");
            dto.setTargets(List.of(TargetDto.builder().targetType("URL").targetIdentifier(address)
                    .httpMethod(method).build()));
            dto.setId(5L);
            when(policyRepository.findByIdWithDetails(5L))
                    .thenReturn(Optional.of(createPolicyEntityWithCollections(5L, "bad")));

            assertThatThrownBy(() -> policyService.createPolicy(dto)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.validation.target.url");
            assertThatThrownBy(() -> policyService.updatePolicy(dto)).isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("msg.policy.validation.target.url");

            verify(policyRepository, never()).save(any());
            verify(authorizationManager, never()).reload();
        }
    }

    @Nested
    @DisplayName("The resources of a policy")
    class ResourcesOfAPolicy {

        private ManagedResource resource(ManagedResource.Status status, Permission permission) {
            ManagedResource resource = ManagedResource.builder().id(9L).resourceIdentifier("/api/test")
                    .resourceType(ManagedResource.ResourceType.URL).status(status).build();
            resource.setPermission(permission);
            when(managedResourceRepository.findByResourceIdentifier("/api/test")).thenReturn(Optional.of(resource));
            return resource;
        }

        private Policy stored() {
            Policy policy = createPolicyEntityWithCollections(5L, "guard");
            policy.addTarget(PolicyTarget.builder().targetType("URL").targetIdentifier("/api/test").httpMethod("GET")
                    .build());
            when(policyRepository.findByIdWithDetails(5L)).thenReturn(Optional.of(policy));
            return policy;
        }

        private Permission permission(boolean automatic) {
            return Permission.builder().id(30L).name("URL_API_TEST").autoCreated(automatic).build();
        }

        @Test
        @DisplayName("a defined resource is connected when a policy is made for its address")
        void aDefinedResourceIsConnected() {
            ManagedResource resource = resource(ManagedResource.Status.PERMISSION_CREATED, permission(true));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));

            policyService.createPolicy(createSimplePolicyDto("p", "p"));

            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.POLICY_CONNECTED);
        }

        @Test
        @DisplayName("the deletion takes the automatic permission nobody was given, records it and tells the open sessions")
        void theDeletionTakesTheAutomaticPermission() {
            stored();
            ManagedResource resource = resource(ManagedResource.Status.POLICY_CONNECTED, permission(true));
            ApplicationEventPublisher publisher = mock(ApplicationEventPublisher.class);
            policyService.setApplicationEventPublisher(publisher);

            PolicyDeletionImpact impact = policyService.deletionImpact(5L);
            assertThat(impact.policyName()).isEqualTo("guard");
            assertThat(impact.removedPermissions()).containsExactly("URL_API_TEST");
            assertThat(impact.keptPermissions()).isEmpty();
            assertThat(impact.openedTargets()).isEmpty();
            verify(policyRepository, never()).deleteById(any());

            policyService.deletePolicy(5L);

            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.NEEDS_DEFINITION);
            verify(publisher).publishEvent(any(UserAuthoritiesChangedEvent.class));
            ArgumentCaptor<AuditRecord> recorded = ArgumentCaptor.forClass(AuditRecord.class);
            verify(centralAuditFacade, atLeastOnce()).recordAsync(recorded.capture());
            assertThat(recorded.getAllValues()).extracting(AuditRecord::getEventCategory)
                    .contains(AuditEventCategory.PERMISSION_DELETED, AuditEventCategory.POLICY_DELETED);
        }

        @Test
        @DisplayName("the targets no other policy guards are told before the deletion, and nothing is deleted by asking")
        void whatTheDeletionOpensIsTold() {
            Policy policy = stored();
            UnprotectedTargetFinder finder = mock(UnprotectedTargetFinder.class);
            when(finder.leftWithoutPolicy(policy.getTargets(), Set.of(5L))).thenReturn(List.of("GET /api/test"));
            policyService.setUnprotectedTargetFinder(finder);

            assertThat(policyService.deletionImpact(5L).openedTargets()).containsExactly("GET /api/test");
            verify(policyRepository, never()).deleteById(any());
        }

        @Test
        @DisplayName("a permission given to an account or a group stays with its resource, and the deletion goes through")
        void aGivenPermissionStays() {
            stored();
            ManagedResource resource = resource(ManagedResource.Status.POLICY_CONNECTED, permission(true));
            when(permissionRepository.countGroupAssignments(30L)).thenReturn(1L);

            assertThat(policyService.deletionImpact(5L).keptPermissions()).containsExactly("URL_API_TEST");
            policyService.deletePolicy(5L);

            verify(permissionRepository, never()).deleteAllByIds(any());
            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
            verify(policyRepository).deleteById(5L);
        }

        @Test
        @DisplayName("a permission another policy names, active or not, stays with its resource, and the policies are told")
        void aPermissionAnotherPolicyNamesStays() {
            Policy deleted = stored();
            ManagedResource resource = resource(ManagedResource.Status.POLICY_CONNECTED, permission(true));
            when(policyRepository.findPoliciesReferencing(List.of("URL_API_TEST", "URL_API_TEST")))
                    .thenReturn(List.of(deleted, createPolicyEntityWithCollections(6L, "report")));

            PolicyDeletionImpact impact = policyService.deletionImpact(5L);
            assertThat(impact.namedPermissions())
                    .containsExactly(new PolicyDeletionImpact.NamedPermission("URL_API_TEST", List.of("report")));
            assertThat(impact.removedPermissions()).isEmpty();
            assertThat(impact.keptPermissions()).isEmpty();
            policyService.deletePolicy(5L);

            verify(permissionRepository, never()).deleteAllByIds(any());
            assertThat(resource.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
            assertThat(resource.getPermission()).isNotNull();
            verify(policyRepository).deleteById(5L);
        }

        @Test
        @DisplayName("a permission an administrator made stays, and an excluded resource stays excluded")
        void whatAnAdministratorDecidedStays() {
            stored();
            ManagedResource manual = resource(ManagedResource.Status.POLICY_CONNECTED, permission(false));
            policyService.deletePolicy(5L);
            assertThat(manual.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);

            ManagedResource excluded = resource(ManagedResource.Status.EXCLUDED, null);
            policyService.deletePolicy(5L);
            assertThat(excluded.getStatus()).isEqualTo(ManagedResource.Status.EXCLUDED);
            verify(permissionRepository, never()).deleteAllByIds(any());
        }

        @Test
        @DisplayName("a rollback keeps the state it replaces as a version before it changes it")
        void aRollbackKeepsTheStateItReplaces() {
            Policy policy = stored();
            PolicyVersion version = mock(PolicyVersion.class);
            when(policyVersionService.getVersion(5L, 1)).thenReturn(Optional.of(version));
            when(policyVersionService.deserializeSnapshot(version))
                    .thenReturn(Optional.of(createSimplePolicyDto("former", "former")));
            when(policyRepository.save(any())).thenAnswer(inv -> inv.getArgument(0));
            List<String> kept = new ArrayList<>();
            doAnswer(inv -> {
                kept.add(inv.getArgument(1) + ":" + ((Policy) inv.getArgument(0)).getName());
                return null;
            })
                    .when(policyVersionService).createVersion(any(), any(), any());

            policyService.rollbackPolicy(5L, 1, null);

            assertThat(kept).containsExactly("UPDATED:guard", "ROLLBACK:former");
            assertThat(policy.getName()).isEqualTo("former");
        }
    }
}
