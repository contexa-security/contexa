package io.contexa.contexacore.std.components.prompt.governance;

import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceBudgetProfileRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceChangeRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceEvaluationRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceModelCompatibilityRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceRegistryRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceReleaseApprovalRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceReleaseWorkflowRecord;
import io.contexa.contexacore.domain.entity.prompt.PromptGovernanceRollbackRecord;
import io.contexa.contexacore.repository.prompt.PromptGovernanceBudgetProfileRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceChangeRecordRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceEvaluationRecordRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceModelCompatibilityRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceRegistryRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceReleaseApprovalRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceReleaseWorkflowRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceRollbackRecordRepository;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleCatalog;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleState;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The release gate's transitions in the canonical states. A receipt names the previous state canonically, as its
 * target. A bundle the gate activates is the one
 * active release of its scope, prompt key and template: the active releases it replaces become DEPRECATED, each with
 * its workflow record and without a rollback (DEPRECATED is entered when another bundle becomes ACTIVE). An explicit
 * deprecation needs another active release in the bundle's place and no rollback target of its own, and the only active
 * release is not deprecated; rolling back is the rollback service's.
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
class PromptGovernanceReleaseGateStatesTest {

    private static final String SCOPE = PromptGovernanceRegistryService.PLATFORM_GLOBAL_SCOPE;
    private static final String KEY = "cortex.security-decision";
    private static final String TEMPLATE = "SecurityDecisionStandard";
    private static final String CONTRACT = "CORTEX_PROMPT_CONTRACT_V3";
    /** The bundle a transition releases, the one whose manifest the build ships. */
    private static final String RELEASED = "2026.11.16-v1.0";
    private static final String V19 = "2026.10.16-v19.18";
    private static final String V19_OLDER = "2026.10.15-v19.17";

    @Mock
    private PromptGovernanceLifecycleLedgerService lifecycleLedgerService;
    @Mock
    private PromptGovernanceRegistryRepository registryRepository;
    @Mock
    private PromptGovernanceChangeRecordRepository changeRepository;
    @Mock
    private PromptGovernanceEvaluationRecordRepository evaluationRepository;
    @Mock
    private PromptGovernanceReleaseApprovalRepository releaseApprovalRepository;
    @Mock
    private PromptGovernanceRollbackRecordRepository rollbackRepository;
    @Mock
    private PromptGovernanceReleaseWorkflowRepository workflowRepository;
    @Mock
    private PromptGovernanceModelCompatibilityRepository modelCompatibilityRepository;
    @Mock
    private PromptGovernanceBudgetProfileRepository budgetProfileRepository;

    private PromptGovernanceReleaseGateService service;

    @BeforeEach
    void setUp() {
        service = new PromptGovernanceReleaseGateService(lifecycleLedgerService, registryRepository, changeRepository,
                evaluationRepository, releaseApprovalRepository, rollbackRepository, workflowRepository,
                modelCompatibilityRepository, budgetProfileRepository);
        when(workflowRepository.save(any(PromptGovernanceReleaseWorkflowRecord.class)))
                .thenAnswer(invocation -> invocation.getArgument(0));
    }

    @Test
    @DisplayName("The receipt names the previous state in the canonical vocabulary")
    void theReceiptNamesThePreviousStateInTheCanonicalVocabulary() {
        records("PRODUCTION", true);

        PromptGovernanceReleaseGateService.ReleaseTransitionReceipt receipt = transition(RELEASED,
                PromptBundleState.CANARY);

        // The receipt used to name the stored value (PRODUCTION here) beside a canonical target.
        assertThat(receipt.applied()).isTrue();
        assertThat(receipt.previousReleaseStatus()).isEqualTo("ACTIVE");
        assertThat(receipt.targetReleaseStatus()).isEqualTo("CANARY");
    }

    @Test
    @DisplayName("An activation deprecates the other active releases of its scope key and template")
    void anActivationDeprecatesTheOtherActiveReleasesOfItsScopeKeyAndTemplate() {
        PromptGovernanceRegistryRecord activated = records("CANARY", true);
        PromptGovernanceRegistryRecord v19 = row(V19, "ACTIVE", TEMPLATE);
        PromptGovernanceRegistryRecord older = row(V19_OLDER, "PRODUCTION", TEMPLATE);
        PromptGovernanceRegistryRecord otherTemplate = row("2026.10.14-v19.13", "ACTIVE", "OtherTemplate");
        PromptGovernanceRegistryRecord deprecated = row("2026.10.13-v19.9", "DEPRECATED", TEMPLATE);
        scope(activated, v19, older, otherTemplate, deprecated);

        PromptGovernanceReleaseGateService.ReleaseTransitionReceipt receipt = transition(RELEASED,
                PromptBundleState.ACTIVE);

        assertThat(receipt.applied()).isTrue();
        assertThat(activated.getReleaseStatus()).isEqualTo("ACTIVE");
        assertThat(v19.getReleaseStatus()).isEqualTo("DEPRECATED");
        assertThat(older.getReleaseStatus()).isEqualTo("DEPRECATED");
        assertThat(otherTemplate.getReleaseStatus()).isEqualTo("ACTIVE");
        assertThat(deprecated.getReleaseStatus()).isEqualTo("DEPRECATED");
        verify(registryRepository).save(v19);
        verify(registryRepository).save(older);
        verify(registryRepository, never()).save(otherTemplate);
        verify(registryRepository, never()).save(deprecated);
        ArgumentCaptor<PromptGovernanceReleaseWorkflowRecord> workflows =
                ArgumentCaptor.forClass(PromptGovernanceReleaseWorkflowRecord.class);
        verify(workflowRepository, atLeastOnce()).save(workflows.capture());
        List<PromptGovernanceReleaseWorkflowRecord> superseded = workflows.getAllValues().stream()
                .filter(workflow -> !RELEASED.equals(workflow.getPromptVersion())).toList();
        assertThat(superseded).extracting(PromptGovernanceReleaseWorkflowRecord::getPromptVersion,
                        PromptGovernanceReleaseWorkflowRecord::getCurrentReleaseStatus,
                        PromptGovernanceReleaseWorkflowRecord::getTargetReleaseStatus,
                        PromptGovernanceReleaseWorkflowRecord::getGateState)
                .containsExactlyInAnyOrder(tuple(V19, "ACTIVE", "DEPRECATED", "SUPERSEDED"),
                        tuple(V19_OLDER, "ACTIVE", "DEPRECATED", "SUPERSEDED"));
        assertThat(superseded).allMatch(workflow -> workflow.getRationale().contains(RELEASED));
        // The replaced releases are not rolled back: only the activated release's own rollback state is written.
        verify(rollbackRepository, times(1)).save(any(PromptGovernanceRollbackRecord.class));
        verify(releaseApprovalRepository, times(1)).save(any(PromptGovernanceReleaseApprovalRecord.class));
    }

    @Test
    @DisplayName("A refused activation deprecates nothing")
    void aRefusedActivationDeprecatesNothing() {
        PromptGovernanceRegistryRecord activated = records("CANARY", false);
        PromptGovernanceRegistryRecord v19 = row(V19, "ACTIVE", TEMPLATE);
        scope(activated, v19);

        PromptGovernanceReleaseGateService.ReleaseTransitionReceipt receipt = transition(RELEASED,
                PromptBundleState.ACTIVE);

        assertThat(receipt.applied()).isFalse();
        assertThat(v19.getReleaseStatus()).isEqualTo("ACTIVE");
        verify(registryRepository, never()).save(any(PromptGovernanceRegistryRecord.class));
    }

    @Test
    @DisplayName("A bundle another active release replaces is deprecated without a rollback target of its own")
    void aBundleAnotherActiveReleaseReplacesIsDeprecatedWithoutARollbackTargetOfItsOwn() {
        PromptGovernanceRegistryRecord v19 = release(V19, "ACTIVE", null);
        PromptGovernanceRegistryRecord v20 = row(RELEASED, "ACTIVE", TEMPLATE);
        scope(v19, v20);

        PromptGovernanceReleaseGateService.ReleaseGateTarget assessed = service.assessPromptRelease(SCOPE, KEY, V19)
                .targets().stream().filter(target -> "DEPRECATED".equals(target.targetState())).findFirst()
                .orElseThrow();
        PromptGovernanceReleaseGateService.ReleaseTransitionReceipt receipt = transition(V19,
                PromptBundleState.DEPRECATED);

        // A deprecation used to be the bundle's own rollback execution: ROLLBACK_TARGET_MISSING without one.
        assertThat(assessed.ready()).isTrue();
        assertThat(receipt.applied()).isTrue();
        assertThat(receipt.blockers()).isEmpty();
        assertThat(receipt.gateState()).isEqualTo("SUPERSEDED").isEqualTo(assessed.gateState());
        assertThat(v19.getReleaseStatus()).isEqualTo("DEPRECATED");
        assertThat(v20.getReleaseStatus()).isEqualTo("ACTIVE");
        verify(rollbackRepository, never()).save(any(PromptGovernanceRollbackRecord.class));
        ArgumentCaptor<PromptGovernanceReleaseApprovalRecord> approval =
                ArgumentCaptor.forClass(PromptGovernanceReleaseApprovalRecord.class);
        verify(releaseApprovalRepository).save(approval.capture());
        assertThat(approval.getValue().getApprovalState()).isEqualTo("APPROVED");
        assertThat(approval.getValue().getReleaseStatus()).isEqualTo("DEPRECATED");
    }

    @Test
    @DisplayName("The only active release is not deprecated")
    void theOnlyActiveReleaseIsNotDeprecated() {
        PromptGovernanceRegistryRecord v19 = release(V19, "ACTIVE", V19_OLDER);
        scope(v19, row(V19_OLDER, "DEPRECATED", TEMPLATE), row("2026.10.14-v19.13", "ACTIVE", "OtherTemplate"));

        PromptGovernanceReleaseGateService.ReleaseTransitionReceipt receipt = transition(V19,
                PromptBundleState.DEPRECATED);

        // A declared rollback target used to let the only active release go, and none was left to run.
        assertThat(receipt.applied()).isFalse();
        assertThat(receipt.blockers()).hasSize(1);
        assertThat(receipt.blockers().get(0)).startsWith("NO_OTHER_ACTIVE_RELEASE");
        assertThat(v19.getReleaseStatus()).isEqualTo("ACTIVE");
        verify(registryRepository, never()).save(any(PromptGovernanceRegistryRecord.class));
    }

    private PromptGovernanceReleaseGateService.ReleaseTransitionReceipt transition(String version,
                                                                                  PromptBundleState target) {
        return service.transitionPromptRelease(SCOPE, KEY, version, target, "operator-b", "N-GOV-5 test",
                "OSS_OPERATOR_API");
    }

    private void scope(PromptGovernanceRegistryRecord... rows) {
        when(registryRepository.findByRegistryScopeAndPromptKeyOrderByUpdatedAtDesc(SCOPE, KEY))
                .thenReturn(List.of(rows));
    }

    private static PromptGovernanceRegistryRecord row(String version, String releaseStatus, String templateKey) {
        return PromptGovernanceRegistryRecord.builder().registryScope(SCOPE).promptKey(KEY).templateKey(templateKey)
                .promptVersion(version).contractVersion(CONTRACT)
                .promptArtifactHashSha256("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
                .releaseStatus(releaseStatus).owner("contexa-cortex-core").changeSummary("summary")
                .templateClassName("SecurityDecisionStandardPromptTemplate").registrationSource("test").build();
    }

    /** A release with its change record only, and the rollback target its row declares (none when null). */
    private PromptGovernanceRegistryRecord release(String version, String releaseStatus, String rollbackTarget) {
        PromptGovernanceRegistryRecord record = row(version, releaseStatus, TEMPLATE);
        record.setRollbackPromptVersion(rollbackTarget);
        when(registryRepository.findFirstByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE, KEY,
                version)).thenReturn(Optional.of(record));
        when(changeRepository.findFirstByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE, KEY,
                version)).thenReturn(Optional.of(PromptGovernanceChangeRecord.builder().promptKey(KEY)
                .promptVersion(version).build()));
        return record;
    }

    /** The v20 release with the evidence a canary and an activation need (budget profiles when asked). */
    private PromptGovernanceRegistryRecord records(String releaseStatus, boolean budgetProfiles) {
        PromptGovernanceRegistryRecord record = release(RELEASED, releaseStatus, V19);
        record.setReleaseApprovalReference("P8-GATE-1");
        when(modelCompatibilityRepository.findByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE,
                KEY, RELEASED)).thenReturn(List.of(PromptGovernanceModelCompatibilityRecord.builder().registryScope(SCOPE)
                .promptKey(KEY).promptVersion(RELEASED).modelProfileKey("MODEL_COMPATIBLE_OPENAI_ANTHROPIC_GEMINI")
                .profileCategory("PROVIDER_COMPATIBILITY").providerScope("OPENAI|ANTHROPIC|GEMINI")
                .compatibilityState("DECLARED_NOT_VERIFIED").tokenCountingPolicyKey("MODEL_AWARE_TOKEN_COUNTING_V1")
                .cachePolicyKey("STRUCTURED_PROMPT_CACHE_BY_REQUEST_AND_BUDGET_V1")
                .compactionPolicyKey("LOSSLESS_PROMPT_OPTIMIZATION_V1").registrationSource("test").build()));
        when(budgetProfileRepository.findByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE, KEY,
                RELEASED)).thenReturn(budgetProfiles ? List.of(PromptGovernanceBudgetProfileRecord.builder()
                .registryScope(SCOPE).promptKey(KEY).promptVersion(RELEASED)
                .budgetProfileKey("CORTEX_L1_INTERACTIVE_STRICT").maxInputTokens(4200).budgetState("DECLARED_IMPORTED")
                .tokenCountingPolicyKey("MODEL_AWARE_TOKEN_COUNTING_V1")
                .cachePolicyKey("STRUCTURED_PROMPT_CACHE_BY_REQUEST_AND_BUDGET_V1").cachePolicyState("DECLARED")
                .compactionPolicyKey("LOSSLESS_PROMPT_OPTIMIZATION_V1").compactionPolicyState("DECLARED")
                .registrationSource("test").build()) : List.of());
        when(evaluationRepository.findFirstByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE, KEY,
                RELEASED)).thenReturn(Optional.of(PromptGovernanceEvaluationRecord.builder()
                .evaluationReference("P8-GATE-1").evaluationState("PASSED").empiricalEvidenceState("SATISFIED")
                .tevvGateState("READY_FOR_PRODUCTION").promptInjectionState("PASSED").latencyGateState("PASSED")
                .costGateState("PASSED").bundleHash(PromptBundleCatalog.shared().find(KEY, RELEASED).orElseThrow()
                        .bundleHash()).runReference("protocol-4e311e2c").build()));
        when(releaseApprovalRepository
                .findFirstByRegistryScopeAndPromptKeyAndTemplateKeyAndPromptVersionAndContractVersionOrderByUpdatedAtDesc(
                        SCOPE, KEY, TEMPLATE, RELEASED, CONTRACT))
                .thenReturn(Optional.of(PromptGovernanceReleaseApprovalRecord.builder().approvalState("APPROVED")
                        .approvedBy("operator-a").build()));
        when(rollbackRepository.findFirstByRegistryScopeAndPromptKeyAndPromptVersionOrderByUpdatedAtDesc(SCOPE, KEY,
                RELEASED)).thenReturn(Optional.of(PromptGovernanceRollbackRecord.builder()
                .rollbackTargetPromptVersion(V19).rollbackReadinessState("READY").build()));
        return record;
    }
}
