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
package io.contexa.autoconfigure.iam.admin;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDocument;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.std.components.prompt.version.PromptAssembler;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionInUse;
import io.contexa.contexacore.std.components.prompt.version.VersionedPrompt;
import io.contexa.contexacore.std.components.prompt.version.VersionedPrompts;
import io.contexa.contexacore.std.llm.model.DynamicModelRegistry;
import io.contexa.contexacore.std.llm.model.ModelDescriptor;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.repository.prompt.PromptGovernanceBudgetProfileRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceChangeRecordRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceEvaluationRecordRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceModelCompatibilityRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceRegistryRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceReleaseApprovalRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceReleaseWorkflowRepository;
import io.contexa.contexacore.repository.prompt.PromptGovernanceRollbackRecordRepository;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelector;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionStore;
import io.contexa.contexaiam.admin.promptquality.version.AuditLogPromptVersionAudit;
import io.contexa.contexaiam.admin.promptquality.version.JdbcPromptVersionStore;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionAudit;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionFolderScanner;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionResolver;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionLengthLimits;
import io.contexa.contexaiam.admin.promptquality.version.PromptVersionService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.JdbcTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The versions of the database are wired in every installation with the console's database: the version
 * service, the store the engine reads (the database before the product documents), the resolver as the decision's
 * selector whatever {@code prompt-bundle.selector} says, the audit log and the start of a node after the registry's;
 * the document folder only with {@code contexa.prompt.versions.directory}. Without the console's database none is.
 */
class PromptVersionAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PromptVersionAutoConfiguration.class))
            .withBean("contexaJdbcTemplate", JdbcTemplate.class, () -> mock(JdbcTemplate.class))
            .withBean("contexaObjectMapper", JsonMapper.class, ContexaJsonMappers::mapper);

    /** With the prompt governance: its registry and its repositories, as {@link PromptGovernanceAutoConfigurationTest}. */
    private final ApplicationContextRunner withGovernance = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(PromptVersionAutoConfiguration.class,
                    PromptGovernanceAutoConfiguration.class))
            .withBean("contexaJdbcTemplate", JdbcTemplate.class, () -> mock(JdbcTemplate.class))
            .withBean("contexaObjectMapper", JsonMapper.class, ContexaJsonMappers::mapper)
            .withBean(PromptGovernanceRegistryRepository.class, () -> mock(PromptGovernanceRegistryRepository.class))
            .withBean(PromptGovernanceChangeRecordRepository.class, () -> mock(PromptGovernanceChangeRecordRepository.class))
            .withBean(PromptGovernanceEvaluationRecordRepository.class,
                    () -> mock(PromptGovernanceEvaluationRecordRepository.class))
            .withBean(PromptGovernanceReleaseApprovalRepository.class,
                    () -> mock(PromptGovernanceReleaseApprovalRepository.class))
            .withBean(PromptGovernanceReleaseWorkflowRepository.class,
                    () -> mock(PromptGovernanceReleaseWorkflowRepository.class))
            .withBean(PromptGovernanceRollbackRecordRepository.class,
                    () -> mock(PromptGovernanceRollbackRecordRepository.class))
            .withBean(PromptGovernanceModelCompatibilityRepository.class,
                    () -> mock(PromptGovernanceModelCompatibilityRepository.class))
            .withBean(PromptGovernanceBudgetProfileRepository.class,
                    () -> mock(PromptGovernanceBudgetProfileRepository.class));

    @Test
    @DisplayName("The versions are wired and the folder is not read without its setting")
    void theVersionsAreWiredAndTheFolderIsNotReadWithoutItsSetting() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(PromptVersionService.class);
            // One length limit for every save, on the screen and from the folder.
            assertThat(context).hasSingleBean(PromptVersionLengthLimits.class);
            assertThat(context.getBean(PromptVersionStore.class)).isInstanceOf(JdbcPromptVersionStore.class);
            assertThat(context.getBean(PromptBundleSelector.class)).isInstanceOf(PromptVersionResolver.class);
            // Without the audit facade nothing records; the runner still starts the versions.
            assertThat(context.getBean(PromptVersionAudit.class)).isNotInstanceOf(AuditLogPromptVersionAudit.class);
            assertThat(context.getBean("contexaPromptVersionStartupRunner")).isInstanceOf(ApplicationRunner.class);
            assertThat(context).doesNotHaveBean(PromptVersionFolderScanner.class);
        });
    }

    /**
     * The eight prompts other than the security decision run from their versions: the version service
     * registers their product documents after the security decision's, and their calls read the version in use.
     */
    @Test
    @DisplayName("The eight other prompts are versioned beside the security decision")
    void theEightOtherPromptsAreVersionedBesideTheSecurityDecision() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(VersionedPrompts.class).prompts()).extracting(VersionedPrompt::prompt)
                    .containsExactly("PolicyGeneration", "PolicyGenerationStreaming", "ConditionTemplate",
                            "ResourceNaming", "PolicyInterpretation", "BehaviorQueryTransform", "RiskQueryTransform",
                            "PolicyQueryTransform");
            assertThat(context.getBean(PromptVersionService.class).prompts()).hasSize(9)
                    .startsWith(SecurityDecisionPromptDocument.PROMPT);
            assertThat(context).hasSingleBean(PromptVersionInUse.class);
            assertThat(context.getBean(PromptVersionStore.class).find("ResourceNaming", "2026.11.17-v1.0"))
                    .as("the product document behind the database").isPresent();
        });
    }

    /**
     * No setting declares a model's context window, so the window its capabilities carry by default is not the
     * model's: a model other than Ollama without a declared window has no length limit, rather than refusing every
     * save; a declared window is the limit.
     */
    @Test
    @DisplayName("An undeclared context window is no length limit")
    void anUndeclaredContextWindowIsNoLengthLimit() {
        for (int window : new int[] {ModelDescriptor.ModelCapabilities.builder().build().getContextWindow(), 128_000}) {
            TieredLLMProperties properties = mock(TieredLLMProperties.class);
            when(properties.getModelNameForTier(1)).thenReturn("gpt-test");
            DynamicModelRegistry registry = mock(DynamicModelRegistry.class);
            when(registry.getDescriptor("gpt-test")).thenReturn(ModelDescriptor.builder().modelId("gpt-test")
                    .provider("openai").capabilities(ModelDescriptor.ModelCapabilities.builder().contextWindow(window)
                            .build()).build());
            runner.withBean(TieredLLMProperties.class, () -> properties)
                    .withBean(DynamicModelRegistry.class, () -> registry)
                    .run(context -> {
                        PromptAssembler.LengthLimit limit = context.getBean(PromptVersionLengthLimits.class).get();
                        if (window == 128_000) {
                            assertThat(limit).isNotNull();
                            assertThat(limit.contextTokens()).isEqualTo(128_000);
                        }
                        else {
                            assertThat(limit).as("the default window of the capabilities").isNull();
                        }
                    });
        }
    }

    @Test
    @DisplayName("The folder is read when the setting names one, and the audit log records with the facade")
    void theFolderIsReadWhenTheSettingNamesOneAndTheAuditLogRecordsWithTheFacade() {
        runner.withPropertyValues("contexa.prompt.versions.directory=/srv/contexa/prompt-versions")
                .withBean(CentralAuditFacade.class, () -> mock(CentralAuditFacade.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(PromptVersionFolderScanner.class);
                    assertThat(context.getBean(PromptVersionAudit.class)).isInstanceOf(AuditLogPromptVersionAudit.class);
                });
    }

    @Test
    @DisplayName("Without the console's database nothing is wired")
    void withoutTheConsolesDatabaseNothingIsWired() {
        new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(PromptVersionAutoConfiguration.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).doesNotHaveBean(PromptVersionService.class);
                    assertThat(context).doesNotHaveBean(PromptBundleSelector.class);
                    assertThat(context).doesNotHaveBean(PromptVersionStore.class);
                });
    }

    /**
     * The resolver is the decision's selector whatever {@code prompt-bundle.selector} says, the registry's selector
     * standing aside; with prompt governance turned off it is still, without the registry.
     */
    @Test
    @DisplayName("The resolver is the one selector, with or without the registry")
    void theResolverIsTheOneSelectorWithOrWithoutTheRegistry() {
        for (String selector : List.of("registry", "configuration")) {
            withGovernance.withPropertyValues("contexa.security.tiered.prompt-bundle.selector=" + selector)
                    .run(context -> {
                        assertThat(context).hasNotFailed();
                        assertThat(context).hasSingleBean(PromptBundleSelector.class);
                        assertThat(context.getBean(PromptBundleSelector.class)).as(selector)
                                .isInstanceOf(PromptVersionResolver.class);
                        assertThat(context).doesNotHaveBean("contexaPromptBundleSelector");
                    });
        }
        withGovernance.withPropertyValues("contexa.prompt.governance.enabled=false").run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(PromptBundleSelector.class)).isInstanceOf(PromptVersionResolver.class);
            assertThat(context).doesNotHaveBean("contexaPromptGovernanceRegistryBootstrapRunner");
        });
    }

    /** The registry's start registers the bundle row the start of the versions retires, so it runs first. */
    @Test
    @DisplayName("The start of the versions runs after the registry's start")
    void theStartOfTheVersionsRunsAfterTheRegistrysStart() {
        withGovernance.run(context -> {
            Map<ApplicationRunner, String> names = new IdentityHashMap<>();
            context.getBeansOfType(ApplicationRunner.class).forEach((name, runner) -> names.put(runner, name));
            List<String> runners = context.getBeanProvider(ApplicationRunner.class).orderedStream().map(names::get)
                    .toList();
            assertThat(runners).containsSubsequence("contexaPromptGovernanceRegistryBootstrapRunner",
                    "contexaPromptVersionStartupRunner");
        });
    }
}
