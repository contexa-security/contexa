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
package io.contexa.autoconfigure.core.autonomous;

import static org.assertj.core.api.Assertions.assertThat;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.context.prompt.PromptRuntimeGovernanceRuleProvider;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDocument;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionStandardPromptTemplate;
import io.contexa.contexacore.autonomous.tiered.util.SecurityEventEnricher;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.components.prompt.PromptBudgetProfile;
import io.contexa.contexacore.std.components.prompt.PromptExecutionMetadata;
import io.contexa.contexacore.std.components.prompt.PromptGovernanceDescriptorResolver;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelection;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelectionSource;
import io.contexa.contexacore.std.components.prompt.bundle.PromptBundleSelector;
import io.contexa.contexacore.std.components.prompt.version.AssembledPrompt;
import io.contexa.contexacore.std.components.prompt.version.PromptAssembler;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionDocumentReader;
import io.contexa.contexacore.std.components.prompt.version.PromptVersionStore;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import io.contexa.contexacore.autonomous.context.collector.ContextObservationRecorder;
import io.contexa.contexacore.autonomous.context.collector.ProtectableWorkProfileCollector;
import io.contexa.contexacore.autonomous.context.collector.RoleScopeCollector;
import io.contexa.contexacore.autonomous.context.collector.SessionNarrativeCollector;
import io.contexa.contexacore.autonomous.context.prompt.PromptContextComposer;
import io.contexa.contexacore.autonomous.context.prompt.PromptSlotPlan;
import io.contexa.contexacore.autonomous.context.prompt.PromptSlotPlanProvider;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import io.contexa.contexacore.autonomous.tiered.cache.VectorStoreCacheLayer;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionPromptDictionary;
import io.contexa.contexacore.autonomous.tiered.service.SecurityDecisionPostProcessor;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexacore.std.rag.service.UnifiedVectorService;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.mock.web.MockHttpServletRequest;

/**
 * Tests CoreAutonomousAutoConfiguration conditional annotations and mode switching structure.
 */
@DisplayName("CoreAutonomousAutoConfiguration")
class CoreAutonomousAutoConfigurationTest {

    @Nested
    @DisplayName("Conditional annotations")
    class ConditionalAnnotations {

        @Test
        @DisplayName("Should have @ConditionalOnProperty for contexa.autonomous.enabled with matchIfMissing=true")
        void shouldHaveAutonomousEnabledCondition() {
            ConditionalOnProperty annotation = CoreAutonomousAutoConfiguration.class
                    .getAnnotation(ConditionalOnProperty.class);

            assertThat(annotation).isNotNull();
            assertThat(annotation.prefix()).isEqualTo("contexa.autonomous");
            assertThat(annotation.name()).containsExactly("enabled");
            assertThat(annotation.havingValue()).isEqualTo("true");
            assertThat(annotation.matchIfMissing()).isTrue();
        }

        @Test
        @DisplayName("Should only create VectorStoreCacheLayer when VectorStore is available")
        void shouldGuardVectorStoreCacheLayerWithVectorStoreBean() throws Exception {
            Method method = CoreAutonomousAutoConfiguration.class
                    .getDeclaredMethod("vectorStoreCacheLayer", VectorStore.class, TieredStrategyProperties.class,
                            ObjectProvider.class, ObjectProvider.class);

            assertThat(method.getReturnType()).isEqualTo(VectorStoreCacheLayer.class);
            ConditionalOnBean annotation = method.getAnnotation(ConditionalOnBean.class);
            assertThat(annotation).isNotNull();
            assertThat(annotation.name()).containsExactly("contexaVectorStore");
        }
    }

    @Nested
    @DisplayName("STANDALONE/DISTRIBUTED mode switching")
    class ModeSwitching {

        @Test
        @DisplayName("Should have DistributedRepositoryConfiguration with distributed mode + RedisTemplate conditions")
        void shouldHaveDistributedConfigWithDualConditions() throws Exception {
            Class<?> distributedClass = Class.forName(
                    CoreAutonomousAutoConfiguration.class.getName() + "$DistributedRepositoryConfiguration");

            ConditionalOnProperty propertyAnnotation = distributedClass
                    .getAnnotation(ConditionalOnProperty.class);
            ConditionalOnBean beanAnnotation = distributedClass
                    .getAnnotation(ConditionalOnBean.class);

            assertThat(propertyAnnotation).isNotNull();
            assertThat(propertyAnnotation.name()).containsExactly("contexa.infrastructure.mode");
            assertThat(propertyAnnotation.havingValue()).isEqualTo("distributed");
            assertThat(beanAnnotation).isNotNull();
        }

        @Test
        @DisplayName("Should declare in-memory standalone fallback beans")
        void shouldDeclareStandaloneFallbackBeans() throws Exception {
            assertInMemoryFallback("inMemoryZeroTrustActionRepository");
            assertInMemoryFallback("baselineDataStore");
            assertInMemoryFallback("inMemoryProtectableRapidReentryRepository");
            assertInMemoryFallback("inMemoryDistributedLockService");
            assertInMemoryFallback("inMemoryThreatScoreUtil");
            assertInMemoryFallback("inMemorySecurityContextDataStore");
        }

        private void assertInMemoryFallback(String methodName) throws Exception {
            Method method = Arrays.stream(CoreAutonomousAutoConfiguration.class.getDeclaredMethods())
                    .filter(candidate -> candidate.getName().equals(methodName))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Method not found: " + methodName));

            assertThat(method.getReturnType().getSimpleName()).startsWith("InMemory");
            assertThat(method.getAnnotation(ConditionalOnMissingBean.class)).isNotNull();
            ConditionalOnProperty modeCondition = method.getAnnotation(ConditionalOnProperty.class);
            assertThat(modeCondition).isNotNull();
            assertThat(modeCondition.name()).containsExactly("contexa.infrastructure.mode");
            assertThat(modeCondition.havingValue()).isEqualTo("standalone");
            assertThat(modeCondition.matchIfMissing()).isTrue();
        }
    }

    @Nested
    @DisplayName("Session narrative wiring")
    class SessionNarrativeWiring {

        @Test
        @DisplayName("Should declare SessionNarrativeCollector bean method backed by SecurityContextDataStore")
        void shouldDeclareSessionNarrativeCollectorBeanMethod() throws Exception {
            Method method = CoreAutonomousAutoConfiguration.class
                    .getDeclaredMethod("sessionNarrativeCollector", SecurityContextDataStore.class,
                            ContextObservationRecorder.class);

            assertThat(method.getReturnType()).isEqualTo(SessionNarrativeCollector.class);
        }

        @Test
        @DisplayName("Should wire SessionNarrativeCollector into canonical context provider and prompt template")
        void shouldWireSessionNarrativeCollectorIntoRuntimePath() {
            Method canonicalProviderMethod = findMethod("canonicalSecurityContextProvider");
            Method promptTemplateMethod = findMethod("securityDecisionStandardPromptTemplate");

            assertThat(canonicalProviderMethod.toGenericString()).contains("SessionNarrativeCollector");
            assertThat(promptTemplateMethod.toGenericString()).contains("CanonicalSecurityContextProvider");
            assertThat(promptTemplateMethod.toGenericString()).contains("PromptContextComposer");
        }

        @Test
        @DisplayName("Should draw the prompt with the version the selector bean chooses from the version store bean")
        void shouldDrawThePromptWithTheVersionTheSelectorBeanChoosesFromTheStoreBean() {
            AssembledPrompt organization = new PromptAssembler().apply(SecurityDecisionPromptDocument.product(),
                    new PromptVersionDocumentReader().read("prompt: cortex.security-decision\nbasedOn: v1.0\n"
                            + "title: Finance closing\nsystem:\n  - key: how-to-judge\n    text: |\n"
                            + "      1. Weigh the duty roster first.\n"));
            DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
            beans.registerSingleton("contexaPromptVersionResolver", (PromptBundleSelector) (context, subject) ->
                    new PromptBundleSelection("v2.0", PromptBundleSelectionSource.REGISTRY));
            beans.registerSingleton("contexaPromptVersionStore", (PromptVersionStore) (prompt, version) ->
                    "v2.0".equals(version) ? Optional.of(organization) : Optional.empty());

            SecurityDecisionStandardPromptTemplate template = new CoreAutonomousAutoConfiguration()
                    .securityDecisionStandardPromptTemplate(
                            new SecurityEventEnricher(),
                            new TieredStrategyProperties(),
                            null,
                            new PromptContextComposer(),
                            beans.getBeanProvider(PromptGovernanceDescriptorResolver.class),
                            beans.getBeanProvider(PromptRuntimeGovernanceRuleProvider.class),
                            beans.getBeanProvider(PromptBundleSelector.class),
                            beans.getBeanProvider(PromptVersionStore.class),
                            new SecurityZeroTrustProperties());
            SecurityDecisionStandardPromptTemplate.StructuredPrompt prompt = template.buildStructuredPrompt(
                    SecurityEvent.builder().eventId("event-w316").userId("alice").build(), null, null, List.of(),
                    PromptBudgetProfile.CORTEX_L1_INTERACTIVE_STRICT);

            assertThat(prompt.systemText()).contains("1. Weigh the duty roster first.");
            assertThat(prompt.executionMetadata().supplementalMetadata())
                    .containsEntry(PromptExecutionMetadata.PROMPT_VERSION_NAME, "v2.0")
                    .containsEntry(PromptExecutionMetadata.PROMPT_CONTENT_HASH, organization.contentHash())
                    .containsEntry("promptBundleSelectionSource", "REGISTRY");
        }

        private Method findMethod(String name) {
            return Arrays.stream(CoreAutonomousAutoConfiguration.class.getDeclaredMethods())
                    .filter(method -> method.getName().equals(name))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Method not found: " + name));
        }
    }

    @Nested
    @DisplayName("Work profile wiring")
    class WorkProfileWiring {

        @Test
        @DisplayName("Should declare ProtectableWorkProfileCollector bean method backed by SecurityContextDataStore")
        void shouldDeclareProtectableWorkProfileCollectorBeanMethod() throws Exception {
            Method method = CoreAutonomousAutoConfiguration.class
                    .getDeclaredMethod("protectableWorkProfileCollector", SecurityContextDataStore.class,
                            ContextObservationRecorder.class);

            assertThat(method.getReturnType()).isEqualTo(ProtectableWorkProfileCollector.class);
        }

        @Test
        @DisplayName("Should wire ProtectableWorkProfileCollector into canonical context provider")
        void shouldWireProtectableWorkProfileCollectorIntoRuntimePath() {
            Method canonicalProviderMethod = findMethod("canonicalSecurityContextProvider");

            assertThat(canonicalProviderMethod.toGenericString()).contains("ProtectableWorkProfileCollector");
        }

        private Method findMethod(String name) {
            return Arrays.stream(CoreAutonomousAutoConfiguration.class.getDeclaredMethods())
                    .filter(method -> method.getName().equals(name))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Method not found: " + name));
        }
    }

    @Nested
    @DisplayName("Detection strategy wiring")
    class DetectionStrategyWiring {

        @Test
        @DisplayName("Should wire SaasDetectionStrategyPackService into contextual and expert strategies")
        void shouldWireDetectionStrategyPackServiceIntoRuntimeStrategies() {
            Method contextualStrategyMethod = findMethod("contextualStrategy");
            Method expertStrategyMethod = findMethod("expertStrategy");

            assertThat(contextualStrategyMethod.toGenericString()).contains("SaasDetectionStrategyPackService");
            assertThat(expertStrategyMethod.toGenericString()).contains("SaasDetectionStrategyPackService");
        }

        private Method findMethod(String name) {
            return Arrays.stream(CoreAutonomousAutoConfiguration.class.getDeclaredMethods())
                    .filter(method -> method.getName().equals(name))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Method not found: " + name));
        }
    }

    @Nested
    @DisplayName("Role scope wiring")
    class RoleScopeWiring {

        @Test
        @DisplayName("Should declare RoleScopeCollector bean method backed by SecurityContextDataStore")
        void shouldDeclareRoleScopeCollectorBeanMethod() throws Exception {
            Method method = CoreAutonomousAutoConfiguration.class
                    .getDeclaredMethod("roleScopeCollector", SecurityContextDataStore.class,
                            ContextObservationRecorder.class);

            assertThat(method.getReturnType()).isEqualTo(RoleScopeCollector.class);
        }

        @Test
        @DisplayName("Should wire RoleScopeCollector into canonical context provider")
        void shouldWireRoleScopeCollectorIntoRuntimePath() {
            Method canonicalProviderMethod = findMethod("canonicalSecurityContextProvider");

            assertThat(canonicalProviderMethod.toGenericString()).contains("RoleScopeCollector");
        }

        private Method findMethod(String name) {
            return Arrays.stream(CoreAutonomousAutoConfiguration.class.getDeclaredMethods())
                    .filter(method -> method.getName().equals(name))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("Method not found: " + name));
        }
    }

    @Nested
    @DisplayName("Post processor wiring")
    class PostProcessorWiring {

        @Test
        @DisplayName("Should require UnifiedVectorService for securityDecisionPostProcessor")
        void shouldRequireUnifiedVectorServiceForSecurityDecisionPostProcessor() throws Exception {
            Method method = CoreAutonomousAutoConfiguration.class
                    .getDeclaredMethod("securityDecisionPostProcessor", SecurityContextDataStore.class, UnifiedVectorService.class,
                            ObjectProvider.class);

            assertThat(method.getReturnType()).isEqualTo(SecurityDecisionPostProcessor.class);
            ConditionalOnBean annotation = method.getAnnotation(ConditionalOnBean.class);
            assertThat(annotation).isNotNull();
            assertThat(annotation.value()).containsExactly(UnifiedVectorService.class);
        }
    }

    @Nested
    @DisplayName("Client IP resolution binding")
    class ClientIpResolutionBinding {

        @Test
        @DisplayName("Should bind the trusted proxy settings to the context binding hash until the context closes")
        void shouldBindTrustedProxySettingsUntilClose() throws Exception {
            TieredStrategyProperties properties = new TieredStrategyProperties();
            properties.getSecurity().setTrustedProxies(List.of("10.0.0.0/8"));
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
            request.setRemoteAddr("10.0.0.10");
            request.addHeader("X-Forwarded-For", "198.51.100.20");

            DisposableBean binding = new CoreAutonomousAutoConfiguration().contexaClientIpResolutionBinding(properties);
            try {
                assertThat(SessionFingerprintUtil.extractClientIp(request)).isEqualTo("198.51.100.20");
            } finally {
                binding.destroy();
            }

            assertThat(SessionFingerprintUtil.extractClientIp(request)).isEqualTo("10.0.0.10");
        }
    }

    @Nested
    @DisplayName("Prompt dictionary wiring")
    class PromptDictionaryWiring {

        @Test
        @DisplayName("Should give the dictionary lines their entry when no slot plan provider bean exists")
        void shouldUseTheDictionaryWhenNoSlotPlanProviderBeanExists() {
            ObjectProvider<PromptSlotPlanProvider> none =
                    new StaticListableBeanFactory().getBeanProvider(PromptSlotPlanProvider.class);

            PromptContextComposer composer = new CoreAutonomousAutoConfiguration().promptContextComposer(none);

            assertThat(composer.planFor("DECISION FACTS", "Policy").dictionaryEntry())
                    .isSameAs(SecurityDecisionPromptDictionary.v1SlotPlanProvider()
                            .entryFor("DECISION FACTS", "Policy").orElseThrow());
            // The conclusion line of the decision rules is no line of the product dictionary.
            assertThat(composer.planFor("DECISION FACTS", "PolicySatisfied").dictionaryEntry()).isNull();
            assertThat(composer.planFor("SESSION NARRATIVE CONTEXT", "SessionAgeMinutes").dictionaryEntry()).isNull();
        }

        @Test
        @DisplayName("Should keep the slot plan provider bean when one exists")
        void shouldKeepAnExistingSlotPlanProviderBean() {
            StaticListableBeanFactory beans = new StaticListableBeanFactory();
            PromptSlotPlanProvider own = PromptSlotPlan::unscoped;
            beans.addBean("ownSlotPlanProvider", own);

            PromptContextComposer composer = new CoreAutonomousAutoConfiguration()
                    .promptContextComposer(beans.getBeanProvider(PromptSlotPlanProvider.class));

            assertThat(composer.planFor("DECISION FACTS", "PolicySatisfied").dictionaryEntry()).isNull();
        }
    }
}
