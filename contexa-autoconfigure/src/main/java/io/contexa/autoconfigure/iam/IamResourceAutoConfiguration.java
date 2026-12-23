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
package io.contexa.autoconfigure.iam;

import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.contexa.contexaiam.admin.web.metadata.service.PermissionCatalogService;
import io.contexa.contexaiam.properties.IamAdminProperties;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.resource.controller.ConditionClassificationController;
import io.contexa.contexaiam.resource.scanner.MethodResourceScanner;
import io.contexa.contexaiam.resource.scanner.MvcResourceScanner;
import io.contexa.contexaiam.resource.scanner.ResourceScanner;
import io.contexa.contexaiam.resource.service.AutoConditionTemplateService;
import io.contexa.contexaiam.resource.service.ConditionCompatibilityService;
import io.contexa.contexaiam.resource.service.ProtectableMethodCatalog;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import io.contexa.contexaiam.resource.service.ResourceRegistryServiceImpl;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.ApplicationContext;
import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Bean;

import java.util.List;

@AutoConfiguration
public class IamResourceAutoConfiguration {

    @Bean(name = "contexaResourceRegistryService")
    @ConditionalOnMissingBean
    public ResourceRegistryService resourceRegistryService(
            List<ResourceScanner> scanners,
            ManagedResourceRepository managedResourceRepository,
            PermissionCatalogService contexaPermissionCatalogService,
            AutoConditionTemplateService contexaAutoConditionTemplateService,
            PolicyRepository policyRepository,
            IamAdminProperties iamAdminProperties,
            MessageSource messageSource,
            ProtectableMethodCatalog contexaProtectableMethodCatalog) {
        return new ResourceRegistryServiceImpl(
                scanners, managedResourceRepository, contexaPermissionCatalogService,
                contexaAutoConditionTemplateService, policyRepository,
                iamAdminProperties, messageSource, contexaProtectableMethodCatalog);
    }

    @Bean(name = "contexaConditionCompatibilityService")
    @ConditionalOnMissingBean
    public ConditionCompatibilityService conditionCompatibilityService() {
        return new ConditionCompatibilityService();
    }

    @Bean(name = "contexaAutoConditionTemplateService")
    @ConditionalOnMissingBean
    public AutoConditionTemplateService autoConditionTemplateService(
            ConditionTemplateRepository conditionTemplateRepository,
            ManagedResourceRepository managedResourceRepository,
            AICoreOperations contexaAiNativeProcessor) {
        return new AutoConditionTemplateService(
                conditionTemplateRepository, managedResourceRepository, contexaAiNativeProcessor);
    }

    /**
     * The condition templates' administration API at /contexa/admin/api/conditions (their classification, their
     * compatibility with a resource and their generation by the condition template prompt), for administrators. It is
     * registered beside the services it calls, as every console controller is: the starter runs no component scan.
     */
    @Bean(name = "contexaConditionClassificationController")
    @ConditionalOnMissingBean
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    public ConditionClassificationController conditionClassificationController(
            ConditionTemplateRepository conditionTemplateRepository,
            ManagedResourceRepository managedResourceRepository,
            ConditionCompatibilityService contexaConditionCompatibilityService,
            AutoConditionTemplateService contexaAutoConditionTemplateService,
            ObjectProvider<CentralAuditFacade> centralAuditFacade) {
        ConditionClassificationController controller = new ConditionClassificationController(
                conditionTemplateRepository, managedResourceRepository, contexaConditionCompatibilityService,
                contexaAutoConditionTemplateService);
        // A classification and a generation of the condition templates are audited
        centralAuditFacade.ifAvailable(controller::setCentralAuditFacade);
        return controller;
    }

    /** The packages the application auto-configures from: its own, as Spring Boot knows them. */
    static List<String> applicationPackages(BeanFactory beanFactory) {
        return AutoConfigurationPackages.has(beanFactory) ? AutoConfigurationPackages.get(beanFactory) : List.of();
    }

    /** Tells whether a METHOD policy's target is a method the running code intercepts for {@code @Protectable}. */
    @Bean(name = "contexaProtectableMethodCatalog")
    @ConditionalOnMissingBean
    public ProtectableMethodCatalog protectableMethodCatalog(ConfigurableListableBeanFactory beanFactory) {
        return new ProtectableMethodCatalog(beanFactory);
    }

    @Bean(name = "contexaMvcResourceScanner")
    @ConditionalOnMissingBean
    public MvcResourceScanner mvcResourceScanner(
            ApplicationContext applicationContext,
            IamAdminProperties iamAdminProperties,
            ObjectProvider<SystemRuntimeSettingsService> runtimeSettingsServiceProvider) {
        return new MvcResourceScanner(applicationContext, iamAdminProperties, runtimeSettingsServiceProvider.getIfAvailable(),
                applicationPackages(applicationContext));
    }

    @Bean(name = "contexaMethodResourceScanner")
    @ConditionalOnMissingBean
    public MethodResourceScanner methodResourceScanner(
            ApplicationContext applicationContext,
            @Qualifier("contexaObjectMapper") ObjectMapper objectMapper,
            ObjectProvider<SystemRuntimeSettingsService> runtimeSettingsServiceProvider) {
        return new MethodResourceScanner(applicationContext, objectMapper,
                runtimeSettingsServiceProvider.getIfAvailable(), applicationPackages(applicationContext));
    }
}