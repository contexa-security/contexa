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
package io.contexa.autoconfigure.ai;

import io.contexa.contexacommon.operating.ContexaOperatingProfileException;
import io.contexa.contexaiam.security.xacml.pep.CustomDynamicAuthorizationManager;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurationPackages;
import org.springframework.core.Ordered;
import org.springframework.core.PriorityOrdered;

/**
 * Says why an application without Spring Boot's auto-configuration cannot start with {@code @EnableAISecurity}: nearly all
 * of Contexa is auto-configuration, so its first bean ended the start on a missing one, which names neither Contexa nor
 * what to do. Spring Boot's version, which {@code ContexaOperatingProfile} reads, tells nothing here: Contexa brings
 * Spring Boot's classes with it.
 * <p>
 * Only a start that fails anyway is refused: one where the default platform configuration waits for a bean that no
 * definition gives. Nothing analyses a failure without Spring Boot, so the reason carries what to do as well.
 */
public class AutoConfigurationDefinitionCheck implements BeanFactoryPostProcessor, PriorityOrdered {

    static final String PLATFORM_CONFIG = "contexaPlatformDslConfig";
    private static final String ACTION = "Start this application with Spring Boot (@SpringBootApplication, or"
            + " @EnableAutoConfiguration on a configuration class), or remove @EnableAISecurity.";

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE;
    }

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
        if (beanFactory.containsBeanDefinition(PLATFORM_CONFIG) && !AutoConfigurationPackages.has(beanFactory)
                && beanFactory.getBeanNamesForType(CustomDynamicAuthorizationManager.class, true, false).length == 0) {
            throw new ContexaOperatingProfileException(
                    "@EnableAISecurity needs Spring Boot's auto-configuration, and this application runs without it. " + ACTION,
                    ACTION);
        }
    }
}
