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

import io.contexa.contexaiam.admin.web.metadata.service.ResourceAdminService;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.context.support.StaticMessageSource;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@DisplayName("IamAdminMetadataAutoConfiguration")
class IamAdminMetadataAutoConfigurationTest {

    private final DefaultListableBeanFactory beans = new DefaultListableBeanFactory();

    @Test
    @DisplayName("Should define each resource of a batch in a transaction of its own when the console has a transaction manager")
    void shouldDefineEachResourceInATransactionOfItsOwn() {
        beans.registerSingleton("contexaTransactionManager", mock(PlatformTransactionManager.class));

        assertThat(ReflectionTestUtils.getField(resourceAdminService(), "itemTransactions"))
                .isInstanceOfSatisfying(TransactionTemplate.class, item -> assertThat(item.getPropagationBehavior())
                        .isEqualTo(TransactionDefinition.PROPAGATION_REQUIRES_NEW));
    }

    @Test
    @DisplayName("Should start without one when the console has no transaction manager")
    void shouldStartWithoutATransactionManager() {
        assertThat(ReflectionTestUtils.getField(resourceAdminService(), "itemTransactions")).isNotNull()
                .isNotInstanceOf(TransactionTemplate.class);
    }

    private ResourceAdminService resourceAdminService() {
        return new IamAdminMetadataAutoConfiguration().resourceAdminService(mock(ResourceRegistryService.class),
                mock(ManagedResourceRepository.class), new StaticMessageSource(), beans.getBeanProvider(CentralAuditFacade.class),
                beans.getBeanProvider(PlatformTransactionManager.class));
    }
}
