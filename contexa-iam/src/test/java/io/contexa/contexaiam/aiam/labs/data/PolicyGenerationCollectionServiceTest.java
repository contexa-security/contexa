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
package io.contexa.contexaiam.aiam.labs.data;

import io.contexa.contexacommon.entity.Role;
import io.contexa.contexaiam.admin.web.auth.service.RoleService;
import io.contexa.contexaiam.admin.web.auth.service.impl.RoleHierarchyService;
import io.contexa.contexaiam.admin.web.metadata.service.PermissionCatalogService;
import io.contexa.contexaiam.aiam.protocol.request.PolicyGenerationItem;
import io.contexa.contexaiam.repository.ConditionTemplateRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PolicyGenerationCollectionServiceTest {

    @Test
    @DisplayName("the model is offered the roles in use, each with what it is for")
    void theRolesInUse() {
        RoleService roles = mock(RoleService.class);
        when(roles.getRolesWithoutExpression()).thenReturn(List.of(
                Role.builder().id(4L).roleName("ROLE_FINANCE").roleDesc("Finance team").enabled(true).build(),
                Role.builder().id(9L).roleName("ROLE_AUDIT_OLD").roleDesc("Auditors until 2025").enabled(false).build()));
        PolicyGenerationCollectionService service = new PolicyGenerationCollectionService(roles, mock(PermissionCatalogService.class),
                mock(ConditionTemplateRepository.class), mock(PolicyRepository.class), mock(RoleHierarchyService.class), Runnable::run);

        assertThat(service.collectData().roles())
                .containsExactly(new PolicyGenerationItem.RoleItem(4L, "ROLE_FINANCE", "Finance team"));
    }
}
