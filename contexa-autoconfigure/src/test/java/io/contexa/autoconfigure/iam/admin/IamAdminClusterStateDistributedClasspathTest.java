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

import io.contexa.contexacore.autonomous.agent.AgentRegistry;
import io.contexa.contexacore.infra.redis.PolicyReloadBroadcaster;
import io.contexa.contexaiam.admin.web.auth.service.IpAccessRuleService;
import io.contexa.contexaiam.admin.web.auth.service.SystemSettingsRuntimeApplier;
import io.contexa.contexaiam.admin.web.auth.service.impl.RoleHierarchyService;
import io.contexa.contexaiam.admin.web.menu.service.AdminMenuQueryCache;
import io.contexa.contexaiam.admin.web.menu.service.AdminMenuService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.support.StaticListableBeanFactory;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/** Runs in the task distributedClasspathTest, whose class path has Redisson: the reload signal is built on its client. */
class IamAdminClusterStateDistributedClasspathTest {

    private final StaticListableBeanFactory beans = new StaticListableBeanFactory();
    private final PolicyReloadBroadcaster broadcaster = mock(PolicyReloadBroadcaster.class);
    private final RoleHierarchyService hierarchies = mock(RoleHierarchyService.class);

    @Test
    @DisplayName("a change of the role hierarchy is announced to the other nodes, and one of theirs is read here")
    void theRoleHierarchyFollowsTheOtherNodes() {
        beans.addBean("broadcaster", broadcaster);
        beans.addBean("hierarchies", hierarchies);
        joined();

        ArgumentCaptor<Runnable> announcement = ArgumentCaptor.forClass(Runnable.class);
        verify(hierarchies).onHierarchyChanged(announcement.capture());
        verify(broadcaster, never()).broadcastReload();
        announcement.getValue().run();
        verify(broadcaster).broadcastReload();

        ArgumentCaptor<Runnable> listener = ArgumentCaptor.forClass(Runnable.class);
        verify(broadcaster).addReloadListener(listener.capture());
        verify(hierarchies, never()).reloadRoleHierarchyBean();
        listener.getValue().run();
        verify(hierarchies).reloadRoleHierarchyBean();
    }

    @Test
    @DisplayName("without the reload signal nothing is joined to it")
    void withoutTheSignal() {
        beans.addBean("hierarchies", hierarchies);
        joined();

        verify(hierarchies, never()).onHierarchyChanged(any());
        verifyNoInteractions(broadcaster);
    }

    private void joined() {
        new IamAdminClusterStateAutoConfiguration().contexaConsoleStateAcrossNodes(
                beans.getBeanProvider(PolicyReloadBroadcaster.class), beans.getBeanProvider(IpAccessRuleService.class),
                beans.getBeanProvider(AdminMenuService.class), beans.getBeanProvider(AdminMenuQueryCache.class),
                beans.getBeanProvider(RoleHierarchyService.class),
                beans.getBeanProvider(SystemSettingsRuntimeApplier.class), beans.getBeanProvider(AgentRegistry.class))
                .afterSingletonsInstantiated();
    }
}
