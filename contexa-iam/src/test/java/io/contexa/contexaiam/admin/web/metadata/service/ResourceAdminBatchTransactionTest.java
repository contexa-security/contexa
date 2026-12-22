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
package io.contexa.contexaiam.admin.web.metadata.service;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexaiam.admin.web.metadata.dto.ResourceAdminDtos.ResourceBatchDefineRequest;
import io.contexa.contexaiam.admin.web.metadata.dto.ResourceAdminDtos.ResourceBatchDefineResult;
import io.contexa.contexaiam.domain.dto.ResourceMetadataDto;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.ProxyFactory;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.support.StaticMessageSource;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.annotation.EnableTransactionManagement;
import org.springframework.transaction.interceptor.MatchAlwaysTransactionAttributeSource;
import org.springframework.transaction.interceptor.TransactionInterceptor;
import org.springframework.transaction.support.TransactionTemplate;

import javax.sql.DataSource;
import java.sql.Connection;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Defining several resources at once on Spring's real transaction proxies: the registry joins the transaction and one that fails
 * marks it for rollback, which once took every other resource with it and ended the request in a failed commit.
 */
class ResourceAdminBatchTransactionTest {

    private final Connection connection = mock(Connection.class);
    private final ResourceRegistryService registry = mock(ResourceRegistryService.class);
    private final ManagedResourceRepository resources = mock(ManagedResourceRepository.class);
    private AnnotationConfigApplicationContext console;

    @Configuration
    @EnableTransactionManagement
    static class Transactions {
    }

    @BeforeEach
    void aConsoleOnRealTransactions() throws Exception {
        DataSource dataSource = mock(DataSource.class);
        when(dataSource.getConnection()).thenReturn(connection);
        when(connection.getAutoCommit()).thenReturn(true);
        DataSourceTransactionManager manager = new DataSourceTransactionManager(dataSource);
        console = new AnnotationConfigApplicationContext();
        console.register(Transactions.class);
        console.registerBean("contexaTransactionManager", PlatformTransactionManager.class, () -> manager);
        console.registerBean(ResourceAdminService.class, () -> {
            ProxyFactory joining = new ProxyFactory(registry);
            joining.addAdvice(new TransactionInterceptor(manager, new MatchAlwaysTransactionAttributeSource()));
            ResourceAdminService service = new ResourceAdminService((ResourceRegistryService) joining.getProxy(), resources,
                    new StaticMessageSource());
            TransactionTemplate item = new TransactionTemplate(manager);
            item.setPropagationBehavior(TransactionTemplate.PROPAGATION_REQUIRES_NEW);
            service.setItemTransactions(item);
            return service;
        });
        console.refresh();
        when(resources.findById(anyLong())).thenAnswer(call -> Optional.of(
                ManagedResource.builder().id(call.getArgument(0)).status(ManagedResource.Status.NEEDS_DEFINITION).build()));
        when(registry.defineResourceAsPermission(anyLong(), any(ResourceMetadataDto.class))).thenAnswer(call ->
                Permission.builder().id(call.<Long>getArgument(0) * 100).friendlyName("made").build());
    }

    @AfterEach
    void close() {
        console.close();
    }

    @Test
    @DisplayName("one resource that fails is answered with its reason and the others stay defined")
    void oneThatFailsTakesNoOtherWithIt() throws Exception {
        when(registry.defineResourceAsPermission(eq(2L), any())).thenThrow(new IllegalStateException("The name is taken"));

        List<ResourceBatchDefineResult> results = console.getBean(ResourceAdminService.class).defineResourcesBatch(List.of(
                new ResourceBatchDefineRequest(1L, "One", null), new ResourceBatchDefineRequest(2L, "Two", null),
                new ResourceBatchDefineRequest(3L, "Three", null)));

        assertThat(results).extracting(ResourceBatchDefineResult::resourceId, ResourceBatchDefineResult::permissionId,
                        ResourceBatchDefineResult::error)
                .containsExactly(tuple(1L, 100L, null), tuple(2L, null, "The name is taken"), tuple(3L, 300L, null));
        verify(connection, times(2)).commit();
        verify(connection, times(1)).rollback();
    }

    @Test
    @DisplayName("a resource that has its permission is no failure")
    void aResourceThatHasItsPermissionIsNoFailure() {
        when(resources.findById(1L)).thenReturn(Optional.of(ManagedResource.builder().id(1L)
                .permission(Permission.builder().id(7L).friendlyName("There").build()).build()));

        assertThat(console.getBean(ResourceAdminService.class)
                .defineResourcesBatch(List.of(new ResourceBatchDefineRequest(1L, "One", null)))).singleElement()
                .satisfies(result -> {
                    assertThat(result.permissionId()).isEqualTo(7L);
                    assertThat(result.skipped()).isTrue();
                    assertThat(result.error()).isNull();
                });
    }
}
