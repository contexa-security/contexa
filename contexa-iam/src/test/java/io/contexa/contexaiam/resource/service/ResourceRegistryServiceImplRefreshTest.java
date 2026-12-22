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
package io.contexa.contexaiam.resource.service;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexaiam.admin.web.metadata.service.PermissionCatalogService;
import io.contexa.contexaiam.properties.IamAdminProperties;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.contexaiam.resource.scanner.ResourceScanner;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.support.StaticMessageSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** A refresh of the resources is a scan of the code: it registers what it finds under the code's own names and asks no model. */
@DisplayName("ResourceRegistryServiceImpl refresh")
class ResourceRegistryServiceImplRefreshTest {

    private static final String FAILED = "AI suggestion unavailable";

    private final ManagedResourceRepository resources = mock(ManagedResourceRepository.class);
    private final ProtectableMethodCatalog catalog = mock(ProtectableMethodCatalog.class);

    @Test
    @DisplayName("a new resource is registered with the scanner's name, or with its method's name or address")
    void aNewResourceTakesTheNameOfTheCode() {
        ManagedResource named = url("/api/items", ManagedResource.HttpMethod.GET);
        named.setFriendlyName("List the items");
        ManagedResource method = method("com.example.OrderService.cancelOrder(Long)");
        ManagedResource address = url("/api/unnamed", ManagedResource.HttpMethod.GET);

        List<ManagedResource> registered = registeredBy(named, method, address);

        assertThat(registered).extracting(ManagedResource::getFriendlyName, ManagedResource::getDescription)
                .containsExactly(tuple("List the items", null), tuple("Cancel order", null), tuple("/api/unnamed", null));
    }

    @Test
    @DisplayName("handlers of one address for several methods are registered as one resource of any method")
    void severalMethodsOfOneAddressAreAnyMethod() {
        List<ManagedResource> registered = registeredBy(url("/api/items", ManagedResource.HttpMethod.GET),
                url("/api/items", ManagedResource.HttpMethod.POST), url("/api/other", ManagedResource.HttpMethod.GET));

        assertThat(registered).extracting(ManagedResource::getResourceIdentifier, ManagedResource::getHttpMethod)
                .containsExactly(tuple("/api/items", ManagedResource.HttpMethod.ANY),
                        tuple("/api/other", ManagedResource.HttpMethod.GET));
    }

    @Test
    @DisplayName("the note of a naming that failed gives way to the words of the code")
    void theNoteOfAFailedNamingGivesWay() {
        ManagedResource stored = method("com.example.OrderService.cancelOrder(Long)");
        stored.setFriendlyName("cancel order(long) Feature");
        stored.setDescription(FAILED);
        stored.setStatus(ManagedResource.Status.NEEDS_DEFINITION);
        ManagedResource scanned = method(stored.getResourceIdentifier());
        scanned.setFriendlyName("Cancel an order");
        scanned.setDescription("Only before it ships");
        when(resources.findAllWithPermission()).thenReturn(List.of(stored));

        refreshing(scanned).refreshAndSynchronizeResources();

        assertThat(stored.getFriendlyName()).isEqualTo("Cancel an order");
        assertThat(stored.getDescription()).isEqualTo("Only before it ships");
        verify(resources).save(stored);
        verify(resources, never()).saveAll(anyList());
    }

    @Test
    @DisplayName("a name an administrator gave stays, and only the note leaves the resource and its permission")
    void aNameAnAdministratorGaveStays() {
        Permission permission = Permission.builder().name("P").friendlyName("Order Feature").description(FAILED).autoCreated(true).build();
        ManagedResource stored = method("com.example.OrderService.cancelOrder(Long)");
        stored.setFriendlyName("Order Feature");
        stored.setDescription(FAILED);
        stored.setStatus(ManagedResource.Status.PERMISSION_CREATED);
        stored.setPermission(permission);
        ManagedResource untouched = url("/api/items", ManagedResource.HttpMethod.GET);
        untouched.setFriendlyName("My items");
        untouched.setDescription("My words");
        when(resources.findAllWithPermission()).thenReturn(List.of(stored, untouched));
        ManagedResource scannedItems = url("/api/items", ManagedResource.HttpMethod.GET);
        scannedItems.setFriendlyName("List items");

        refreshing(method(stored.getResourceIdentifier()), scannedItems).refreshAndSynchronizeResources();

        assertThat(stored.getFriendlyName()).isEqualTo("Order Feature");
        assertThat(stored.getDescription()).isNull();
        assertThat(permission.getDescription()).isNull();
        assertThat(untouched.getFriendlyName()).isEqualTo("My items");
        assertThat(untouched.getDescription()).isEqualTo("My words");
    }

    @Test
    @DisplayName("a method no advisor intercepts is not in the code, before a refresh too, and an address only after one")
    void whatTheCodeNoLongerHasIsTold() {
        ManagedResource gone = method("com.example.OrderService.oldName()");
        ManagedResource there = method("com.example.OrderService.newName()");
        ManagedResource goneAddress = url("/api/old", ManagedResource.HttpMethod.GET);
        ManagedResource address = url("/api/new", ManagedResource.HttpMethod.GET);
        List<ManagedResource> registered = List.of(gone, there, goneAddress, address);
        when(catalog.isReady()).thenReturn(true);
        when(catalog.isIntercepted(there.getResourceIdentifier())).thenReturn(true);
        ResourceRegistryServiceImpl registry = refreshing(url("/api/new", ManagedResource.HttpMethod.GET));

        assertThat(registry.notInCode(registered)).containsExactly(gone);

        registry.refreshAndSynchronizeResources();

        assertThat(registry.notInCode(registered)).containsExactly(gone, goneAddress);
        verify(resources, never()).delete(any());
    }

    @Test
    @DisplayName("nothing is said of a method while the application still starts")
    void nothingIsSaidOfAMethodWhileTheApplicationStarts() {
        assertThat(refreshing().notInCode(List.of(method("com.example.OrderService.cancelOrder(Long)")))).isEmpty();
    }

    private List<ManagedResource> registeredBy(ManagedResource... scanned) {
        when(resources.findAllWithPermission()).thenReturn(List.of());
        refreshing(scanned).refreshAndSynchronizeResources();
        @SuppressWarnings("unchecked")
        ArgumentCaptor<List<ManagedResource>> registered = ArgumentCaptor.forClass(List.class);
        verify(resources).saveAll(registered.capture());
        return registered.getValue();
    }

    private ResourceRegistryServiceImpl refreshing(ManagedResource... scanned) {
        ResourceScanner scanner = () -> List.of(scanned);
        return new ResourceRegistryServiceImpl(List.of(scanner), resources, mock(PermissionCatalogService.class),
                mock(AutoConditionTemplateService.class), mock(PolicyRepository.class), new IamAdminProperties(),
                new StaticMessageSource(), catalog);
    }

    private static ManagedResource url(String address, ManagedResource.HttpMethod method) {
        return ManagedResource.builder().resourceIdentifier(address).httpMethod(method)
                .resourceType(ManagedResource.ResourceType.URL).build();
    }

    private static ManagedResource method(String identifier) {
        return ManagedResource.builder().resourceIdentifier(identifier).resourceType(ManagedResource.ResourceType.METHOD).build();
    }
}
