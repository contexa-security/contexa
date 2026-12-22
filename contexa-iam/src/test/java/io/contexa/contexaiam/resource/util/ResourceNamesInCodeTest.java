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
package io.contexa.contexaiam.resource.util;

import io.contexa.contexacommon.entity.ManagedResource;
import io.swagger.v3.oas.annotations.Operation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("What the code calls a resource")
class ResourceNamesInCodeTest {

    @ParameterizedTest
    @CsvSource({
            "getMonthlySettlements, Get monthly settlements",
            "exportPDFReport, Export PDF report",
            "find_by_id, Find by id",
            "list, List",
            "getV2Orders, Get V2 orders",
            "URLOf, URL of"})
    @DisplayName("a method's name is read as words")
    void aNameIsReadAsWords(String javaName, String words) {
        assertThat(ResourceNamesInCode.wordsOf(javaName)).isEqualTo(words);
    }

    @Test
    @DisplayName("the developer's summary and description come before the method's name, an interface's too")
    void theDevelopersWordsComeFirst() throws Exception {
        assertThat(ResourceNamesInCode.nameOf(Orders.class.getMethod("cancel"))).isEqualTo("Cancel an order");
        assertThat(ResourceNamesInCode.descriptionOf(Orders.class.getMethod("cancel"))).isEqualTo("Only before it ships");
        assertThat(ResourceNamesInCode.nameOf(Orders.class.getMethod("shipOrder"))).isEqualTo("Ship order");
        assertThat(ResourceNamesInCode.descriptionOf(Orders.class.getMethod("shipOrder"))).isNull();
        assertThat(ResourceNamesInCode.nameOf(Orders.class.getMethod("undocumented"))).isEqualTo("Undocumented");
    }

    @Test
    @DisplayName("a resource known by its identifier alone is named after its method, an address after itself")
    void aResourceIsNamedAfterItsIdentifier() {
        assertThat(ResourceNamesInCode.nameOf(resource(ManagedResource.ResourceType.METHOD,
                "com.example.OrderService.cancelOrder(Long,String)"))).isEqualTo("Cancel order");
        assertThat(ResourceNamesInCode.nameOf(resource(ManagedResource.ResourceType.URL, "/api/orders/{id}")))
                .isEqualTo("/api/orders/{id}");
        assertThat(ResourceNamesInCode.nameOf(resource(ManagedResource.ResourceType.URL, "/" + "a".repeat(300)))).hasSize(255);
    }

    private static ManagedResource resource(ManagedResource.ResourceType type, String identifier) {
        return ManagedResource.builder().resourceType(type).resourceIdentifier(identifier).build();
    }

    interface Documented {
        @Operation(summary = "Cancel an order", description = "Only before it ships")
        void cancel();
    }

    static class Orders implements Documented {
        @Override
        public void cancel() {
        }

        @Operation(summary = " ")
        public void shipOrder() {
        }

        public void undocumented() {
        }
    }
}
