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
package io.contexa.contexaiam.aiam.interpretation;

import java.util.List;
import java.util.Map;

/**
 * What of the installation a request is read against: its roles and the conditions it has for the business hours and the
 * office network. The model never sees any of it.
 *
 * @param roles            the roles that can be used, disabled ones left out
 * @param heirs            the roles that inherit a role, by the id of the role: a condition that asks for the role holds for them too
 * @param businessTemplate the condition template of the business hours, null when the installation has none
 * @param networks         the condition templates that ask for one network address or range
 */
public record InterpretationCatalog(List<RoleEntry> roles, Map<Long, List<Long>> heirs, Long businessTemplate,
                                    List<NetworkTemplate> networks) {

    public InterpretationCatalog {
        roles = List.copyOf(roles);
        heirs = Map.copyOf(heirs);
        networks = List.copyOf(networks);
    }

    /** The roles that hold what the role holds, through the role hierarchy. */
    List<RoleEntry> heirsOf(RoleEntry role) {
        List<Long> ids = heirs.getOrDefault(role.id(), List.of());
        return roles.stream().filter(one -> ids.contains(one.id())).toList();
    }

    /**
     * A role with every text people may name it by.
     *
     * @param description the description in the language of the page
     * @param texts       the descriptions in every language the installation has them in
     */
    public record RoleEntry(Long id, String name, String description, List<String> texts) {

        public RoleEntry {
            description = description != null ? description : "";
            texts = List.copyOf(texts);
        }
    }

    /**
     * A condition template that asks for a network address.
     *
     * @param name  its name in the language of the page
     * @param texts its names in every language the installation has them in
     * @param range the address or range it asks for
     */
    public record NetworkTemplate(Long id, String name, List<String> texts, String range, String expression) {

        public NetworkTemplate {
            texts = List.copyOf(texts);
        }
    }
}
