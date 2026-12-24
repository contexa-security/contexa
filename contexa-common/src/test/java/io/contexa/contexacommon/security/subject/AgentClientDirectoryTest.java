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

package io.contexa.contexacommon.security.subject;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** The agent an account stands for in a directory an application declares, which answers for clients only. */
class AgentClientDirectoryTest {

    private static final Map<String, String> TENANT_OF = Map.of("solo-bot", "", "acme-bot", "acme");

    private final Set<String> suspended = new HashSet<>();
    private final AgentClientDirectory directory = new AgentClientDirectory() {
        @Override
        public Optional<String> activeAgentForClient(String tenantId, String clientId) {
            return (tenantId == null ? "" : tenantId).equals(TENANT_OF.get(clientId))
                    ? Optional.of(clientId) : Optional.empty();
        }

        @Override
        public boolean suspendedAgentClient(String tenantId, String clientId) {
            return suspended.contains(tenantId + "|" + clientId);
        }

        @Override
        public Optional<String> tenantOfClient(String clientId) {
            return Optional.ofNullable(TENANT_OF.get(clientId)).filter(tenant -> !tenant.isEmpty());
        }
    };

    @Test
    @DisplayName("An account is the tenant's agent or else the one registered without a tenant")
    void anAccountIsTheTenantsAgentOrElseTheOneRegisteredWithoutATenant() {
        assertThat(directory.activeAgentForAccount("acme", "acme-bot")).contains("acme-bot");
        assertThat(directory.activeAgentForAccount("acme", "solo-bot")).contains("solo-bot");
        assertThat(directory.activeAgentForAccount("acme", "alice")).isEmpty();
        assertThat(directory.requestPathActiveAgentForAccount("acme", "solo-bot")).contains("solo-bot");
    }

    @Test
    @DisplayName("An account is never another tenant's agent")
    void anAccountIsNeverAnotherTenantsAgent() {
        assertThat(directory.activeAgentForAccount("umbrella", "acme-bot")).isEmpty();
    }

    @Test
    @DisplayName("Without a tenant an account is the agent of the tenant that registered it")
    void withoutATenantAnAccountIsTheAgentOfTheTenantThatRegisteredIt() {
        assertThat(directory.activeAgentForAccount(null, "solo-bot")).contains("solo-bot");
        assertThat(directory.activeAgentForAccount(null, "acme-bot")).contains("acme-bot");
        assertThat(directory.activeAgentForAccount(null, "alice")).isEmpty();
    }

    @Test
    @DisplayName("An agent stopped in the tenant is not brought back by its registration without a tenant")
    void anAgentStoppedInTheTenantIsNotBroughtBackByItsRegistrationWithoutATenant() {
        suspended.add("acme|solo-bot");

        assertThat(directory.activeAgentForAccount("acme", "solo-bot")).isEmpty();
        assertThat(directory.activeAgentForAccount("umbrella", "solo-bot")).contains("solo-bot");
    }

    @Test
    @DisplayName("A client is still matched in its tenant only")
    void aClientIsStillMatchedInItsTenantOnly() {
        assertThat(directory.activeAgentForClient("acme", "solo-bot")).isEmpty();
        assertThat(directory.activeAgentForClient(null, "acme-bot")).isEmpty();
    }
}
