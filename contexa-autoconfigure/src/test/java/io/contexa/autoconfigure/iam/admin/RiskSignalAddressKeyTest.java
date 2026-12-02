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

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.repository.UserRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** The user a risk signal names by an address is the decision key of that user, or no one. */
@DisplayName("The decision key of the user a risk signal names by mail address")
class RiskSignalAddressKeyTest {

    private final UserRepository users = mock(UserRepository.class);

    @Test
    @DisplayName("The address of a Contexa account makes that account's id the decision key")
    void anAccountsAddressNamesTheAccount() {
        Users account = Users.builder().id(1L).username("admin").password("x").name("Admin").build();
        when(users.findFirstByEmailIgnoreCaseAndBridgeManagedFalse("admin@corp.example")).thenReturn(Optional.of(account));

        assertThat(IamAgentRegistryAutoConfiguration.RiskSignalReceiverConfiguration
                .decisionKeyOfAddress(users, "admin@corp.example")).isEqualTo("admin");
    }

    @Test
    @DisplayName("The address of one legacy user copy names that user's decision key, not the copy's hashed name")
    void oneCopysAddressNamesItsDecisionKey() {
        when(users.findByEmailIgnoreCase("kim@corp.example")).thenReturn(List.of(copy("kim01")));

        assertThat(IamAgentRegistryAutoConfiguration.RiskSignalReceiverConfiguration
                .decisionKeyOfAddress(users, "kim@corp.example")).isEqualTo("kim01");
    }

    @Test
    @DisplayName("An address several copies share names no one")
    void anAddressCopiesShareNamesNoOne() {
        when(users.findByEmailIgnoreCase("team@corp.example")).thenReturn(List.of(copy("kim01"), copy("lee02")));

        assertThat(IamAgentRegistryAutoConfiguration.RiskSignalReceiverConfiguration
                .decisionKeyOfAddress(users, "team@corp.example")).isNull();
    }

    private static Users copy(String decisionKey) {
        return Users.builder().username("brg_" + decisionKey).password("x").name(decisionKey).bridgeManaged(true)
                .externalSubjectId(decisionKey).build();
    }
}
