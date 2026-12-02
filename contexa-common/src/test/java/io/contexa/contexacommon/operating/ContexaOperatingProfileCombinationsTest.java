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
package io.contexa.contexacommon.operating;

import io.contexa.contexacommon.security.bridge.SecurityMode;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.env.MockEnvironment;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The mode and the ownership of the sign-in are two
 * settings. Every pair of them is a way of running Contexa, and the ownership follows the mode only where it is not set.
 */
@DisplayName("The operating mode and the ownership are two independent settings")
class ContexaOperatingProfileCombinationsTest {

    @ParameterizedTest(name = "{0} + {1}")
    @CsvSource({"SANDBOX, HOST_OWNED", "SANDBOX, CONTEXA_OWNED", "FULL, HOST_OWNED", "FULL, CONTEXA_OWNED"})
    @DisplayName("All four pairs make a profile and keep the mode and ownership as written")
    void everyPairIsAWayOfRunningContexa(SecurityMode mode, SecurityOwnershipMode ownership) {
        MockEnvironment environment = new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_OWNERSHIP, ownership.name());

        ContexaOperatingProfile profile = ContexaOperatingProfile.of(mode, environment);

        assertThat(profile.mode()).isEqualTo(mode);
        assertThat(profile.ownership()).isEqualTo(ownership);
    }

    @ParameterizedTest(name = "{0} -> {1}")
    @CsvSource({"SANDBOX, HOST_OWNED", "FULL, CONTEXA_OWNED"})
    @DisplayName("An unset ownership takes the mode's default ownership")
    void anUnsetOwnershipFollowsTheMode(SecurityMode mode, SecurityOwnershipMode ownership) {
        ContexaOperatingProfile profile = ContexaOperatingProfile.of(mode, new MockEnvironment());

        assertThat(profile.mode()).isEqualTo(mode);
        assertThat(profile.ownership()).isEqualTo(ownership);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({"SANDBOX, CONTEXA_OWNED", "FULL, HOST_OWNED"})
    @DisplayName("A mode written otherwise keeps the ownership as written (the operator's setting outranks the code's mode)")
    void anOperatorsModeKeepsTheOwnershipItWasGiven(SecurityMode mode, SecurityOwnershipMode ownership) {
        MockEnvironment environment = new MockEnvironment()
                .withProperty(ContexaOperatingProfile.PROP_MODE, mode.name())
                .withProperty(ContexaOperatingProfile.PROP_OWNERSHIP, ownership.name());

        ContexaOperatingProfile profile = ContexaOperatingProfile.resolve(environment);

        assertThat(profile.mode()).isEqualTo(mode);
        assertThat(profile.ownership()).isEqualTo(ownership);
    }
}
