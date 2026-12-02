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
package io.contexa.autoconfigure.iam;

import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Leaving the static resources outside every security chain is a setting of the
 * whole application's security, which is Contexa's where Contexa is the main security configuration (mode FULL) and the
 * application's own in mode SANDBOX, whoever owns the sign-in.
 */
@DisplayName("The setting that leaves static resources outside the security chains is made in FULL only")
class StaticResourcesOutsideTheChainByModeTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(IamFullModeInfrastructureConfiguration.class);

    @ParameterizedTest(name = "{0} + {1}: {2}")
    @CsvSource({"SANDBOX, HOST_OWNED, false", "SANDBOX, CONTEXA_OWNED, false", "FULL, HOST_OWNED, true", "FULL, CONTEXA_OWNED, true"})
    @DisplayName("Contexa's WebSecurityCustomizer exists only when the mode is FULL")
    void theStaticResourcesAreLeftOutsideTheChainsInModeFullOnly(String mode, String ownership, boolean expected) {
        runner.withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=" + mode, ContexaOperatingProfile.PROP_OWNERSHIP + "=" + ownership)
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.containsBean("contexaWebSecurityCustomizer")).isEqualTo(expected);
                });
    }

    @Test
    @DisplayName("An application that declares no way of running gets none")
    void anApplicationThatDeclaresNoWayOfRunningKeepsItsStaticResourcesInItsChains() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).doesNotHaveBean("contexaWebSecurityCustomizer");
        });
    }
}
