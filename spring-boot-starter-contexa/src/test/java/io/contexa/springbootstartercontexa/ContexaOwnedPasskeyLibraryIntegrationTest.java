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
package io.contexa.springbootstartercontexa;

import io.contexa.contexaidentity.security.webauthn.PasskeyLibrary;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The scenario with webauthn4j on the class path, as the starter brings it: passkeys work as they always did.
 * JUnit does not inherit the condition of the scenario, so it is declared here again.
 */
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class ContexaOwnedPasskeyLibraryIntegrationTest extends ContexaOwnedPasskeyLibraryScenario {

    @Test
    void webauthn4jIsOnTheClassPath() {
        assertThat(PasskeyLibrary.available(getClass().getClassLoader())).isTrue();
    }
}
