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
package io.contexa.autoconfigure.identity;

import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.zerotrust.stepup.ContexaPasskeyStores;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.jdbc.core.JdbcOperations;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * As beans, Contexa's repositories were what Spring Security's {@code webAuthn()} found: an application's own passkeys were
 * stored in Contexa's tables. The step-up keeps its own now, and shares the application's only when told to.
 */
class HostOwnedPasskeyStoresTest {

    private final ContexaPasskeyStores contexa = new ContexaPasskeyStores(
            mock(PublicKeyCredentialUserEntityRepository.class), mock(UserCredentialRepository.class));
    private final PublicKeyCredentialUserEntityRepository applicationEntities = mock(PublicKeyCredentialUserEntityRepository.class);
    private final UserCredentialRepository applicationCredentials = mock(UserCredentialRepository.class);

    private ContexaPasskeyStores chosen(boolean share, boolean applicationHasStores) {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton("contexaPasskeyStores", contexa);
        if (applicationHasStores) {
            beans.registerSingleton("entities", applicationEntities);
            beans.registerSingleton("credentials", applicationCredentials);
        }
        BridgeProperties properties = new BridgeProperties();
        properties.getStepUp().setShareApplicationPasskeys(share);
        return SandboxStepUpAutoConfiguration.passkeyStores(properties, beans.getBeanProvider(ContexaPasskeyStores.class),
                beans.getBeanProvider(PublicKeyCredentialUserEntityRepository.class), beans.getBeanProvider(UserCredentialRepository.class));
    }

    @Test
    @DisplayName("By default the step-up keeps its own passkeys beside the application's")
    void theStepUpKeepsItsOwnPasskeysBesideTheApplicationsByDefault() {
        assertThat(chosen(false, true)).isSameAs(contexa);
    }

    @Test
    @DisplayName("The application can share the passkeys it already has")
    void theApplicationCanShareThePasskeysItAlreadyHas() {
        ContexaPasskeyStores shared = chosen(true, true);

        assertThat(shared.userEntities()).isSameAs(applicationEntities);
        assertThat(shared.userCredentials()).isSameAs(applicationCredentials);
    }

    @Test
    @DisplayName("Sharing without stores to share stays with Contexa's")
    void sharingWithoutStoresToShareStaysWithContexas() {
        assertThat(chosen(true, false)).isSameAs(contexa);
    }

    private ApplicationContextRunner webAuthnConfiguration(String ownership) {
        return webAuthnConfigurationWith("contexa.bridge.ownership=" + ownership);
    }

    private ApplicationContextRunner webAuthnConfigurationWith(String... settings) {
        return new ApplicationContextRunner()
                .withPropertyValues(settings)
                .withBean("contexaJdbcTemplate", JdbcOperations.class, () -> mock(JdbcTemplate.class))
                .withBean(PlatformConfig.class, () -> mock(PlatformConfig.class))
                .withConfiguration(AutoConfigurations.of(IdentityWebAuthnAutoConfiguration.class));
    }

    @Test
    @DisplayName("Under HOST_OWNED no repository of a shared type is there for the application's WebAuthn to find")
    void underHostOwnedNoRepositoryOfASharedTypeIsThereForTheApplicationsWebAuthnToFind() {
        webAuthnConfiguration("HOST_OWNED").run(context -> {
            assertThat(context).hasSingleBean(ContexaPasskeyStores.class);
            assertThat(context).doesNotHaveBean(PublicKeyCredentialUserEntityRepository.class);
            assertThat(context).doesNotHaveBean(UserCredentialRepository.class);
        });
    }

    /**
     * Contexa's main chain calls webAuthn() in FULL, and Spring Security finds repositories only as beans, so there they stay
     * beans of their types; Contexa's own stores are held in every way of running Contexa, for the flows that sign Contexa's
     * accounts in. The ownership changes neither.
     */
    @Test
    @DisplayName("The passkey repositories are beans by type in FULL only, and Contexa's holder contexaPasskeyStores is in all four combinations")
    void inFullTheRepositoriesAreBeansAndContexasStoresAreHeldInEveryMode() {
        for (String mode : List.of("FULL", "SANDBOX")) {
            for (String ownership : List.of("HOST_OWNED", "CONTEXA_OWNED")) {
                String combination = mode + " + " + ownership;
                boolean full = "FULL".equals(mode);
                webAuthnConfigurationWith("contexa.ai.security.mode=" + mode, "contexa.bridge.ownership=" + ownership).run(context -> {
                    assertThat(context.getBeanNamesForType(ContexaPasskeyStores.class)).as(combination)
                            .containsExactly("contexaPasskeyStores");
                    assertThat(context.getBeanNamesForType(PublicKeyCredentialUserEntityRepository.class)).as(combination)
                            .hasSize(full ? 1 : 0);
                    assertThat(context.getBeanNamesForType(UserCredentialRepository.class)).as(combination)
                            .hasSize(full ? 1 : 0);
                });
            }
        }
    }
}
