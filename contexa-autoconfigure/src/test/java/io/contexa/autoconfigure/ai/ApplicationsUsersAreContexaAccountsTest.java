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
package io.contexa.autoconfigure.ai;

import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.HeldBean;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import io.contexa.contexacore.security.ContexaUserStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The copy of a user is skipped for one of Contexa's accounts only
 * where the application's users sign in as Contexa's accounts: FULL with CONTEXA_OWNED, and FULL with HOST_OWNED while the
 * application has no store of its own (Contexa's main chain then signs them in from Contexa's).
 */
@DisplayName("Whether the application's users sign in as Contexa accounts")
class ApplicationsUsersAreContexaAccountsTest {

    private static final UserDetailsService CONTEXAS = username -> {
        throw new UsernameNotFoundException(username);
    };
    private static final UserDetailsService APPLICATIONS = username -> {
        throw new UsernameNotFoundException(username);
    };

    @Test
    @DisplayName("With FULL + HOST_OWNED and a store of the application's, its users are not Contexa accounts")
    void fullWithHostOwnedAndAnApplicationsStore() {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton(ContexaUserStore.BEAN_NAME, new HeldBean<>(CONTEXAS));
        beans.registerSingleton("applicationUsers", APPLICATIONS);

        assertThat(answer("FULL", SecurityOwnershipMode.HOST_OWNED, beans)).isFalse();
    }

    @Test
    @DisplayName("With FULL + HOST_OWNED and no store of the application's, Contexa's store signs the users in, so they are Contexa accounts")
    void fullWithHostOwnedWithoutAnApplicationsStore() {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton(ContexaUserStore.BEAN_NAME, CONTEXAS);

        assertThat(answer("FULL", SecurityOwnershipMode.HOST_OWNED, beans)).isTrue();
    }

    @Test
    @DisplayName("With FULL + CONTEXA_OWNED the users are Contexa accounts even when the application has a store")
    void fullWithContexaOwned() {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton(ContexaUserStore.BEAN_NAME, new HeldBean<>(CONTEXAS));
        beans.registerSingleton("applicationUsers", APPLICATIONS);

        assertThat(answer("FULL", SecurityOwnershipMode.CONTEXA_OWNED, beans)).isTrue();
    }

    @Test
    @DisplayName("In SANDBOX the application signs its users in, so they are not Contexa accounts")
    void sandbox() {
        DefaultListableBeanFactory beans = new DefaultListableBeanFactory();
        beans.registerSingleton(ContexaUserStore.BEAN_NAME, new HeldBean<>(CONTEXAS));

        assertThat(answer("SANDBOX", SecurityOwnershipMode.CONTEXA_OWNED, beans)).isFalse();
        assertThat(answer("SANDBOX", SecurityOwnershipMode.HOST_OWNED, beans)).isFalse();
    }

    private static boolean answer(String mode, SecurityOwnershipMode ownership, DefaultListableBeanFactory beans) {
        BridgeProperties properties = new BridgeProperties();
        properties.setOwnership(ownership);
        properties.setEnvironment(new MockEnvironment()
                .withProperty(ContexaOperatingProfile.PROP_MODE, mode)
                .withProperty(ContexaOperatingProfile.PROP_OWNERSHIP, ownership.name()));
        return AiBridgeUserMirrorSyncAutoConfiguration.applicationsUsersAreContexaAccounts(properties, beans).getAsBoolean();
    }
}
