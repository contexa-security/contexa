/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.autoconfigure.iam;

import io.contexa.contexacommon.repository.LoginAttemptIpRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.HeldBean;
import io.contexa.contexacore.autonomous.blocking.BlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.ThreatScoreUtil;
import io.contexa.contexacore.security.AIOAuth2SecurityContextRepository;
import io.contexa.contexacore.security.AISessionSecurityContextRepository;
import io.contexa.contexacore.security.ContexaUserStore;
import io.contexa.contexaiam.admin.web.auth.service.PasswordPolicyService;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class IamSecurityCoreAutoConfigurationOAuth2RepositoryTest {

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(IamSecurityCoreAutoConfiguration.class))
                .withBean(UserRepository.class, () -> mock(UserRepository.class))
                .withBean(LoginAttemptIpRepository.class, () -> mock(LoginAttemptIpRepository.class))
                .withBean(PasswordPolicyService.class, () -> mock(PasswordPolicyService.class))
                .withBean(ZeroTrustActionRepository.class, () -> mock(ZeroTrustActionRepository.class))
                .withBean(ThreatScoreUtil.class, () -> mock(ThreatScoreUtil.class))
                .withBean(BlockingSignalBroadcaster.class, () -> mock(BlockingSignalBroadcaster.class))
                .withBean(ContexaUserStore.BEAN_NAME, UserDetailsService.class, () -> mock(UserDetailsService.class));
    }

    @Test
    void oauth2RepositoryBeanIsHeldAndGuardedByJwtAuthenticationTokenOnClass() {
        assertThat(IamSecurityCoreAutoConfiguration.SESSION_CONTEXT_REPOSITORY)
                .isEqualTo(AISessionSecurityContextRepository.BEAN_NAME);
        assertThat(IamSecurityCoreAutoConfiguration.ADMIN_SESSION_CONTEXT_REPOSITORY)
                .isEqualTo(AISessionSecurityContextRepository.ADMIN_BEAN_NAME);
        assertThat(IamSecurityCoreAutoConfiguration.OAUTH2_CONTEXT_REPOSITORY)
                .isEqualTo(AIOAuth2SecurityContextRepository.BEAN_NAME);

        runner().run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.containsBean(AIOAuth2SecurityContextRepository.BEAN_NAME)).isTrue();
            assertThat(context.getBeanProvider(AIOAuth2SecurityContextRepository.class).getIfAvailable()).isNull();
            Object bean = context.getBean(AIOAuth2SecurityContextRepository.BEAN_NAME);
            assertThat(bean).isInstanceOf(HeldBean.class);
            assertThat(((HeldBean<?>) bean).get()).isInstanceOf(AIOAuth2SecurityContextRepository.class);
        });

        runner().withClassLoader(new FilteredClassLoader(JwtAuthenticationToken.class))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.containsBean(AIOAuth2SecurityContextRepository.BEAN_NAME)).isFalse();
                });
    }
}
