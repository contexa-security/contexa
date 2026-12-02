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

import org.springframework.security.core.userdetails.UserDetailsService;
import io.contexa.contexacommon.operating.ContexaOperatingProfileException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@ExtendWith(OutputCaptureExtension.class)
class SandboxSecurityChainDiagnosticsTest {

    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class,
                    ServletWebSecurityAutoConfiguration.class))
            .withBean(SandboxSecurityChainDiagnostics.class);

    /** Every request would ask for a sign-in that nobody can complete, and there is no user for a decision to be about. */
    @Test
    void anApplicationWithoutAnySignInIsToldInsteadOfLockedOut() {
        runner.run(context -> assertThat(context).getFailure()
                .isInstanceOf(ContexaOperatingProfileException.class)
                .hasMessageContaining("no SecurityFilterChain and no users of its own"));
    }

    /** Contexa's store serves its console; the application's visitors cannot sign in with it. */
    @Test
    void contexasOwnStoreIsNotASignInOfTheApplication() {
        runner.withBean("contexaUnifiedUserDetailsService", UserDetailsService.class, () -> mock(UserDetailsService.class))
                .run(context -> assertThat(context).getFailure().isInstanceOf(ContexaOperatingProfileException.class));
    }

    @Test
    void reportsWhenOnlySpringBootDefaultChainIsPresent(CapturedOutput output) {
        runner.withBean("applicationUsers", UserDetailsService.class, () -> mock(UserDetailsService.class)).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(SandboxSecurityChainDiagnostics.class).onlySpringBootDefaultChains()).isTrue();
            assertThat(output).contains("SANDBOX mode: the application declares users of its own and no SecurityFilterChain");
        });
    }

    /** The setting it used to name is refused at start for this very application (ContexaOperatingProfile). */
    @Test
    void advisesWhatThisApplicationCanDo(CapturedOutput output) {
        runner.withBean("applicationUsers", UserDetailsService.class, () -> mock(UserDetailsService.class)).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(output).contains("@EnableAISecurity(mode = SecurityMode.FULL)");
            assertThat(output).doesNotContain("contexa.bridge.ownership");
        });
    }

    @Test
    void staysSilentWhenTheHostDeclaresItsOwnChain(CapturedOutput output) {
        runner.withUserConfiguration(HostChainConfiguration.class).run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context.getBean(SandboxSecurityChainDiagnostics.class).onlySpringBootDefaultChains()).isFalse();
            assertThat(output).doesNotContain("SANDBOX mode: the application declares users of its own and no SecurityFilterChain");
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class HostChainConfiguration {

        @Bean
        SecurityFilterChain hostChain(HttpSecurity http) {
            return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll()).build();
        }
    }
}
