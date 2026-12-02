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
package io.contexa.contexaiam.security.core;

import io.contexa.contexacommon.domain.UserDto;
import io.contexa.contexacommon.security.LoginAddressBlockedException;
import io.contexa.contexacommon.security.LoginPolicyHandler;
import io.contexa.contexacommon.security.UnifiedCustomUserDetails;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class CustomAuthenticationProviderTest {

    /** The right password from a blocked address once signed in; the block is read before the credentials are. */
    @Test
    @DisplayName("A blocked address is refused without reading the credentials")
    void aBlockedAddressIsRefusedWithoutReadingTheCredentials() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        LoginPolicyHandler loginPolicyHandler = mock(LoginPolicyHandler.class);
        doThrow(new LoginAddressBlockedException("blocked")).when(loginPolicyHandler).checkSignInAddress("admin");
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(userDetailsService, passwordEncoder, loginPolicyHandler);

        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("admin", "right-password")))
                .isInstanceOf(LoginAddressBlockedException.class);
        verifyNoInteractions(userDetailsService, passwordEncoder);
    }

    @Test
    @DisplayName("Should reject password authentication for an external-authentication-only account")
    void shouldRejectPasswordAuthenticationForExternalAuthOnlyAccount() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        LoginPolicyHandler loginPolicyHandler = mock(LoginPolicyHandler.class);
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(userDetailsService, passwordEncoder, loginPolicyHandler);

        UserDto account = UserDto.builder()
                .id(100L)
                .username("brg_sync_user")
                .password("{noop}BRIDGE_EXTERNAL_ONLY::seed")
                .name("Bridge User")
                .enabled(true)
                .externalAuthOnly(true)
                .build();
        UnifiedCustomUserDetails userDetails = new UnifiedCustomUserDetails(account, Set.of());
        when(userDetailsService.loadUserByUsername("brg_sync_user")).thenReturn(userDetails);
        when(passwordEncoder.matches("pw", "{noop}BRIDGE_EXTERNAL_ONLY::seed")).thenReturn(true);

        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("brg_sync_user", "pw")))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("External authentication only account");
    }

    @Test
    @DisplayName("Should authenticate a local account when the password matches")
    void shouldAuthenticateLocalAccountWhenPasswordMatches() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        LoginPolicyHandler loginPolicyHandler = mock(LoginPolicyHandler.class);
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(userDetailsService, passwordEncoder, loginPolicyHandler);

        UserDto account = UserDto.builder()
                .id(101L)
                .username("local-user")
                .password("encoded")
                .name("Local User")
                .enabled(true)
                .externalAuthOnly(false)
                .build();
        UnifiedCustomUserDetails userDetails = new UnifiedCustomUserDetails(account, Set.of());
        when(userDetailsService.loadUserByUsername("local-user")).thenReturn(userDetails);
        when(passwordEncoder.matches("pw", "encoded")).thenReturn(true);

        UsernamePasswordAuthenticationToken authentication = new UsernamePasswordAuthenticationToken("local-user", "pw");
        var result = provider.authenticate(authentication);

        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getName()).isEqualTo("local-user");
    }

    /**
     * The store is the application's own when it has exactly one, and its account is no account of Contexa's. Taken for
     * one, it failed with a class cast: 500 at every sign-in of such an application.
     */
    @Test
    @DisplayName("An account of the application's own store signs in as it is")
    void anAccountOfTheApplicationsOwnStoreSignsInAsItIs() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        LoginPolicyHandler loginPolicyHandler = mock(LoginPolicyHandler.class);
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(userDetailsService, passwordEncoder, loginPolicyHandler);

        UserDetails own = User.withUsername("host-user").password("encoded").roles("USER").build();
        when(userDetailsService.loadUserByUsername("host-user")).thenReturn(own);
        when(passwordEncoder.matches("pw", "encoded")).thenReturn(true);

        var result = provider.authenticate(new UsernamePasswordAuthenticationToken("host-user", "pw"));

        assertThat(result.isAuthenticated()).isTrue();
        assertThat(result.getPrincipal()).isSameAs(own);
        assertThat(result.getName()).isEqualTo("host-user");
        assertThat(result.getAuthorities()).extracting(Object::toString).containsExactly("ROLE_USER");
    }

    @Test
    @DisplayName("An unknown user and a wrong password fail alike and cost the same password check")
    void anUnknownUserAndAWrongPasswordFailAlikeAndCostTheSamePasswordCheck() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        when(passwordEncoder.encode(any())).thenReturn("decoy");
        when(userDetailsService.loadUserByUsername("ghost"))
                .thenThrow(new UsernameNotFoundException("User not found: ghost"));
        when(userDetailsService.loadUserByUsername("alice")).thenReturn(new UnifiedCustomUserDetails(
                UserDto.builder().username("alice").password("encoded").enabled(true).build(), Set.of()));
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(
                userDetailsService, passwordEncoder, mock(LoginPolicyHandler.class));

        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("ghost", "pw")))
                .isExactlyInstanceOf(BadCredentialsException.class)
                .hasMessage("Invalid username or password.");
        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("alice", "pw")))
                .isExactlyInstanceOf(BadCredentialsException.class)
                .hasMessage("Invalid username or password.");

        verify(passwordEncoder, times(1)).matches("pw", "decoy");
        verify(passwordEncoder, times(1)).matches("pw", "encoded");
    }

    @Test
    @DisplayName("A locked account costs the password check a wrong password costs")
    void aLockedAccountCostsThePasswordCheckAWrongPasswordCosts() {
        UserDetailsService userDetailsService = mock(UserDetailsService.class);
        PasswordEncoder passwordEncoder = mock(PasswordEncoder.class);
        when(passwordEncoder.encode(any())).thenReturn("decoy");
        when(userDetailsService.loadUserByUsername("locked")).thenReturn(new UnifiedCustomUserDetails(
                UserDto.builder().username("locked").password("encoded").enabled(true).accountLocked(true).build(),
                Set.of()));
        CustomAuthenticationProvider provider = new CustomAuthenticationProvider(
                userDetailsService, passwordEncoder, mock(LoginPolicyHandler.class));

        assertThatThrownBy(() -> provider.authenticate(new UsernamePasswordAuthenticationToken("locked", "pw")))
                .isInstanceOf(LockedException.class);

        verify(passwordEncoder, times(1)).matches("pw", "decoy");
    }
}
