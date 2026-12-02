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
package io.contexa.contexaidentity.security.handler.login;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenAuthentication;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationProvider;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A sign-in with a mailed code goes through Spring Security's one-time token provider, which answers with a
 * {@link OneTimeTokenAuthentication}; the login is recorded as a one-time code login, as it was when the provider
 * answered with a {@link OneTimeTokenAuthenticationToken}.
 */
@DisplayName("A sign-in with a one-time code is recorded as such")
class OneTimeTokenSignInFactsTest {

    @Test
    @DisplayName("The authentication Spring Security's one-time token provider answers with is a one-time code login")
    void theProvidersAuthenticationIsAOneTimeCodeLogin() {
        Authentication signedIn = new OneTimeTokenAuthentication(user("bob"),
                List.of(new SimpleGrantedAuthority("ROLE_USER")));

        assertThat(LoginFactsRecorder.methodOf(signedIn)).isEqualTo("ONE_TIME_CODE");
    }

    @Test
    @DisplayName("A code sign-in through the provider records its facts as a one-time code login")
    void aCodeSignInThroughTheProviderIsRecorded() {
        OneTimeTokenService codes = mock(OneTimeTokenService.class);
        when(codes.consume(any(OneTimeTokenAuthenticationToken.class)))
                .thenReturn(new DefaultOneTimeToken("code", "bob", Instant.now().plusSeconds(300)));
        UserDetailsService users = username -> user(username);
        LoginFactsAuthenticationProvider provider =
                new LoginFactsAuthenticationProvider(new OneTimeTokenAuthenticationProvider(codes, users));

        Authentication signedIn = provider.authenticate(new OneTimeTokenAuthenticationToken("code"));

        assertThat(signedIn).isInstanceOf(OneTimeTokenAuthentication.class);
        assertThat(signedIn.getDetails()).isInstanceOf(LoginFactsDetails.class);
        LoginFactsDetails facts = (LoginFactsDetails) signedIn.getDetails();
        assertThat(facts.getAuthenticationType()).isEqualTo("ONE_TIME_CODE");
        assertThat(facts.getMfaCompleted()).isFalse();
    }

    private static User user(String username) {
        return (User) User.withUsername(username).password("unused").roles("USER").build();
    }
}
