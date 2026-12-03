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

import io.contexa.contexacommon.entity.LoginAttemptIp;
import io.contexa.contexacommon.entity.PasswordPolicy;
import io.contexa.contexacommon.repository.LoginAttemptIpRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexaiam.admin.web.auth.service.PasswordPolicyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.ObjectProvider;

import java.time.LocalDateTime;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The account name of a failed sign-in is kept on the row of the address, in a column of 255 characters. A name
 * longer than that, which anyone can send, made the update fail, marked the transaction rollback-only, and the sign-in
 * answered 500 instead of 401.
 */
class LoginPolicyServiceLongUsernameTest {

    private static final String ADDRESS = "203.0.113.7";
    private static final int COLUMN = LoginAttemptIp.LAST_USERNAME_LENGTH;

    private final UserRepository users = mock(UserRepository.class);
    private final LoginAttemptIpRepository addresses = mock(LoginAttemptIpRepository.class);
    private final PasswordPolicyService policies = mock(PasswordPolicyService.class);
    private final LoginAttemptIpUpserter upserter = mock(LoginAttemptIpUpserter.class);
    private final PasswordPolicy policy = new PasswordPolicy();
    private LoginPolicyService service;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        policy.setMaxFailedAttempts(5);
        policy.setIpMaxFailedAttempts(30);
        policy.setIpWindowMinutes(15);
        when(policies.getCurrentPolicy()).thenReturn(policy);
        service = new LoginPolicyService(users, addresses, policies, upserter, mock(ObjectProvider.class));
    }

    @AfterEach
    void clear() {
        LoginPolicyService.clearRequestState();
    }

    @Test
    @DisplayName("The column holds 255 characters, the length the cut is made to")
    void theColumnLengthIs255() {
        assertThat(COLUMN).isEqualTo(255);
    }

    @Test
    @DisplayName("A name longer than the column is stored cut to the column's length when the address counts the failure")
    void aLongNameIsCutWhenTheCountIsRaised() {
        String name = "u".repeat(300);
        when(addresses.incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), any(String.class))).thenReturn(1);
        when(addresses.findByIpAddress(ADDRESS)).thenReturn(Optional.empty());

        service.onHostSignInFailure(name, ADDRESS, "BAD_CREDENTIALS", "TEST");

        ArgumentCaptor<String> stored = ArgumentCaptor.forClass(String.class);
        verify(addresses).incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), stored.capture());
        assertThat(stored.getValue()).hasSize(COLUMN).isEqualTo(name.substring(0, COLUMN));
    }

    @Test
    @DisplayName("A name longer than the column is cut for the row of a first-seen address as well")
    void aLongNameIsCutWhenTheRowIsInserted() {
        String name = "u".repeat(400);
        when(addresses.incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), any(String.class))).thenReturn(0);
        when(addresses.findByIpAddress(ADDRESS)).thenReturn(Optional.empty());

        service.onHostSignInFailure(name, ADDRESS, "BAD_CREDENTIALS", "TEST");

        ArgumentCaptor<String> inserted = ArgumentCaptor.forClass(String.class);
        verify(upserter).insertIfAbsent(eq(ADDRESS), any(LocalDateTime.class), inserted.capture());
        assertThat(inserted.getValue()).hasSize(COLUMN);
    }

    @Test
    @DisplayName("A name that fits the column is stored as it is")
    void aNameThatFitsIsNotChanged() {
        String name = "n".repeat(COLUMN);
        when(addresses.incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), any(String.class))).thenReturn(1);
        when(addresses.findByIpAddress(ADDRESS)).thenReturn(Optional.empty());

        service.onHostSignInFailure(name, ADDRESS, "BAD_CREDENTIALS", "TEST");

        verify(addresses).incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), eq(name));
    }

    @Test
    @DisplayName("The cut counts characters, so a name of characters outside the basic plane is not cut in the middle of one")
    void theCutKeepsWholeCharacters() {
        String name = "😀".repeat(300);
        when(addresses.incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), any(String.class))).thenReturn(1);
        when(addresses.findByIpAddress(ADDRESS)).thenReturn(Optional.empty());

        service.onHostSignInFailure(name, ADDRESS, "BAD_CREDENTIALS", "TEST");

        ArgumentCaptor<String> stored = ArgumentCaptor.forClass(String.class);
        verify(addresses).incrementFailedAttempts(eq(ADDRESS), any(LocalDateTime.class), stored.capture());
        assertThat(stored.getValue().codePointCount(0, stored.getValue().length())).isEqualTo(COLUMN);
        assertThat(Character.isLowSurrogate(stored.getValue().charAt(0))).isFalse();
        assertThat(Character.isHighSurrogate(stored.getValue().charAt(stored.getValue().length() - 1))).isFalse();
    }
}
