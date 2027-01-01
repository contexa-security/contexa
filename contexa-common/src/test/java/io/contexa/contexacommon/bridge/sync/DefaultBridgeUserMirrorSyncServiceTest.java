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
package io.contexa.contexacommon.bridge.sync;

import io.contexa.contexacommon.entity.BridgeUserProfile;
import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.BridgeUserProfileRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextSnapshot;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationEffect;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserEmailProvider;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncResult;
import io.contexa.contexacommon.security.bridge.sync.DefaultBridgeUserMirrorSyncService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class DefaultBridgeUserMirrorSyncServiceTest {

    @Test
    @DisplayName("The copy and profile of a legacy user are made, the address is left empty when there is none, and the whole attributes are not stored")
    void shouldProvisionBridgeManagedShadowUserAndProfile() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository,
                bridgeUserProfileRepository,
                properties,
                ContexaJsonMappers.mapper(),
                null
        );

        when(userRepository.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), anyString())).thenReturn(Optional.empty());
        when(bridgeUserProfileRepository.findById(anyLong())).thenReturn(Optional.empty());
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));

        BridgeUserMirrorSyncResult result = service.sync(
                authenticationStamp(),
                authorizationStamp(),
                requestContext()
        );

        ArgumentCaptor<Users> userCaptor = ArgumentCaptor.forClass(Users.class);
        verify(userRepository).save(userCaptor.capture());
        Users savedUser = userCaptor.getValue();
        assertThat(savedUser.getUsername()).startsWith("brg_");
        assertThat(savedUser.isBridgeManaged()).isTrue();
        assertThat(savedUser.isExternalAuthOnly()).isTrue();
        assertThat(savedUser.getExternalSubjectId()).isEqualTo("USR001");
        assertThat(savedUser.getAuthenticationSource()).isEqualTo("SESSION");
        assertThat(savedUser.getOrganizationId()).isEqualTo("org-a");
        assertThat(savedUser.getDepartment()).isEqualTo("finance");
        assertThat(savedUser.getPosition()).isEqualTo("manager");
        assertThat(savedUser.getEmail()).isNull();
        assertThat(savedUser.getLastLoginIp()).isEqualTo("10.0.0.10");

        ArgumentCaptor<BridgeUserProfile> profileCaptor = ArgumentCaptor.forClass(BridgeUserProfile.class);
        verify(bridgeUserProfileRepository).save(profileCaptor.capture());
        BridgeUserProfile profile = profileCaptor.getValue();
        assertThat(profile.getSourceSystem()).isEqualTo("SESSION");
        assertThat(profile.getAuthenticationType()).isEqualTo("SESSION");
        assertThat(profile.getAuthenticationAssurance()).isEqualTo("HIGH");
        assertThat(profile.getLastAuthoritiesJson()).contains("ROLE_ADMIN");
        assertThat(profile.getLastAttributesJson()).isNull();
        assertThat(profile.getSessionId()).isNull();
        // A new profile keeps a null id so that JPA persists it; @MapsId derives the id from the user.
        assertThat(profile.getUserId()).isNull();
        assertThat(profile.getUser()).isSameAs(userCaptor.getValue());

        assertThat(result).isNotNull();
        assertThat(result.internalUserId()).isEqualTo(100L);
        assertThat(result.internalUsername()).startsWith("brg_");
        assertThat(result.externalSubjectId()).isEqualTo("USR001");
        assertThat(result.bridgeManaged()).isTrue();
        assertThat(result.externalAuthOnly()).isTrue();
        assertThat(result.created()).isTrue();
    }

    private static DefaultBridgeUserMirrorSyncService syncing(UserRepository users, BridgeUserProfileRepository profiles,
                                                              BridgeUserEmailProvider provider) {
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(users, profiles,
                new BridgeProperties(), ContexaJsonMappers.mapper(), null);
        service.setEmailProvider(provider);
        when(users.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(users.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(users.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            return user;
        });
        when(profiles.findById(anyLong())).thenReturn(Optional.empty());
        when(profiles.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));
        return service;
    }

    @Test
    @DisplayName("The application tells the address of a user who carries none")
    void q1_theApplicationTellsTheAddressOfAUserWhoCarriesNone() {
        UserRepository users = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = syncing(users, mock(BridgeUserProfileRepository.class),
                principal -> "USR001".equals(principal) ? "Real.Person@corp.example" : null);

        service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        ArgumentCaptor<Users> saved = ArgumentCaptor.forClass(Users.class);
        verify(users).save(saved.capture());
        assertThat(saved.getValue().getEmail()).isEqualTo("real.person@corp.example");
    }

    @Test
    @DisplayName("When neither the legacy application nor the address provider gives an address, none is made up and it stays empty")
    void q1_anApplicationWithNoAddressLeavesNone() {
        UserRepository users = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = syncing(users, mock(BridgeUserProfileRepository.class), principal -> null);

        service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        ArgumentCaptor<Users> saved = ArgumentCaptor.forClass(Users.class);
        verify(users).save(saved.capture());
        assertThat(saved.getValue().getEmail()).isNull();
    }

    @Test
    @DisplayName("An address an administrator entered stands")
    void q1_anAddressAnAdministratorEnteredStands() {
        UserRepository users = mock(UserRepository.class);
        boolean[] asked = {false};
        DefaultBridgeUserMirrorSyncService service = syncing(users, mock(BridgeUserProfileRepository.class), principal -> {
            asked[0] = true;
            return "other@corp.example";
        });
        Users existing = new Users();
        existing.setId(100L);
        existing.setEmail("entered@corp.example");
        when(users.findByBridgeSubjectKey(anyString())).thenReturn(Optional.of(existing));

        service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        assertThat(asked[0]).isFalse();
        assertThat(existing.getEmail()).isEqualTo("entered@corp.example");
    }

    @Test
    @DisplayName("The text of a list an older version kept for the one address of a SAML assertion is replaced by the address")
    void theTextOfAListKeptForAnAddressIsReplaced() {
        UserRepository users = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = syncing(users, mock(BridgeUserProfileRepository.class),
                principal -> "kim@corp.example");
        Users existing = new Users();
        existing.setId(100L);
        existing.setEmail("[kim@corp.example]");
        when(users.findByBridgeSubjectKey(anyString())).thenReturn(Optional.of(existing));

        service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        assertThat(existing.getEmail()).isEqualTo("kim@corp.example");
    }

    @Test
    @DisplayName("A provider that fails stops nothing")
    void q1_aProviderThatFailsStopsNothing() {
        UserRepository users = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = syncing(users, mock(BridgeUserProfileRepository.class), principal -> {
            throw new IllegalStateException("directory down");
        });

        BridgeUserMirrorSyncResult result = service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        assertThat(result).isNotNull();
    }

    @Test
    @DisplayName("a node that finds no copy takes the copy key's lock, looks again, and uses the copy another node made meanwhile")
    void aNodeThatFindsNoCopyLocksAndLooksAgain() {
        BridgeProperties properties = new BridgeProperties();
        properties.getSync().setMinRefreshIntervalSeconds(3600);
        String copyKey = "brg_" + sha256("SUBJECT|org-a|USR001");
        AtomicReference<Users> stored = new AtomicReference<>();
        AtomicReference<BridgeUserProfile> storedProfile = new AtomicReference<>();

        UserRepository otherNodeUsers = mock(UserRepository.class);
        BridgeUserProfileRepository otherNodeProfiles = mock(BridgeUserProfileRepository.class);
        when(otherNodeUsers.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            stored.set(user);
            return user;
        });
        when(otherNodeProfiles.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> {
            storedProfile.set(invocation.getArgument(0));
            return invocation.getArgument(0);
        });
        new DefaultBridgeUserMirrorSyncService(otherNodeUsers, otherNodeProfiles, properties, ContexaJsonMappers.mapper(), null)
                .sync(authenticationStamp(), authorizationStamp(), requestContext());
        assertThat(stored.get()).as("the copy the other node made").isNotNull();

        UserRepository users = mock(UserRepository.class);
        BridgeUserProfileRepository profiles = mock(BridgeUserProfileRepository.class);
        AtomicBoolean locked = new AtomicBoolean();
        when(users.lockCopyCreation(anyLong())).thenAnswer(invocation -> {
            locked.set(true);
            return 1;
        });
        when(users.findByBridgeSubjectKey(anyString()))
                .thenAnswer(invocation -> locked.get() ? Optional.ofNullable(stored.get()) : Optional.empty());
        when(profiles.findById(anyLong())).thenAnswer(invocation -> Optional.ofNullable(storedProfile.get()));

        BridgeUserMirrorSyncResult result = new DefaultBridgeUserMirrorSyncService(users, profiles, properties,
                ContexaJsonMappers.mapper(), null).sync(authenticationStamp(), authorizationStamp(), requestContext());

        assertThat(result.created()).isFalse();
        assertThat(result.internalUserId()).isEqualTo(100L);
        assertThat(result.internalUsername()).isEqualTo(copyKey);
        InOrder order = inOrder(users);
        order.verify(users).lockCopyCreation(Long.parseUnsignedLong(copyKey.substring(4, 20), 16));
        order.verify(users).findByBridgeSubjectKey(copyKey);
        verify(users, never()).save(any(Users.class));
    }

    @Test
    @DisplayName("a node that finds the copy takes no lock")
    void aNodeThatFindsTheCopyTakesNoLock() {
        UserRepository users = mock(UserRepository.class);
        BridgeUserProfileRepository profiles = mock(BridgeUserProfileRepository.class);
        AtomicReference<Users> stored = new AtomicReference<>();
        when(users.findByBridgeSubjectKey(anyString())).thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        when(users.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            stored.set(user);
            return user;
        });
        when(profiles.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(users, profiles,
                new BridgeProperties(), ContexaJsonMappers.mapper(), null);
        service.sync(authenticationStamp(), authorizationStamp(), requestContext());
        clearInvocations(users, profiles);

        service.sync(authenticationStamp(), authorizationStamp(), requestContext("/reports/view", "GET", "request-2"));

        verify(users, never()).lockCopyCreation(anyLong());
    }

    @Test
    @DisplayName("A synchronisation whose stored values are unchanged writes neither the copy nor the profile and looks it up once by the copy key")
    void shouldSkipWriteWhenPayloadIsUnchangedWithinRefreshInterval() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        properties.getSync().setMinRefreshIntervalSeconds(3600);

        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository,
                bridgeUserProfileRepository,
                properties,
                ContexaJsonMappers.mapper(),
                null
        );
        String bridgeSubjectKey = "brg_" + sha256("SUBJECT|org-a|USR001");
        AtomicReference<Users> stored = new AtomicReference<>();
        AtomicReference<BridgeUserProfile> storedProfile = new AtomicReference<>();
        when(userRepository.findByBridgeSubjectKey(anyString())).thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        when(bridgeUserProfileRepository.findById(anyLong()))
                .thenAnswer(invocation -> Optional.ofNullable(storedProfile.get()));
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            stored.set(user);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> {
            storedProfile.set(invocation.getArgument(0));
            return invocation.getArgument(0);
        });
        service.sync(authenticationStamp(), authorizationStamp(), requestContext());
        clearInvocations(userRepository, bridgeUserProfileRepository);

        BridgeUserMirrorSyncResult result = service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        assertThat(result).isNotNull();
        assertThat(result.internalUserId()).isEqualTo(100L);
        assertThat(result.internalUsername()).isEqualTo(bridgeSubjectKey);
        assertThat(result.created()).isFalse();
        assertThat(result.updated()).isFalse();
        verify(userRepository, never()).save(any(Users.class));
        verify(bridgeUserProfileRepository, never()).save(any(BridgeUserProfile.class));
        verify(userRepository, times(1)).findByBridgeSubjectKey(anyString());
    }

    @Test
    @DisplayName("Should skip write when only request URI and method change within refresh interval")
    void shouldSkipWriteWhenOnlyRequestUriAndMethodChangeWithinRefreshInterval() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        properties.getSync().setMinRefreshIntervalSeconds(60);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository,
                bridgeUserProfileRepository,
                properties,
                ContexaJsonMappers.mapper(),
                null
        );

        AtomicReference<Users> storedUser = new AtomicReference<>();
        AtomicReference<BridgeUserProfile> storedProfile = new AtomicReference<>();
        when(userRepository.findByBridgeSubjectKey(anyString()))
                .thenAnswer(invocation -> Optional.ofNullable(storedUser.get()));
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(bridgeUserProfileRepository.findById(anyLong()))
                .thenAnswer(invocation -> Optional.ofNullable(storedProfile.get()));
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            storedUser.set(user);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> {
            BridgeUserProfile profile = invocation.getArgument(0);
            storedProfile.set(profile);
            return profile;
        });

        BridgeUserMirrorSyncResult first = service.sync(authenticationStamp(), authorizationStamp(), requestContext());
        BridgeUserMirrorSyncResult second = service.sync(
                authenticationStamp(),
                authorizationStamp(),
                requestContext("/reports/summary", "POST", "request-2")
        );

        assertThat(first.created()).isTrue();
        assertThat(second.internalUserId()).isEqualTo(100L);
        assertThat(second.created()).isFalse();
        assertThat(second.updated()).isFalse();
        verify(userRepository, times(1)).save(any(Users.class));
        verify(bridgeUserProfileRepository, times(1)).save(any(BridgeUserProfile.class));
        assertThat(storedProfile.get().getLastAttributesJson()).isNull();
    }

    @Test
    @DisplayName("Should not use tenant ID as organization scope")
    void shouldNotUseTenantIdAsOrganizationScope() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository,
                bridgeUserProfileRepository,
                properties,
                ContexaJsonMappers.mapper(),
                null
        );

        when(userRepository.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationIdIsNull(anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(bridgeUserProfileRepository.findById(anyLong())).thenReturn(Optional.empty());
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(101L);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));

        AuthenticationStamp authenticationStamp = new AuthenticationStamp(
                "USR002",
                "Bob Lee",
                "USER",
                true,
                "SESSION",
                "SESSION",
                "HIGH",
                true,
                Instant.parse("2026-03-24T01:00:00Z"),
                "session-2",
                List.of("ROLE_USER"),
                Map.of(
                        "tenantId", "tenant-only",
                        "department", "finance"
                )
        );

        service.sync(authenticationStamp, authorizationStamp(), requestContext());

        ArgumentCaptor<Users> userCaptor = ArgumentCaptor.forClass(Users.class);
        verify(userRepository).save(userCaptor.capture());
        Users savedUser = userCaptor.getValue();
        assertThat(savedUser.getOrganizationId()).isNull();
        assertThat(savedUser.getBridgeSubjectKey()).isEqualTo("brg_" + sha256("SUBJECT|GLOBAL|USR002"));
        verify(userRepository).findByExternalSubjectIdAndBridgeManagedTrue("USR002");
        verify(userRepository, never()).findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), eq("tenant-only"));
    }

    /** Where Contexa owns the sign-in, its own user got a second row named by a hash, and N users made 2N rows. */
    @Test
    @DisplayName("An account of Contexa gets no copy where Contexa owns the sign-in")
    void anAccountOfContexaGetsNoCopyWhereContexaOwnsTheSignIn() {
        UserRepository userRepository = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = serviceOf(userRepository, SecurityOwnershipMode.CONTEXA_OWNED);
        when(userRepository.findOwnAccountId("USR001")).thenReturn(Optional.of(7L));
        savesWhatItIsGiven(userRepository);

        BridgeUserMirrorSyncResult result = service.sync(authenticationStamp(), authorizationStamp(), requestContext());

        verify(userRepository, never()).save(any(Users.class));
        assertThat(result.internalUserId()).as("what reads the subject of the request reads the account").isEqualTo(7L);
        assertThat(result.internalUsername()).isEqualTo("USR001");
        assertThat(result.bridgeManaged()).isFalse();
    }

    @Test
    @DisplayName("A signed-in user Contexa has no account for keeps its copy where Contexa owns the sign-in")
    void aSignedInUserContexaHasNoAccountForKeepsItsCopyWhereContexaOwnsTheSignIn() {
        UserRepository userRepository = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = serviceOf(userRepository, SecurityOwnershipMode.CONTEXA_OWNED);
        savesWhatItIsGiven(userRepository);

        assertThat(service.sync(authenticationStamp(), authorizationStamp(), requestContext())).isNotNull();

        verify(userRepository).save(any(Users.class));
    }

    /** The application's user of a Contexa account's name is another person: only the copy is ever matched to it. */
    @Test
    @DisplayName("An application user keeps its copy where the application owns the sign-in")
    void anApplicationUserKeepsItsCopyWhereTheApplicationOwnsTheSignIn() {
        UserRepository userRepository = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = serviceOf(userRepository, SecurityOwnershipMode.HOST_OWNED);
        when(userRepository.findOwnAccountId("USR001")).thenReturn(Optional.of(7L));
        savesWhatItIsGiven(userRepository);

        assertThat(service.sync(authenticationStamp(), authorizationStamp(), requestContext()).bridgeManaged()).isTrue();

        verify(userRepository).save(any(Users.class));
    }

    private static DefaultBridgeUserMirrorSyncService serviceOf(UserRepository userRepository, SecurityOwnershipMode ownership) {
        BridgeUserProfileRepository profiles = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        properties.setOwnership(ownership);
        when(profiles.findById(anyLong())).thenReturn(Optional.empty());
        when(profiles.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));
        return new DefaultBridgeUserMirrorSyncService(userRepository, profiles, properties, ContexaJsonMappers.mapper(), null);
    }

    private static void savesWhatItIsGiven(UserRepository userRepository) {
        when(userRepository.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(100L);
            return user;
        });
    }

    /**
     * A value from the host longer than its column (a distinguished
     * name as the department, a phone number with an extension, a signed avatar URL, a long subject as the name)
     * failed the whole copy of the user on every request, with an error and a stack trace each time, and the user
     * stayed without a copy (no step-up factor, no identity-bound feature). The copy keeps the user; each value is cut
     * to its column.
     */
    @Test
    @DisplayName("Values longer than their columns are cut, not failed")
    void valuesLongerThanTheirColumnsAreCutNotFailed() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository, bridgeUserProfileRepository, new BridgeProperties(), ContexaJsonMappers.mapper(), null);
        when(userRepository.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationIdIsNull(anyString(), anyString()))
                .thenReturn(Optional.empty());
        when(bridgeUserProfileRepository.findById(anyLong())).thenReturn(Optional.empty());
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(7L);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));
        String subject = "cn=" + "a".repeat(150) + ",dc=corp";
        AuthenticationStamp stamp = new AuthenticationStamp(subject, null, "U".repeat(80), true, "S".repeat(120),
                "SESSION", "HIGH", true, Instant.parse("2026-03-24T01:00:00Z"), "session-1", List.of("ROLE_USER"),
                Map.of("department", "OU=" + "d".repeat(200), "position", "p".repeat(200),
                        "phone", "+82-2-1234-5678 ext. 99999", "avatarUrl", "https://cdn.example/" + "x".repeat(600),
                        "locale", "ko-KR-u-ca-hanja", "timezone", "Asia/" + "z".repeat(80),
                        "email", "e".repeat(300) + "@corp.example"));

        BridgeUserMirrorSyncResult result = service.sync(stamp, authorizationStamp(), requestContext());

        ArgumentCaptor<Users> saved = ArgumentCaptor.forClass(Users.class);
        verify(userRepository).save(saved.capture());
        Users user = saved.getValue();
        assertThat(result).as("the user is mirrored").isNotNull();
        assertThat(user.getName()).hasSizeLessThanOrEqualTo(100).startsWith("cn=");
        assertThat(user.getDepartment()).hasSize(100);
        assertThat(user.getPosition()).hasSize(100);
        assertThat(user.getPhone()).hasSizeLessThanOrEqualTo(20);
        assertThat(user.getProfileImageUrl()).hasSizeLessThanOrEqualTo(500);
        assertThat(user.getLocale()).hasSizeLessThanOrEqualTo(10);
        assertThat(user.getTimezone()).hasSizeLessThanOrEqualTo(50);
        assertThat(user.getAuthenticationSource()).hasSizeLessThanOrEqualTo(100);
        assertThat(user.getPrincipalType()).hasSizeLessThanOrEqualTo(50);
        assertThat(user.getEmail()).as("an address longer than the column is not kept, and none is made up").isNull();
        assertThat(user.getExternalSubjectId()).isEqualTo(subject);
    }

    @Test
    @DisplayName("A cut value does not make every request an update")
    void aCutValueDoesNotMakeEveryRequestAnUpdate() throws Exception {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        BridgeProperties properties = new BridgeProperties();
        properties.getSync().setMinRefreshIntervalSeconds(3600);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository, bridgeUserProfileRepository, properties, ContexaJsonMappers.mapper(), null);
        AtomicReference<Users> stored = new AtomicReference<>();
        AtomicReference<BridgeUserProfile> storedProfile = new AtomicReference<>();
        when(userRepository.findByBridgeSubjectKey(anyString())).thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationIdIsNull(anyString(), anyString()))
                .thenAnswer(invocation -> Optional.ofNullable(stored.get()));
        when(bridgeUserProfileRepository.findById(anyLong())).thenAnswer(invocation -> Optional.ofNullable(storedProfile.get()));
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> {
            Users user = invocation.getArgument(0);
            user.setId(7L);
            stored.set(user);
            return user;
        });
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> {
            BridgeUserProfile profile = invocation.getArgument(0);
            storedProfile.set(profile);
            return profile;
        });
        AuthenticationStamp stamp = new AuthenticationStamp("USR009", "Alice", "USER", true, "SESSION", "SESSION", "HIGH",
                true, Instant.parse("2026-03-24T01:00:00Z"), "session-1", List.of("ROLE_USER"),
                Map.of("department", "OU=" + "d".repeat(200)));

        service.sync(stamp, authorizationStamp(), requestContext());
        service.sync(stamp, authorizationStamp(), requestContext());

        verify(userRepository, times(1)).save(any(Users.class));
    }

    @Test
    @DisplayName("A subject longer than its column is not mirrored and does not fail")
    void aSubjectLongerThanItsColumnIsNotMirroredAndDoesNotFail() {
        UserRepository userRepository = mock(UserRepository.class);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository, mock(BridgeUserProfileRepository.class), new BridgeProperties(), ContexaJsonMappers.mapper(), null);
        AuthenticationStamp stamp = new AuthenticationStamp("s".repeat(300), "Alice", "USER", true, "SESSION", "SESSION",
                "HIGH", true, Instant.parse("2026-03-24T01:00:00Z"), "session-1", List.of("ROLE_USER"), Map.of());

        BridgeUserMirrorSyncResult result = service.sync(stamp, authorizationStamp(), requestContext());

        assertThat(result).isNull();
        verify(userRepository, never()).save(any(Users.class));
    }

    private AuthenticationStamp authenticationStamp() {
        return new AuthenticationStamp(
                "USR001",
                "Alice Kim",
                "USER",
                true,
                "SESSION",
                "SESSION",
                "HIGH",
                true,
                Instant.parse("2026-03-24T01:00:00Z"),
                "session-1",
                List.of("ROLE_ADMIN", "REPORT_EXPORT"),
                Map.of(
                        "tenantId", "tenant-a",
                        "organizationId", "org-a",
                        "department", "finance",
                        "position", "manager"
                )
        );
    }

    private AuthorizationStamp authorizationStamp() {
        return new AuthorizationStamp(
                "USR001",
                "/reports/export",
                "GET",
                AuthorizationEffect.ALLOW,
                true,
                List.of("finance"),
                "policy-1",
                "v1",
                "SESSION",
                Instant.parse("2026-03-24T01:00:01Z"),
                List.of("ROLE_ADMIN"),
                List.of("REPORT_EXPORT"),
                Map.of("policyId", "policy-1")
        );
    }

    private RequestContextSnapshot requestContext() {
        return requestContext("/reports/export", "GET", "request-1");
    }

    private RequestContextSnapshot requestContext(String requestUri, String method, String requestId) {
        return new RequestContextSnapshot(
                requestUri,
                method,
                "10.0.0.10",
                "JUnit",
                "session-1",
                requestId,
                requestUri,
                null,
                false,
                Instant.parse("2026-03-24T01:00:02Z")
        );
    }

    private String sha256(String value) {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-256");
            byte[] digest = messageDigest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder builder = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                builder.append(String.format("%02x", b));
            }
            return builder.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException(ex);
        }
    }

    @Test
    @DisplayName("The copies of many new users carry a password no one knows and cost no hash each")
    void theCopiesOfManyNewUsersCarryAPasswordNoOneKnowsAndCostNoHashEach() {
        UserRepository userRepository = mock(UserRepository.class);
        BridgeUserProfileRepository bridgeUserProfileRepository = mock(BridgeUserProfileRepository.class);
        DefaultBridgeUserMirrorSyncService service = new DefaultBridgeUserMirrorSyncService(
                userRepository, bridgeUserProfileRepository, new BridgeProperties(), ContexaJsonMappers.mapper(), null);
        when(userRepository.findByBridgeSubjectKey(anyString())).thenReturn(Optional.empty());
        when(userRepository.findByExternalSubjectIdAndAuthenticationSourceAndOrganizationId(anyString(), anyString(), anyString())).thenReturn(Optional.empty());
        when(bridgeUserProfileRepository.findById(anyLong())).thenReturn(Optional.empty());
        when(userRepository.save(any(Users.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(bridgeUserProfileRepository.save(any(BridgeUserProfile.class))).thenAnswer(invocation -> invocation.getArgument(0));

        service.sync(authenticationStamp(), authorizationStamp(), requestContext());
        long began = System.nanoTime();
        for (int i = 0; i < 40; i++) {
            service.sync(authenticationStamp(), authorizationStamp(), requestContext());
        }
        long millis = (System.nanoTime() - began) / 1_000_000;

        ArgumentCaptor<Users> saved = ArgumentCaptor.forClass(Users.class);
        verify(userRepository, atLeast(2)).save(saved.capture());
        assertThat(saved.getAllValues()).allSatisfy(user -> assertThat(user.getPassword()).startsWith("{bcrypt}$2"));
        assertThat(saved.getAllValues().stream().map(Users::getPassword).distinct().count()).isEqualTo(1);
        // 40 new copies; a hash each would take seconds
        assertThat(millis).isLessThan(2000);
    }
}
