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
package io.contexa.contexaidentity.security.zerotrust.stepup;

import io.contexa.contexacommon.entity.Users;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import io.contexa.contexaidentity.security.zerotrust.ChallengeResolution;
import io.contexa.contexaidentity.security.zerotrust.SandboxStepUp;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.authentication.ott.DefaultOneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.core.Authentication;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/** The verification-only step-up of mode SANDBOX. */
class SandboxStepUpServiceTest {

    private final ZeroTrustActionRepository actions = mock(ZeroTrustActionRepository.class);
    private final ChallengeResolution resolution = mock(ChallengeResolution.class);
    private final UserRepository users = mock(UserRepository.class);
    private final OneTimeTokenService oneTimeTokens = mock(OneTimeTokenService.class);
    private final EmailService email = mock(EmailService.class);
    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/contexa/step-up");
    private final Authentication alice = new TestingAuthenticationToken("alice", null, "ROLE_USER");
    private SandboxStepUpService service;

    @BeforeEach
    void setUp() {
        service = new SandboxStepUpService(actions, resolution, users, "shadow.contexa.local",
                new InMemoryStepUpOptionsStore(), oneTimeTokens, email, null, null, null, null,
                "/login?prompt=login", 5);
        when(email.isMailSenderConfigured()).thenReturn(true);
        when(resolution.releaseChallenge(anyString(), any(), any(), any())).thenReturn(true);
    }

    private Users bridged(String username, String address) {
        Users user = mock(Users.class);
        when(user.getId()).thenReturn(42L);
        when(user.getUsername()).thenReturn(username);
        when(user.getEmail()).thenReturn(address);
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("alice")).thenReturn(List.of(user));
        return user;
    }

    @Test
    @DisplayName("a CHALLENGE in force is what the step-up resolves; the application's re-login link is offered")
    void aChallengeInForceIsResolved() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");

        SandboxStepUpService.Situation situation = service.situation(request, alice);

        assertThat(situation.purpose()).isEqualTo(SandboxStepUpService.Purpose.CHALLENGE);
        assertThat(situation.oneTimeCode()).isTrue();
        assertThat(situation.passkeyRegistrable()).as("no registration under a restriction").isFalse();
        assertThat(situation.reauthenticationUrl()).isEqualTo("/login?prompt=login");
    }

    @Test
    @DisplayName("a user named as the console's key reads its own decision and finds its own bridged copy")
    void aUserNamedAsTheConsolesKeyReadsItsOwnDecision() {
        String own = ZeroTrustUserKey.person("console::rcboss");
        Users user = mock(Users.class);
        when(user.getEmail()).thenReturn("odd@corp.example");
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("console::rcboss")).thenReturn(List.of(user));
        when(actions.getCurrentAction(eq(own), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);

        SandboxStepUpService.Situation situation = service.situation(request,
                new TestingAuthenticationToken("console::rcboss", null, "ROLE_USER"));

        assertThat(situation.decisionKey()).isEqualTo(own);
        assertThat(situation.purpose()).isEqualTo(SandboxStepUpService.Purpose.CHALLENGE);
        assertThat(situation.user()).isSameAs(user);
    }

    @Test
    @DisplayName("a BLOCK is resolved only when an administrator let the user release it by MFA")
    void aBlockOnlyWithReleaseByMfa() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.BLOCK);
        bridged("brg_alice", "alice@corp.example");

        assertThat(service.situation(request, alice).purpose()).isNull();
        when(actions.isBlockMfaPending("alice")).thenReturn(true);
        assertThat(service.situation(request, alice).purpose()).isEqualTo(SandboxStepUpService.Purpose.BLOCK);
    }

    @Test
    @DisplayName("only the bridge's copy of the application user is used, never a Contexa account of the same name")
    void onlyTheBridgedUser() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        when(users.findByExternalSubjectIdAndBridgeManagedTrue("alice")).thenReturn(List.of());

        SandboxStepUpService.Situation situation = service.situation(request, alice);

        assertThat(situation.user()).isNull();
        assertThat(situation.oneTimeCode()).isFalse();
        assertThat(situation.passkey()).isFalse();
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);
        verifyNoInteractions(oneTimeTokens);
    }

    @Test
    @DisplayName("no code goes to the bridge's made-up address")
    void noCodeToAMadeUpAddress() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "brg_alice@shadow.contexa.local");

        assertThat(service.situation(request, alice).oneTimeCode()).isFalse();
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);
        verifyNoInteractions(oneTimeTokens);
    }

    @Test
    @DisplayName("a code sent for a CHALLENGE is told of once it is sent, a code that was not sent or of a BLOCK is not")
    void aCodeSentForAChallengeIsToldOf() {
        List<String> told = new ArrayList<>();
        service.setCodeMailed(told::add);
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.generate(any()))
                .thenThrow(new IllegalStateException("no store"))
                .thenReturn(new DefaultOneTimeToken("123456", "step-up:42", Instant.now()));

        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);
        assertThat(told).as("no code was sent").isEmpty();
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.SENT);
        assertThat(told).containsExactly("alice");
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.TOO_SOON);
        assertThat(told).hasSize(1);
    }

    @Test
    @DisplayName("a code sent to release a BLOCK is no step of a challenge")
    void aCodeOfABlockIsNotToldOf() {
        List<String> told = new ArrayList<>();
        service.setCodeMailed(told::add);
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.BLOCK);
        when(actions.isBlockMfaPending("alice")).thenReturn(true);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.generate(any()))
                .thenReturn(new DefaultOneTimeToken("123456", "step-up:42", Instant.now()));

        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.SENT);
        assertThat(told).isEmpty();
    }

    @Test
    @DisplayName("a code of another user does not resolve the step-up; the user's own code does, without a session")
    void onlyTheUsersOwnCode() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("123456", "step-up:7", Instant.now()));

        assertThat(service.verifyCode(request, alice, "123456")).isFalse();
        verify(resolution, never()).releaseChallenge(anyString(), any(), any(), any());

        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("654321", "step-up:42", Instant.now()));
        assertThat(service.verifyCode(request, alice, "654321")).isTrue();
        verify(resolution).releaseChallenge(eq("alice"), any(), eq(request), any());
        verify(resolution).markMfaVerified(eq("alice"), any());
        assertThat(request.getSession(false)).as("the application's session is not touched").isNull();
    }

    @Test
    @DisplayName("a BLOCK released by MFA is released through the shared resolution")
    void aBlockReleasedByMfa() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.BLOCK);
        when(actions.isBlockMfaPending("alice")).thenReturn(true);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("654321", "step-up:42", Instant.now()));

        assertThat(service.verifyCode(request, alice, "654321")).isTrue();
        verify(resolution).releaseBlockByMfa("alice", SessionFingerprintUtil.verificationContext(request));
        verify(resolution, never()).releaseChallenge(anyString(), any(), any(), any());
    }

    private final Authentication console = new TestingAuthenticationToken("rcboss", null, "ROLE_ADMIN");

    private MockHttpServletRequest consoleRequest() {
        MockHttpServletRequest marked = new MockHttpServletRequest("POST", SandboxStepUp.CONSOLE_STEP_UP_PATH);
        marked.setRequestedSessionId("console-session");
        ConsoleSession.mark(marked);
        return marked;
    }

    private Users account(String name, String address, boolean bridgeManaged) {
        Users user = mock(Users.class);
        when(user.getId()).thenReturn(7L);
        when(user.getUsername()).thenReturn(name);
        when(user.getEmail()).thenReturn(address);
        when(user.isBridgeManaged()).thenReturn(bridgeManaged);
        when(users.findByUsername(name)).thenReturn(Optional.of(user));
        return user;
    }

    @Test
    @DisplayName("a console session under a BLOCK verifies its own key, without the user's pending flag")
    void aConsoleSessionVerifiesItsOwnKey() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        account("rcboss", "boss@corp.example", false);

        SandboxStepUpService.Situation situation = service.situation(consoleRequest(), console);

        assertThat(situation.decisionKey()).isEqualTo("console::rcboss");
        assertThat(situation.purpose()).isEqualTo(SandboxStepUpService.Purpose.BLOCK);
        assertThat(situation.oneTimeCode()).isTrue();
    }

    @Test
    @DisplayName("the BLOCK of the application's user of that name is nothing to a console session")
    void theApplicationsBlockIsNotTheConsoles() {
        when(actions.getCurrentAction(eq("rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.ALLOW);
        account("rcboss", "boss@corp.example", false);

        assertThat(service.situation(consoleRequest(), console).purpose()).isNull();
    }

    @Test
    @DisplayName("a request of the application's chain never reaches the console's key or its account")
    void theApplicationsChainStaysOnItsSide() {
        when(actions.getCurrentAction(eq("rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        Authentication applicationUser = new TestingAuthenticationToken("rcboss", null, "ROLE_ADMIN");

        SandboxStepUpService.Situation situation = service.situation(request, applicationUser);

        assertThat(situation.decisionKey()).isEqualTo("rcboss");
        assertThat(situation.purpose()).as("the pending flag is still the user's way in").isNull();
        assertThat(situation.user()).isNull();
        verify(users, never()).findByUsername(anyString());
    }

    @Test
    @DisplayName("the bridge's copy of an application user is no account of the console: no factor goes to it")
    void aBridgedCopyIsNoConsoleAccount() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        account("rcboss", "someone@corp.example", true);

        SandboxStepUpService.Situation situation = service.situation(consoleRequest(), console);

        assertThat(situation.user()).isNull();
        assertThat(situation.oneTimeCode()).isFalse();
        assertThat(service.sendCode(consoleRequest(), console)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);
        verifyNoInteractions(oneTimeTokens);
    }

    @Test
    @DisplayName("a console session is offered no passkey to enrol, and not the application's re-login")
    void aConsoleSessionIsOfferedNoEnrolment() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.ALLOW);
        account("rcboss", "boss@corp.example", false);

        SandboxStepUpService.Situation situation = service.situation(consoleRequest(), console);

        assertThat(situation.passkeyEnrollable()).isFalse();
        assertThat(situation.passkeyRegistrable()).isFalse();
        assertThat(situation.reauthenticationUrl()).isNull();
    }

    @Test
    @DisplayName("the code of a console session answers its own key, for its own context")
    void theCodeOfAConsoleSession() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        account("rcboss", "boss@corp.example", false);
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("654321", "step-up:7", Instant.now()));
        MockHttpServletRequest marked = consoleRequest();

        assertThat(service.verifyCode(marked, console, "654321")).isTrue();

        verify(resolution).releaseBlockByMfa("console::rcboss", SessionFingerprintUtil.verificationContext(marked));
    }

    @Test
    @DisplayName("a code made for another account answers nothing")
    void theCodeOfAnotherAccount() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        account("rcboss", "boss@corp.example", false);
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("654321", "step-up:8", Instant.now()));

        assertThat(service.verifyCode(consoleRequest(), console, "654321")).isFalse();

        verify(resolution, never()).releaseBlockByMfa(anyString(), any());
    }

    @Test
    @DisplayName("with no way to verify the page says so and nothing is released")
    void noWayToVerify() {
        when(actions.getCurrentAction(eq("console::rcboss"), any())).thenReturn(ZeroTrustAction.BLOCK);
        when(email.isMailSenderConfigured()).thenReturn(false);
        account("rcboss", "boss@corp.example", false);

        SandboxStepUpService.Situation situation = service.situation(consoleRequest(), console);

        assertThat(situation.oneTimeCode()).isFalse();
        assertThat(situation.passkey()).isFalse();
        assertThat(service.verifyCode(consoleRequest(), console, "654321")).isFalse();
    }

    @Test
    @DisplayName("the application's own MFA re-authentication after the CHALLENGE releases it; an earlier one does not")
    void theApplicationsReauthentication() {
        Instant challengedAt = Instant.parse("2026-11-03T10:00:00Z");
        when(actions.getAnalysisData("alice")).thenReturn(new ZeroTrustActionRepository.ZeroTrustAnalysisData(
                "CHALLENGE", 0.6, 0.8, null, 1, challengedAt.toString(), null, null, "r-1", null, null));

        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, stamp(true, challengedAt.minusSeconds(60)));
        assertThat(service.resolvedByHostReauthentication(request, alice, "alice")).isFalse();

        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, stamp(false, challengedAt.plusSeconds(60)));
        assertThat(service.resolvedByHostReauthentication(request, alice, "alice")).as("one factor is not MFA").isFalse();
        verify(resolution, never()).releaseChallenge(anyString(), any(), any(), any());

        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, stamp(true, challengedAt.plusSeconds(60)));
        assertThat(service.resolvedByHostReauthentication(request, alice, "alice")).isTrue();
        verify(resolution).releaseChallenge(eq("alice"), any(), eq(request), any());
        verify(resolution).markMfaVerified("alice", challengedAt.plusSeconds(60));
    }

    @Test
    @DisplayName("A session another session's answer left stopped answers with the application's re-authentication too")
    void theApplicationsReauthenticationOfASessionStillHeld() {
        Instant challengedAt = Instant.parse("2026-11-03T10:00:00Z");
        when(actions.challengeHeldSince("alice")).thenReturn(challengedAt);
        when(actions.getAnalysisData("alice")).thenReturn(ZeroTrustActionRepository.ZeroTrustAnalysisData.pending());
        when(resolution.releaseChallenge(eq("alice"), any(), eq(request), any())).thenReturn(true);

        request.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, stamp(true, challengedAt.plusSeconds(60)));

        assertThat(service.resolvedByHostReauthentication(request, alice, "alice")).isTrue();
    }

    /**
     * Fifteen code requests in a row under a CHALLENGE sent fifteen mails, so a
     * session under a CHALLENGE could flood the user's mailbox.
     */
    @Test
    @DisplayName("a second code request within the interval sends nothing; a failed send frees the interval")
    void theMailboxIsNotFlooded() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.generate(any())).thenReturn(new DefaultOneTimeToken("123456", "step-up:42", Instant.now()));

        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.SENT);
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.TOO_SOON);
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.TOO_SOON);

        verify(oneTimeTokens, times(1)).generate(any());
        verify(email, times(1)).sendHtmlMessage(eq("alice@corp.example"), anyString(), anyString());
    }

    @Test
    @DisplayName("a code that could not be mailed does not hold the user back for the interval")
    void aFailedSendFreesTheInterval() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.generate(any())).thenReturn(new DefaultOneTimeToken("123456", "step-up:42", Instant.now()));
        doThrow(new IllegalStateException("mail server down")).doNothing().when(email)
                .sendHtmlMessage(anyString(), anyString(), anyString());

        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.SENT);
    }

    /**
     * Eight requests at once with one valid code all passed, because the token
     * service reads the code before it deletes it, so each of them found it. A code is spent once.
     */
    @Test
    @DisplayName("a code the token service hands out twice (a race) resolves the step-up once")
    void aCodeIsSpentOnce() {
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("654321", "step-up:42", Instant.now()));

        assertThat(service.verifyCode(request, alice, "654321")).isTrue();
        assertThat(service.verifyCode(request, alice, "654321")).isFalse();
        assertThat(service.verifyCode(request, alice, " 654321 ")).as("spaces do not make it another code").isFalse();

        verify(resolution, times(1)).releaseChallenge(eq("alice"), any(), eq(request), any());
    }

    @Test
    @DisplayName("an agent answers no factor made for people")
    void noStepUpForAnAgent() {
        request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP,
                new DelegationStamp("alice", "agent-1", true, null, null, null, null, null, null, null, null, null,
                        null));

        assertThat(service.situation(request, alice)).isNull();
    }

    @Test
    @DisplayName("without mail configured, codeToConsole=true allows local SANDBOX step-up code issuance and verification")
    void codeToConsoleAllowsLocalStepUpWithoutMailSender() {
        when(email.isMailSenderConfigured()).thenReturn(false);
        when(actions.getCurrentAction(eq("alice"), any())).thenReturn(ZeroTrustAction.CHALLENGE);
        bridged("brg_alice", "alice@corp.example");

        assertThat(service.situation(request, alice).oneTimeCode()).isFalse();
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.UNAVAILABLE);

        service.setCodeToConsole(true);
        when(oneTimeTokens.generate(any())).thenReturn(new DefaultOneTimeToken("console-code-1234", "step-up:42", Instant.now()));
        when(oneTimeTokens.consume(any())).thenReturn(new DefaultOneTimeToken("console-code-1234", "step-up:42", Instant.now()));

        assertThat(service.situation(request, alice).oneTimeCode()).isTrue();
        assertThat(service.sendCode(request, alice)).isEqualTo(SandboxStepUpService.CodeSending.SENT);
        verify(email, never()).sendHtmlMessage(anyString(), anyString(), anyString());
        assertThat(service.verifyCode(request, alice, "console-code-1234")).isTrue();
        verify(resolution, times(1)).releaseChallenge(eq("alice"), any(), eq(request), any());
    }

    private static AuthenticationStamp stamp(boolean mfa, Instant at) {
        return new AuthenticationStamp("alice", "Alice", "USER", true, "OIDC", "IDP", "AAL2", mfa, at, null,
                List.of(), null);
    }
}
