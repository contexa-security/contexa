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
import io.contexa.contexacommon.security.bridge.BridgeInstants;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.bridge.subject.ContexaAuthentication;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserMirrorSyncService;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.RequestInfoExtractor;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexaidentity.security.service.ott.EmailService;
import io.contexa.contexaidentity.security.webauthn.codec.PasskeyCreationOptionsCodec;
import io.contexa.contexaidentity.security.webauthn.state.PasskeyCreationOptionsState;
import io.contexa.contexaidentity.security.zerotrust.ChallengeResolution;
import io.contexa.contexaidentity.security.zerotrust.SandboxStepUp;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.DisposableBean;
import org.springframework.lang.Nullable;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.ott.GenerateOneTimeTokenRequest;
import org.springframework.security.authentication.ott.OneTimeToken;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.AuthenticatorAssertionResponse;
import org.springframework.security.web.webauthn.api.AuthenticatorAttestationResponse;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredential;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialRequestOptions;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialCreationOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutablePublicKeyCredentialRequestOptionsRequest;
import org.springframework.security.web.webauthn.management.ImmutableRelyingPartyRegistrationRequest;
import org.springframework.security.web.webauthn.management.PublicKeyCredentialUserEntityRepository;
import org.springframework.security.web.webauthn.management.RelyingPartyAuthenticationRequest;
import org.springframework.security.web.webauthn.management.RelyingPartyPublicKey;
import org.springframework.security.web.webauthn.management.UserCredentialRepository;
import org.springframework.security.web.webauthn.management.WebAuthnRelyingPartyOperations;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * The verification-only step-up of mode SANDBOX, with either ownership. The application signs
 * its users in itself; Contexa checks a
 * factor of the signed-in user and records the result as a decision (the CHALLENGE becomes ALLOW, or a BLOCK an
 * administrator let the user release by MFA is released), through the same {@link ChallengeResolution} as Contexa's own
 * MFA. The application's authentication, session and cookies are left as they were, and what the step-up hands out
 * is kept under the user's decision key, not in the session.
 * <p>
 * The user is the bridge's copy of the application's user (matched by the user Contexa names the request for,
 * {@link ContexaIdentity#userId}, bridge-managed users only, so an application user never reaches a Contexa account of
 * the same name). Factors: a passkey registered for that copy, a one-time code when the copy has a real e-mail address
 * and mail is configured, and a re-authentication the application itself makes (its own MFA or identity provider), where
 * the application said where it re-authenticates: seen in the sign-in the request's identity states
 * ({@code ContexaSubject.getAuthentication()}), else in the bridge's authentication stamp.
 * <p>
 * A passkey answers a CHALLENGE, so registering one is no matter for the first factor: the session has to confirm the
 * user first, with a one-time code, or with the application's own MFA sign-in moments before where the application
 * said where it re-authenticates. A code passed for a verification counts, so a user who just answered a CHALLENGE is
 * offered the passkey at once.
 * <p>
 * The copy's address is where the codes go, and whoever holds a session can change the address the application's
 * profile shows. Another address the application shows waits; a proof of the address on record answers what it
 * answers and mails a code to the address waiting, and the copy takes that address only once its own code comes back
 * to the session that gave the proof.
 * <p>
 * A console session verifies itself on the same factors, under the console's key and for Contexa's own account of
 * that name: the bridge's copies are the application's users. It enrols no passkey here, and the application's
 * re-authentication says nothing about it. A BLOCK of the session needs no administrator's leave: the verification only
 * lets the session lift it itself, which it could not do before.
 * <p>
 * The one-time code is Spring Security's ({@code JdbcOneTimeTokenService} over Contexa's {@code ctxa_one_time_tokens}),
 * kept under a short key of the copy ({@code step-up:<id>}): the bridge's user names are longer than the table's
 * user name column. Contexa's mail sender delivers it to the copy's own address.
 * <p>
 * A session context gets a limited number of answers for a code. At the limit the codes it asked for are discarded, and
 * it answers nothing more until a new code is mailed for it. The answers are counted for the context and not for the
 * user: a stolen cookie is another address or browser, so a thief's wrong answers use up the thief's own answers and
 * discard only what the thief asked for, and the owner of the session goes on with a code of their own.
 */
@Slf4j
public class SandboxStepUpService implements SandboxStepUp, DisposableBean {

    /** What the step-up resolves. */
    public enum Purpose { CHALLENGE, BLOCK }

    /** The outcome of a request for a code: sent, asked for again too soon, or not possible for this user now. */
    public enum CodeSending { SENT, TOO_SOON, UNAVAILABLE }

    /**
     * What the signed-in user can do on the step-up page.
     *
     * @param purpose            what a verification resolves, or null when nothing waits for one
     * @param passkey            a passkey is registered for the user
     * @param oneTimeCode        a one-time code can be sent to the user's address
     * @param passkeyEnrollable  a passkey can be registered once the user is confirmed (no restriction in force, none
     *                           registered yet)
     * @param passkeyRegistrable a passkey can be registered now: it is enrollable and this session confirmed the user
     * @param addressConfirmable  this session proved the address on record and a code went to the address the
     *                           application shows since, which that code confirms
     * @param reauthenticationUrl where the application re-authenticates the user, when it said so
     */
    public record Situation(String decisionKey, @Nullable Purpose purpose, @Nullable Users user, boolean passkey,
                            boolean oneTimeCode, boolean passkeyEnrollable, boolean passkeyRegistrable,
                            boolean addressConfirmable, @Nullable String reauthenticationUrl) {
    }

    private static final String ASSERTION = "assertion:";
    private static final String REGISTRATION = "registration:";
    private static final String CODE_KEY = "step-up:";
    private static final String CODE_SENT = "code-sent:";
    private static final String CODE_SPENT = "code-spent:";
    private static final String CODE_ANSWERS = "code-answers:";
    private static final String CODE_ISSUED = "code-issued:";
    private static final String CODE_DISCARDED = "code-discarded:";
    private static final String CODE_RECOVERY = "code-recovery:";
    private static final String USER_CONFIRMED = "user-confirmed:";
    /** The token service's name for the codes mailed to an address waiting for the user, apart from the step-up's. */
    private static final String ADDRESS_CODE_KEY = "step-up-address:";
    private static final String ADDRESS_PROVEN = "address-proven:";
    private static final String ADDRESS_ISSUED = "address-issued:";
    private static final String ADDRESS_ANSWERS = "address-answers:";
    private static final String ADDRESS_SENT = "address-sent:";

    /** How long a user waits before the next code is mailed (the earlier one is good for minutes still). */
    static final Duration CODE_RESEND_INTERVAL = Duration.ofSeconds(30);

    /** How long ago the application's own MFA sign-in may lie to confirm the user for a passkey. */
    static final Duration RECENT_HOST_SIGN_IN = Duration.ofMinutes(5);

    /** Longer than a code lives, so a spent code is never accepted again, by a race or later. */
    private static final Duration CODE_SPENT_HOLD = Duration.ofMinutes(15);

    private final ZeroTrustActionRepository actions;
    private final ChallengeResolution resolution;
    private final UserRepository users;
    private final String syntheticEmailDomain;
    private final StepUpOptionsStore options;
    @Nullable
    private final OneTimeTokenService stepUpCodes;
    @Nullable
    private final EmailService email;
    @Nullable
    private final WebAuthnRelyingPartyOperations relyingParty;
    @Nullable
    private final PublicKeyCredentialUserEntityRepository userEntities;
    @Nullable
    private final UserCredentialRepository credentials;
    @Nullable
    private final PasskeyCreationOptionsCodec creationOptionsCodec;
    @Nullable
    private final String reauthenticationUrl;
    private final int maxCodeAnswers;
    @Nullable
    private BridgeUserMirrorSyncService userMirror;
    /** Told whose challenge a code was sent for, so the challenge keeps that its code was asked for. */
    @Nullable
    private Consumer<String> codeMailed;
    /** Development and local runs without SMTP: verification codes are also printed to the server log. */
    private volatile boolean codeToConsole;

    public void setCodeToConsole(boolean codeToConsole) {
        this.codeToConsole = codeToConsole;
    }

    /**
     * @param maxCodeAnswers the answers a session context gets for a one-time code, the setting of Contexa's own MFA
     *                       ({@code contexa.auth.mfa.max-retry-attempts})
     */
    public SandboxStepUpService(ZeroTrustActionRepository actions, ChallengeResolution resolution,
                                  UserRepository users, String syntheticEmailDomain, StepUpOptionsStore options,
                                  @Nullable OneTimeTokenService stepUpCodes, @Nullable EmailService email,
                                  @Nullable WebAuthnRelyingPartyOperations relyingParty,
                                  @Nullable PublicKeyCredentialUserEntityRepository userEntities,
                                  @Nullable UserCredentialRepository credentials,
                                  @Nullable PasskeyCreationOptionsCodec creationOptionsCodec,
                                  @Nullable String reauthenticationUrl, int maxCodeAnswers) {
        this.maxCodeAnswers = maxCodeAnswers;
        this.actions = actions;
        this.resolution = resolution;
        this.users = users;
        this.syntheticEmailDomain = syntheticEmailDomain;
        this.options = options;
        this.stepUpCodes = stepUpCodes;
        this.email = email;
        this.relyingParty = relyingParty;
        this.userEntities = userEntities;
        this.credentials = credentials;
        this.creationOptionsCodec = creationOptionsCodec;
        this.reauthenticationUrl = reauthenticationUrl != null && !reauthenticationUrl.isBlank()
                ? reauthenticationUrl : null;
    }

    public void setCodeMailed(@Nullable Consumer<String> codeMailed) {
        this.codeMailed = codeMailed;
    }

    /** Where the copy of the user is kept: a proof of the address on record moves the copy to the address that waits. */
    public void setUserMirror(@Nullable BridgeUserMirrorSyncService userMirror) {
        this.userMirror = userMirror;
    }

    /**
     * The one-time code service of Spring Security starts a scheduler thread (not a daemon) when it is built and stops it only in
     * {@code destroy()}; this service built it, so it stops it. Otherwise the thread outlives a closed or a failed application context
     * and the JVM of the application does not end.
     */
    @Override
    public void destroy() throws Exception {
        if (stepUpCodes instanceof DisposableBean disposable) {
            disposable.destroy();
        }
    }

    /** The user's situation, or null for an anonymous, agent, or service client request (non-human subjects answer no factor). */
    @Nullable
    public Situation situation(HttpServletRequest request, @Nullable Authentication authentication) {
        if (authentication == null || !authentication.isAuthenticated()
                || isAgentRequest(request) || isServiceClientRequest(request)) {
            return null;
        }
        boolean console = ConsoleSession.of(request);
        String subject = ContexaIdentity.userId(request, authentication);
        if (subject == null) {
            return null;
        }
        String person = ZeroTrustUserKey.person(subject);
        String decisionKey = console ? ZeroTrustSubject.CONSOLE_KEY + person : person;
        ZeroTrustAction action = actions.getCurrentAction(decisionKey,
                SessionFingerprintUtil.generateContextBindingHash(request));
        Purpose purpose = null;
        if (action == ZeroTrustAction.CHALLENGE) {
            purpose = Purpose.CHALLENGE;
        } else if (action == ZeroTrustAction.BLOCK && (console || actions.isBlockMfaPending(decisionKey))) {
            purpose = Purpose.BLOCK;
        }
        Users user = console ? consoleAccount(authentication.getName()) : bridgedUser(request, subject);
        // Without a relying party (webauthn4j is not on the class path) a registered passkey cannot be verified, so it
        // is no way to answer: the user is one without a passkey, and the page says so instead of offering a dead button.
        boolean passkey = user != null && relyingParty != null && hasPasskey(user);
        boolean restricted = action == ZeroTrustAction.CHALLENGE || action == ZeroTrustAction.BLOCK
                || action == ZeroTrustAction.ESCALATE;
        boolean enrollable = !console && user != null && relyingParty != null && !passkey && !restricted;
        return new Situation(decisionKey, purpose, user, passkey, user != null && canSendCode(user), enrollable,
                enrollable && userConfirmed(request, decisionKey),
                !console && user != null && addressWaitsForThisSession(request, decisionKey, user),
                console ? null : reauthenticationUrl);
    }

    /**
     * Whether the session passed a one-time code in the last minutes, or the application signed in with MFA just now.
     * The application's sign-in counts only where the application said where it re-authenticates
     * ({@code contexa.bridge.step-up.reauthentication-url}): elsewhere a completed MFA is read from values of the
     * principal Contexa cannot vouch for, such as a flag that MFA is switched on and the time of the last sign-in,
     * which a password alone renews. The sign-in is the one {@link #signIn} reads.
     */
    private boolean userConfirmed(HttpServletRequest request, String decisionKey) {
        SignIn hostSignIn = reauthenticationUrl != null ? signIn(request) : null;
        if (hostSignIn != null && hostSignIn.withMfaAtAKnownTime()
                && hostSignIn.at().isAfter(Instant.now().minus(RECENT_HOST_SIGN_IN))) {
            return true;
        }
        return options.holds(userConfirmedKey(request, decisionKey));
    }

    /** This session proved the address on record, and an address the application showed since waits for its code. */
    private boolean addressWaitsForThisSession(HttpServletRequest request, String decisionKey, Users user) {
        return options.holds(ADDRESS_PROVEN + sessionContext(request, decisionKey)) && waitingAddress(user) != null;
    }

    /** Bound to the session's context, as an ALLOW is: the proof of one session opens nothing in another. */
    private static String userConfirmedKey(HttpServletRequest request, String decisionKey) {
        return USER_CONFIRMED + sessionContext(request, decisionKey);
    }

    private static String sessionContext(HttpServletRequest request, String decisionKey) {
        return decisionKey + ":" + SessionFingerprintUtil.generateContextBindingHash(request);
    }

    // ----- one-time code -----

    /**
     * Sends a one-time code to the user's own address. One code per interval: a session under a CHALLENGE (a stolen
     * one, a script) must not be able to fill the real user's mailbox.
     */
    public CodeSending sendCode(HttpServletRequest request, Authentication authentication) {
        Situation situation = situation(request, authentication);
        if (!codeAnswers(situation)) {
            return CodeSending.UNAVAILABLE;
        }
        String interval = CODE_SENT + situation.user().getId();
        if (!options.claim(interval, CODE_RESEND_INTERVAL)) {
            return CodeSending.TOO_SOON;
        }
        try {
            OneTimeToken token = stepUpCodes.generate(new GenerateOneTimeTokenRequest(codeKey(situation.user())));
            boolean mailConfigured = email != null && email.isMailSenderConfigured();
            if (mailConfigured) {
                try {
                    email.sendHtmlMessage(situation.user().getEmail(), "Your verification code",
                            "<p>Your verification code is: <strong style=\"font-size:1.2em;\">" + token.getTokenValue()
                                    + "</strong></p><p>It expires in a few minutes. If you did not ask for it, ignore this "
                                    + "email.</p>");
                } catch (RuntimeException mailFailure) {
                    if (!codeToConsole) {
                        throw mailFailure;
                    }
                    log.warn("[StepUp] Verification email delivery failed (codeToConsole=true fallback active): decisionKey={}, reason={}",
                            situation.decisionKey(), mailFailure.getMessage());
                }
            }
            if (codeToConsole) {
                log.warn("[StepUp][OTT] Verification code for {} ({}): {}",
                        situation.decisionKey(), situation.user().getEmail(), token.getTokenValue());
            }
            keepAsIssued(sessionContext(request, situation.decisionKey()), token, situation.purpose());
            if (codeMailed != null && situation.purpose() == Purpose.CHALLENGE) {
                codeMailed.accept(situation.decisionKey());
            }
            return CodeSending.SENT;
        } catch (RuntimeException e) {
            options.release(interval);
            log.warn("[StepUp] The verification code could not be sent: decisionKey={}, reason={}",
                    situation.decisionKey(), e.getMessage());
            return CodeSending.UNAVAILABLE;
        }
    }

    /** The context a code was mailed for answers for it from now on, with all its answers back (except BLOCK MFA). */
    private void keepAsIssued(String context, OneTimeToken token, @Nullable Purpose purpose) {
        String earlier = options.take(CODE_ISSUED + context, String.class);
        String issued = fingerprint(token.getTokenValue());
        options.put(CODE_ISSUED + context, earlier != null ? earlier + "," + issued : issued);
        if (purpose != Purpose.BLOCK) {
            options.clearCount(CODE_ANSWERS + context);
        }
    }

    /** A one-time code answers a verification that waits, or confirms the user for a first passkey. */
    private static boolean codeAnswers(@Nullable Situation situation) {
        return situation != null && situation.oneTimeCode()
                && (situation.purpose() != null || situation.passkeyEnrollable());
    }

    /**
     * Checks a one-time code of the user and, when it is the user's, resolves the step-up and confirms the user. The
     * caller is told the same for a wrong code and for a code past the limit, so nothing shows where the limit lies.
     */
    public boolean verifyCode(HttpServletRequest request, Authentication authentication, String code) {
        Situation situation = situation(request, authentication);
        if (!codeAnswers(situation) || code == null || code.isBlank()) {
            return false;
        }
        // Counted before any code is looked at: answers at once look at no more codes than the limit lets through.
        String context = sessionContext(request, situation.decisionKey());
        long answer = options.increment(CODE_ANSWERS + context, StepUpOptionsStore.TIME_TO_LIVE);
        if (answer > maxCodeAnswers) {
            return false;
        }
        OneTimeToken token = options.holds(CODE_DISCARDED + fingerprint(code.trim())) ? null
                : stepUpCodes.consume(new OneTimeTokenAuthenticationToken(code.trim()));
        if (token == null || !codeKey(situation.user()).equals(token.getUsername())) {
            if (situation.purpose() == Purpose.BLOCK) {
                long blockFailCount = actions.incrementBlockMfaFailCount(situation.decisionKey());
                log.warn("[StepUp] BLOCK MFA verification failed: decisionKey={}, failCount={}/{}",
                        situation.decisionKey(), blockFailCount, maxCodeAnswers);
                if (blockFailCount >= maxCodeAnswers) {
                    discardCodes(context, situation);
                }
            }
            if (answer == maxCodeAnswers) {
                discardCodes(context, situation);
                // The challenge's answers are used up; it failed.
                if (situation.purpose() == Purpose.CHALLENGE && resolution != null) {
                    resolution.recordChallengeFailure(situation.decisionKey());
                }
            }
            return false;
        }
        // The token service reads a code before it deletes it, so requests at once can all be handed the same one:
        // the spending is claimed here, once, across nodes when the store is shared.
        if (!options.claim(CODE_SPENT + token.getTokenValue(), CODE_SPENT_HOLD)) {
            return false;
        }
        options.clearCount(CODE_ANSWERS + context);
        if (situation.purpose() != null && !complete(request, situation, null)) {
            return false;
        }
        options.put(userConfirmedKey(request, situation.decisionKey()), Boolean.TRUE);
        offerWaitingAddress(request, situation);
        return true;
    }

    /**
     * The context used up its answers: the codes mailed for it stop answering, and a context that asked for none
     * discards nothing, so wrong answers from a stolen cookie spoil no code of the owner's. Only one caller gets here
     * for a count. The wait between two mails is lifted so that a user who typed wrongly gets a new code at once, but
     * once in the life of a code: lifted each time, wrong answers would mail as fast as they can be sent.
     */
    private void discardCodes(String context, Situation situation) {
        log.warn("[StepUp] A session context used up its answers for a code: decisionKey={}", situation.decisionKey());
        String issued = options.take(CODE_ISSUED + context, String.class);
        if (issued == null) {
            return;
        }
        for (String code : issued.split(",")) {
            options.put(CODE_DISCARDED + code, Boolean.TRUE);
        }
        if (options.claim(CODE_RECOVERY + situation.user().getId(), StepUpOptionsStore.TIME_TO_LIVE)) {
            options.release(CODE_SENT + situation.user().getId());
        }
    }

    /** What the store keeps of a code: a code is good for minutes, and only the token service holds it as it is. */
    private static String fingerprint(String code) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    // ----- the address waiting for the user -----

    /**
     * Mails the code of the address waiting for the user again, once per interval. Only a session that proved the
     * address on record a moment ago asks for it.
     */
    public CodeSending sendAddressCode(HttpServletRequest request, Authentication authentication) {
        Situation situation = situation(request, authentication);
        if (situation == null || !situation.addressConfirmable()) {
            return CodeSending.UNAVAILABLE;
        }
        return mailAddressCode(request, situation);
    }

    /**
     * Checks the code mailed to the address waiting for the user and, when it is that code, the copy takes the address
     * the code went to, if it still waits. Only the session that proved the address on record answers it: whoever
     * reads the new mailbox does not change the address with its code alone. The code answers nothing else, and the
     * step-up's code of the address on record answers nothing here.
     */
    public boolean verifyAddressCode(HttpServletRequest request, Authentication authentication, String code) {
        Situation situation = situation(request, authentication);
        if (situation == null || !situation.addressConfirmable() || stepUpCodes == null || code == null
                || code.isBlank()) {
            return false;
        }
        String context = sessionContext(request, situation.decisionKey());
        if (options.increment(ADDRESS_ANSWERS + context, StepUpOptionsStore.TIME_TO_LIVE) > maxCodeAnswers) {
            return false;
        }
        String answer = code.trim();
        String address = options.take(ADDRESS_ISSUED + context + ":" + fingerprint(answer), String.class);
        if (address == null) {
            return false;
        }
        OneTimeToken token = stepUpCodes.consume(new OneTimeTokenAuthenticationToken(answer));
        if (token == null || !addressCodeKey(situation.user()).equals(token.getUsername())
                || !options.claim(CODE_SPENT + token.getTokenValue(), CODE_SPENT_HOLD)) {
            return false;
        }
        boolean taken;
        try {
            taken = userMirror.confirmPendingEmail(situation.user().getId(), address);
        } catch (RuntimeException e) {
            log.error("[StepUp] The address waiting for the user could not be taken: decisionKey={}",
                    situation.decisionKey(), e);
            return false;
        }
        if (taken) {
            options.take(ADDRESS_PROVEN + context, Boolean.class);
            options.clearCount(ADDRESS_ANSWERS + context);
            log.info("[StepUp] The user proved the address waiting: decisionKey={}", situation.decisionKey());
        }
        return taken;
    }

    /**
     * The user proved the address on record, by its code or by a passkey. That proof answers what it answers and moves
     * no address: an address the application showed since may be a thief's, left waiting for the owner's next proof.
     * The address waiting gets a code of its own, which this session answers. A failure here fails no verification.
     */
    private void offerWaitingAddress(HttpServletRequest request, Situation situation) {
        if (situation.user() == null || !mailable(waitingAddress(situation.user()))) {
            return;
        }
        options.put(ADDRESS_PROVEN + sessionContext(request, situation.decisionKey()), Boolean.TRUE);
        mailAddressCode(request, situation);
    }

    private CodeSending mailAddressCode(HttpServletRequest request, Situation situation) {
        Users user = situation.user();
        String waiting = waitingAddress(user);
        if (!mailable(waiting)) {
            return CodeSending.UNAVAILABLE;
        }
        String interval = ADDRESS_SENT + user.getId();
        if (!options.claim(interval, CODE_RESEND_INTERVAL)) {
            return CodeSending.TOO_SOON;
        }
        String context = sessionContext(request, situation.decisionKey());
        try {
            OneTimeToken token = stepUpCodes.generate(new GenerateOneTimeTokenRequest(addressCodeKey(user)));
            boolean mailConfigured = email != null && email.isMailSenderConfigured();
            if (mailConfigured) {
                try {
                    email.sendHtmlMessage(waiting, "Confirm your email address",
                            "<p>Your code to confirm this email address is: <strong style=\"font-size:1.2em;\">"
                                    + token.getTokenValue() + "</strong></p><p>It expires in a few minutes. If you did not "
                                    + "ask for it, ignore this email.</p>");
                } catch (RuntimeException mailFailure) {
                    if (!codeToConsole) {
                        throw mailFailure;
                    }
                    log.warn("[StepUp] Address confirmation email delivery failed (codeToConsole=true fallback active): decisionKey={}, reason={}",
                            situation.decisionKey(), mailFailure.getMessage());
                }
            }
            if (codeToConsole) {
                log.warn("[StepUp][OTT] Address confirmation code for {} ({}): {}",
                        situation.decisionKey(), waiting, token.getTokenValue());
            }
            options.put(ADDRESS_ISSUED + context + ":" + fingerprint(token.getTokenValue()), waiting);
            options.clearCount(ADDRESS_ANSWERS + context);
            return CodeSending.SENT;
        } catch (RuntimeException e) {
            options.release(interval);
            log.warn("[StepUp] The code of the address waiting could not be sent: decisionKey={}, reason={}",
                    situation.decisionKey(), e.getMessage());
            return CodeSending.UNAVAILABLE;
        }
    }

    /** The address the application showed for a bridged user since the copy took a real one; null for none. */
    @Nullable
    private String waitingAddress(Users user) {
        if (userMirror == null || !user.isBridgeManaged()) {
            return null;
        }
        try {
            return userMirror.pendingEmail(user.getId());
        } catch (RuntimeException e) {
            log.error("[StepUp] The address waiting for the user could not be read: userId={}", user.getId(), e);
            return null;
        }
    }

    private static String addressCodeKey(Users user) {
        return ADDRESS_CODE_KEY + user.getId();
    }

    // ----- passkey -----

    /** The challenge for the user's passkey, kept under the user's decision key until the answer. */
    @Nullable
    public PublicKeyCredentialRequestOptions passkeyOptions(HttpServletRequest request, Authentication authentication) {
        Situation situation = situation(request, authentication);
        if (situation == null || situation.purpose() == null || !situation.passkey() || relyingParty == null) {
            return null;
        }
        PublicKeyCredentialRequestOptions requestOptions = relyingParty.createCredentialRequestOptions(
                new ImmutablePublicKeyCredentialRequestOptionsRequest(asContexaUser(situation.user())));
        options.put(ASSERTION + situation.decisionKey(), requestOptions);
        return requestOptions;
    }

    /** Checks the passkey's answer to the challenge handed out and, when it is the user's passkey, resolves the step-up. */
    public boolean verifyPasskey(HttpServletRequest request, Authentication authentication,
                                 PublicKeyCredential<AuthenticatorAssertionResponse> credential) {
        Situation situation = situation(request, authentication);
        if (situation == null || situation.purpose() == null || !situation.passkey() || relyingParty == null) {
            return false;
        }
        PublicKeyCredentialRequestOptions requestOptions = options.take(ASSERTION + situation.decisionKey(),
                PublicKeyCredentialRequestOptions.class);
        if (requestOptions == null) {
            return false;
        }
        try {
            PublicKeyCredentialUserEntity owner = relyingParty.authenticate(
                    new RelyingPartyAuthenticationRequest(requestOptions, credential));
            if (owner == null || !situation.user().getUsername().equals(owner.getName())) {
                if (situation.purpose() == Purpose.BLOCK) {
                    actions.incrementBlockMfaFailCount(situation.decisionKey());
                }
                return false;
            }
        } catch (RuntimeException e) {
            if (situation.purpose() == Purpose.BLOCK) {
                actions.incrementBlockMfaFailCount(situation.decisionKey());
            }
            log.warn("[StepUp] A passkey answer was refused: decisionKey={}, reason={}", situation.decisionKey(),
                    e.getMessage());
            return false;
        }
        if (!complete(request, situation, null)) {
            return false;
        }
        offerWaitingAddress(request, situation);
        return true;
    }

    /** The options of a first passkey registration; only while no restriction is in force and the user is confirmed. */
    @Nullable
    public PublicKeyCredentialCreationOptions registrationOptions(HttpServletRequest request,
                                                                  Authentication authentication) {
        Situation situation = situation(request, authentication);
        if (situation == null || !situation.passkeyRegistrable() || creationOptionsCodec == null) {
            return null;
        }
        ensureUserEntity(situation.user(), ContexaIdentity.userId(request, authentication));
        PublicKeyCredentialCreationOptions creationOptions = relyingParty.createPublicKeyCredentialCreationOptions(
                new ImmutablePublicKeyCredentialCreationOptionsRequest(asContexaUser(situation.user())));
        options.put(REGISTRATION + situation.decisionKey(), creationOptionsCodec.encode(creationOptions));
        return creationOptions;
    }

    /** Registers the passkey answering the registration options handed out. */
    public boolean registerPasskey(HttpServletRequest request, Authentication authentication,
                                   PublicKeyCredential<AuthenticatorAttestationResponse> credential, String label) {
        Situation situation = situation(request, authentication);
        if (situation == null || !situation.passkeyRegistrable() || creationOptionsCodec == null) {
            return false;
        }
        PasskeyCreationOptionsState state = options.take(REGISTRATION + situation.decisionKey(),
                PasskeyCreationOptionsState.class);
        if (state == null) {
            return false;
        }
        try {
            relyingParty.registerCredential(new ImmutableRelyingPartyRegistrationRequest(
                    creationOptionsCodec.decode(state),
                    new RelyingPartyPublicKey(credential, label == null || label.isBlank() ? "passkey" : label)));
            options.take(userConfirmedKey(request, situation.decisionKey()), Boolean.class);
            return true;
        } catch (RuntimeException e) {
            log.warn("[StepUp] A passkey registration was refused: decisionKey={}, reason={}", situation.decisionKey(),
                    e.getMessage());
            return false;
        }
    }

    // ----- the application's own re-authentication -----

    /**
     * Only an application that said where it re-authenticates ({@code contexa.bridge.step-up.reauthentication-url})
     * is taken at its word. Elsewhere a completed MFA is read from values of the principal Contexa cannot vouch for,
     * such as a flag that MFA is switched on and the time of the last sign-in, which a password alone renews. A sign-in
     * time ahead of this server's clock is no sign-in after the CHALLENGE: it releases nothing. The sign-in is the one
     * {@link #signIn} reads.
     */
    @Override
    public boolean resolvedByHostReauthentication(HttpServletRequest request, Authentication authentication,
                                                  String decisionKey) {
        if (reauthenticationUrl == null) {
            return false;
        }
        SignIn hostSignIn = signIn(request);
        if (hostSignIn == null || !hostSignIn.withMfaAtAKnownTime()) {
            return false;
        }
        Instant challengedAt = challengedAt(decisionKey);
        if (challengedAt == null || !hostSignIn.at().isAfter(challengedAt)) {
            return false;
        }
        String contextBindingHash = SessionFingerprintUtil.generateContextBindingHash(request);
        if (!resolution.releaseChallenge(decisionKey, contextBindingHash, request, null)) {
            return false;
        }
        resolution.markMfaVerified(decisionKey, hostSignIn.at());
        log.info("[StepUp] The application's re-authentication after the CHALLENGE released it: decisionKey={}",
                decisionKey);
        return true;
    }

    // ----- helpers -----

    private boolean complete(HttpServletRequest request, Situation situation, @Nullable Instant verifiedAt) {
        if (situation.purpose() == Purpose.BLOCK) {
            resolution.releaseBlockByMfa(situation.decisionKey(), SessionFingerprintUtil.verificationContext(request));
        } else {
            boolean released = resolution.releaseChallenge(situation.decisionKey(),
                    SessionFingerprintUtil.generateContextBindingHash(request), request, null);
            if (!released) {
                log.warn("[StepUp] Step-up could not release decision: decisionKey={}, purpose={}",
                        situation.decisionKey(), situation.purpose());
                return false;
            }
        }
        Instant observedAt = RequestInfoExtractor.extractObservedAt(request);
        resolution.markMfaVerified(situation.decisionKey(),
                verifiedAt != null ? verifiedAt : observedAt != null ? observedAt : Instant.now());
        log.info("[StepUp] Step-up passed: decisionKey={}, purpose={}", situation.decisionKey(), situation.purpose());
        return true;
    }

    /**
     * How the application signed the request's user in, as far as it says whether MFA was completed and when (bridge
     * v2): the sign-in the identity Contexa resolved for the request states ({@code ContexaSubject.getAuthentication()}),
     * else the bridge's authentication stamp; null when neither is there.
     */
    @Nullable
    private static SignIn signIn(HttpServletRequest request) {
        ContexaIdentity identity = ContexaIdentity.current(request);
        ContexaAuthentication stated = identity != null && identity.isResolved() && identity.getSubject() != null
                ? identity.getSubject().getAuthentication()
                : null;
        if (stated != null) {
            return new SignIn(stated.getMfa(), stated.getAuthenticatedAt());
        }
        return request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP) instanceof AuthenticationStamp stamp
                ? new SignIn(stamp.mfaCompleted(), stamp.authenticationTime())
                : null;
    }

    /**
     * A sign-in of the application's user.
     *
     * @param mfa whether more than one factor was verified, when the application says so
     * @param at  when the user signed in, when the application says so
     */
    private record SignIn(@Nullable Boolean mfa, @Nullable Instant at) {

        /** A sign-in with MFA at a time the application states and this server's clock has reached. */
        boolean withMfaAtAKnownTime() {
            return Boolean.TRUE.equals(mfa) && at != null && !BridgeInstants.isFuture(at);
        }
    }

    /**
     * The bridge's copy of the application's user; only bridge-managed users, and only one. A copy is kept under the
     * user's decision key; a copy an older version kept under the id as given is found until
     * its next synchronisation moves it.
     */
    @Nullable
    private Users bridgedUser(HttpServletRequest request, String principal) {
        try {
            String decisionKey = ZeroTrustUserKey.of(principal);
            List<Users> bridged = users.findByExternalSubjectIdAndBridgeManagedTrue(decisionKey);
            if (bridged.isEmpty() && !decisionKey.equals(principal)) {
                bridged = users.findByExternalSubjectIdAndBridgeManagedTrue(principal);
            }
            if (bridged.size() == 1) {
                return bridged.get(0);
            }
            if (bridged.size() > 1) {
                String organizationId = resolveOrganizationScope(request);
                if (organizationId != null) {
                    List<Users> scoped = bridged.stream()
                            .filter(candidate -> organizationId.equals(candidate.getOrganizationId()))
                            .toList();
                    if (scoped.size() == 1) {
                        return scoped.get(0);
                    }
                }
                log.warn("[StepUp] More than one bridged user for one principal; no step-up factor is offered: "
                        + "principal={}, count={}", principal, bridged.size());
            }
            return null;
        } catch (RuntimeException e) {
            log.error("[StepUp] The bridged user could not be read: principal={}", principal, e);
            return null;
        }
    }

    @Nullable
    private static String resolveOrganizationScope(HttpServletRequest request) {
        ContexaIdentity identity = ContexaIdentity.current(request);
        if (identity != null && identity.isResolved() && identity.getSubject() != null) {
            String orgId = identity.getSubject().getOrganizationId();
            if (orgId != null && !orgId.isBlank()) {
                return orgId.trim();
            }
            String tenantId = identity.getSubject().getTenantId();
            if (tenantId != null && !tenantId.isBlank()) {
                return tenantId.trim();
            }
        }
        String tenant = RequestInfoExtractor.extractTenantId(request);
        return tenant != null && !tenant.isBlank() ? tenant.trim() : null;
    }

    /** The console signs in with Contexa's own accounts; a bridge's copy is an application's user. */
    @Nullable
    private Users consoleAccount(String principal) {
        try {
            return users.findByUsername(principal).filter(user -> !user.isBridgeManaged()).orElse(null);
        } catch (RuntimeException e) {
            log.error("[StepUp] The console's account could not be read: principal={}", principal, e);
            return null;
        }
    }

    private boolean hasPasskey(Users user) {
        if (userEntities == null || credentials == null) {
            return false;
        }
        PublicKeyCredentialUserEntity entity = userEntities.findByUsername(user.getUsername());
        return entity != null && !credentials.findByUserId(entity.getId()).isEmpty();
    }

    /**
     * A code can go to the user's address, and the address of a copy of an application's user is that user's alone:
     * a code mailed to an address other users share proves nothing of this user.
     * An address that cannot be checked is treated as shared. One of Contexa's own accounts has an address no other
     * account has (the partial unique index), and the code goes to it.
     */
    private boolean canSendCode(Users user) {
        String address = user.getEmail();
        if (!mailable(address)) {
            return false;
        }
        if (!user.isBridgeManaged()) {
            return true;
        }
        try {
            return users.countByEmailIgnoreCase(address) <= 1;
        } catch (RuntimeException e) {
            log.error("[StepUp] Whether the address of a user is shared could not be read; no code is offered: userId={}",
                    user.getId(), e);
            return false;
        }
    }

    /** A code can be delivered to the address: codes and either mail or console delivery are configured, and it is no synthetic address. */
    private boolean mailable(@Nullable String address) {
        boolean mailConfigured = email != null && email.isMailSenderConfigured();
        return stepUpCodes != null && (mailConfigured || codeToConsole) && address != null
                && address.contains("@")
                && !address.toLowerCase(Locale.ROOT).endsWith("@" + syntheticEmailDomain.toLowerCase(Locale.ROOT));
    }

    private static String codeKey(Users user) {
        return CODE_KEY + user.getId();
    }

    /** The passkey owner shows the application's name of the user, not the bridge's key. */
    private void ensureUserEntity(Users user, String displayName) {
        if (userEntities != null && userEntities.findByUsername(user.getUsername()) == null) {
            userEntities.save(ImmutablePublicKeyCredentialUserEntity.builder()
                    .name(user.getUsername())
                    .id(Bytes.random())
                    .displayName(displayName)
                    .build());
        }
    }

    private static Authentication asContexaUser(Users user) {
        return UsernamePasswordAuthenticationToken.authenticated(user.getUsername(), null, List.of());
    }

    @Nullable
    private Instant challengedAt(String decisionKey) {
        try {
            ZeroTrustActionRepository.ZeroTrustAnalysisData analysis = actions.getAnalysisData(decisionKey);
            Instant analysisAt = null;
            if (analysis != null && analysis.updatedAt() != null
                    && ZeroTrustAction.fromString(analysis.action()) == ZeroTrustAction.CHALLENGE) {
                analysisAt = Instant.parse(analysis.updatedAt());
            }
            // Another session's answer replaced the decision, and this session still has the CHALLENGE to answer.
            Instant heldSince = actions.challengeHeldSince(decisionKey);
            if (analysisAt != null && heldSince != null) {
                return analysisAt.isAfter(heldSince) ? analysisAt : heldSince;
            }
            if (analysisAt != null) {
                return analysisAt;
            }
            if (heldSince != null) {
                return heldSince;
            }
            return analysis != null && analysis.updatedAt() != null ? Instant.parse(analysis.updatedAt()) : null;
        } catch (DateTimeParseException | IllegalArgumentException e) {
            return null;
        }
    }

    private static boolean isAgentRequest(HttpServletRequest request) {
        return request.getAttribute(BridgeRequestAttributes.DELEGATION_STAMP) instanceof DelegationStamp stamp
                && stamp.agentId() != null && !stamp.agentId().isBlank();
    }

    private static boolean isServiceClientRequest(HttpServletRequest request) {
        return request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP) instanceof AuthenticationStamp stamp
                && SubjectKind.SERVICE_CLIENT.subjectType().equalsIgnoreCase(stamp.principalType());
    }
}
