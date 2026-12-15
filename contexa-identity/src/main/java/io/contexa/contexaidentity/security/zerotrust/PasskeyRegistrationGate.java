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
package io.contexa.contexaidentity.security.zerotrust;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.ConsoleSession;
import io.contexa.contexacommon.security.bridge.AuthenticationMethodReferences;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.OAuth2AuthenticationSupport;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacore.autonomous.utils.ZeroTrustUserKey;
import io.contexa.contexaidentity.security.handler.login.LoginFactsDetails;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;

import java.util.Collection;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

/**
 * Who may register a passkey in a sign-in flow of Contexa's. A passkey answers a CHALLENGE, so it is no matter for the
 * first factor: whoever holds a stolen password would register one and answer with it. A session registers once it has
 * completed MFA, in its login or by a step-up; a session without one verifies first, and a session under a CHALLENGE
 * answers it first. A BLOCK or an ESCALATE refuses it.
 * <p>
 * Without an MFA flow nothing can be asked and no CHALLENGE can be answered with a passkey, so only what is in force
 * stops the request. A decision stops it under ENFORCE only, as everywhere else.
 */
public class PasskeyRegistrationGate {

    /** What becomes of a request to register a passkey. */
    public enum Verdict {
        /** The request goes on. */
        OPEN,
        /** The user verifies first, and comes back. */
        VERIFY,
        /** The request is refused. */
        REFUSED
    }

    private final ZeroTrustActionRepository actions;
    private final BooleanSupplier enforcing;
    private final Predicate<HttpServletRequest> verificationAvailable;

    /** A gate whose one answer about an MFA flow to verify in holds for every request. */
    public PasskeyRegistrationGate(ZeroTrustActionRepository actions, BooleanSupplier enforcing,
                                   BooleanSupplier verificationAvailable) {
        this(actions, enforcing, request -> verificationAvailable.getAsBoolean());
    }

    /**
     * A gate that asks, for each request, whether its realm has an MFA flow to verify in:
     * the console's realm and the application's are told apart.
     */
    public PasskeyRegistrationGate(ZeroTrustActionRepository actions, BooleanSupplier enforcing,
                                   Predicate<HttpServletRequest> verificationAvailable) {
        this.actions = actions;
        this.enforcing = enforcing;
        this.verificationAvailable = verificationAvailable;
    }

    public Verdict verdict(HttpServletRequest request, Authentication authentication) {
        boolean canVerify = verificationAvailable.test(request);
        if (enforcing.getAsBoolean()) {
            ZeroTrustAction action = actions.getCurrentAction(storageKey(request, authentication),
                    SessionFingerprintUtil.generateContextBindingHash(request));
            if (action == ZeroTrustAction.BLOCK || action == ZeroTrustAction.ESCALATE) {
                return Verdict.REFUSED;
            }
            if (action == ZeroTrustAction.CHALLENGE) {
                return canVerify ? Verdict.VERIFY : Verdict.REFUSED;
            }
        }
        return !canVerify || mfaCompleted(authentication) ? Verdict.OPEN : Verdict.VERIFY;
    }

    private static String storageKey(HttpServletRequest request, Authentication authentication) {
        ContexaIdentity resolved = ContexaIdentity.current(request);
        String name = resolved != null && resolved.isResolved() && resolved.getUserId() != null
                ? resolved.getUserId()
                : authentication.getName();
        String personKey = ZeroTrustUserKey.person(name);
        return ConsoleSession.of(request) ? ZeroTrustSubject.CONSOLE_KEY + personKey : personKey;
    }

    private static boolean mfaCompleted(Authentication authentication) {
        if (authentication.getDetails() instanceof LoginFactsDetails facts
                && Boolean.TRUE.equals(facts.getMfaCompleted())) {
            return true;
        }
        Map<String, Object> claims = OAuth2AuthenticationSupport.tokenClaims(authentication);
        if (claims != null) {
            Object completed = claims.get("mfaCompleted");
            if (Boolean.TRUE.equals(completed)
                    || (completed instanceof String text && Boolean.parseBoolean(text))) {
                return true;
            }
            Object amr = claims.get("amr");
            if (amr instanceof Collection<?> refs) {
                for (Object ref : refs) {
                    if (ref != null && AuthenticationMethodReferences.MULTIPLE_FACTOR_REFERENCE
                            .equalsIgnoreCase(ref.toString().trim())) {
                        return true;
                    }
                }
            } else if (amr instanceof String text) {
                for (String token : text.trim().split("\\s+")) {
                    if (AuthenticationMethodReferences.MULTIPLE_FACTOR_REFERENCE.equalsIgnoreCase(token)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
