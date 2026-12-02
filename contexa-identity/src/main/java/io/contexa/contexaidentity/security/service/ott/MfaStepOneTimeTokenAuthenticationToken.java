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
package io.contexa.contexaidentity.security.service.ott;

import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;

/**
 * A code a person entered at an MFA step, with the user of the step, before it is checked.
 *
 * <p>The six-digit code of an MFA step is kept under the step's user ({@link MfaCodes}), so the store is asked with the
 * user and the code together: {@link EmailOneTimeTokenService#consume} reads the user as the principal. Spring Security 7
 * marks the constructor and the factory method that put a principal into an unauthenticated
 * {@link OneTimeTokenAuthenticationToken} for removal and offers none in their place. This token is made with the
 * constructor that takes the code alone and answers the step's user as its principal, as the token made by
 * {@code OneTimeTokenAuthenticationToken.unauthenticated(user, code)} did; the name, equality, hash and erasure that
 * {@code AbstractAuthenticationToken} gives the token all read the principal through {@link #getPrincipal()}.</p>
 */
public final class MfaStepOneTimeTokenAuthenticationToken extends OneTimeTokenAuthenticationToken {

    private static final long serialVersionUID = 1L;

    private final String stepUser;

    /**
     * @param stepUser   the user of the MFA step the code was entered at
     * @param tokenValue the code as entered
     */
    public MfaStepOneTimeTokenAuthenticationToken(String stepUser, String tokenValue) {
        super(tokenValue);
        this.stepUser = stepUser;
    }

    /** The user of the MFA step the code was entered at. */
    @Override
    public Object getPrincipal() {
        return stepUser;
    }
}
