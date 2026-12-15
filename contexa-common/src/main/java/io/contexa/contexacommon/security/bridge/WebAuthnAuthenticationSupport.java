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
package io.contexa.contexacommon.security.bridge;

import org.springframework.lang.Nullable;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication;
import org.springframework.util.ClassUtils;

/**
 * Class-path-safe helpers for Spring Security's optional {@code spring-security-webauthn} types.
 * Spring Security's {@link PublicKeyCredentialUserEntity} does not implement {@code UserDetails},
 * {@code AuthenticatedPrincipal}, or {@code java.security.Principal}, so the bridge checks it explicitly
 * when the module is present without adding a hard runtime dependency to {@code contexa-common}.
 */
public final class WebAuthnAuthenticationSupport {

    private static final boolean WEBAUTHN_PRESENT = ClassUtils.isPresent(
            "org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity",
            WebAuthnAuthenticationSupport.class.getClassLoader())
            && ClassUtils.isPresent(
            "org.springframework.security.web.webauthn.authentication.WebAuthnAuthentication",
            WebAuthnAuthenticationSupport.class.getClassLoader());

    private WebAuthnAuthenticationSupport() {
    }

    public static boolean isWebAuthnAuthentication(@Nullable Authentication authentication) {
        return WEBAUTHN_PRESENT && authentication != null && WebAuthnTypes.isWebAuthnAuthentication(authentication);
    }

    public static boolean isWebAuthnPrincipal(@Nullable Object principal) {
        return WEBAUTHN_PRESENT && principal != null && WebAuthnTypes.isWebAuthnPrincipal(principal);
    }

    @Nullable
    public static String userName(@Nullable Object principal) {
        return WEBAUTHN_PRESENT && principal != null ? WebAuthnTypes.userName(principal) : null;
    }

    @Nullable
    public static String displayName(@Nullable Object principal) {
        return WEBAUTHN_PRESENT && principal != null ? WebAuthnTypes.displayName(principal) : null;
    }

    /** Loaded only when {@code spring-security-webauthn} is on the class path. */
    private static final class WebAuthnTypes {

        private WebAuthnTypes() {
        }

        static boolean isWebAuthnAuthentication(Authentication authentication) {
            return authentication instanceof WebAuthnAuthentication;
        }

        static boolean isWebAuthnPrincipal(Object principal) {
            return principal instanceof PublicKeyCredentialUserEntity;
        }

        @Nullable
        static String userName(Object principal) {
            return principal instanceof PublicKeyCredentialUserEntity entity ? entity.getName() : null;
        }

        @Nullable
        static String displayName(Object principal) {
            return principal instanceof PublicKeyCredentialUserEntity entity ? entity.getDisplayName() : null;
        }
    }
}
