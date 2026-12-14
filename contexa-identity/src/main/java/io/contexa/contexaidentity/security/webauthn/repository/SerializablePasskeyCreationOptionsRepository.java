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
package io.contexa.contexaidentity.security.webauthn.repository;

import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexaidentity.security.webauthn.codec.PasskeyCreationOptionsCodec;
import io.contexa.contexaidentity.security.webauthn.state.PasskeyCreationOptionsState;
import io.contexa.contexaidentity.security.zerotrust.stepup.StepUpOptionsStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.http.HttpHeaders;
import org.springframework.lang.Nullable;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialCreationOptions;
import org.springframework.security.web.webauthn.registration.PublicKeyCredentialCreationOptionsRepository;
import org.springframework.util.StringUtils;

import java.util.Objects;

public final class SerializablePasskeyCreationOptionsRepository
        implements PublicKeyCredentialCreationOptionsRepository {

    private static final String ATTRIBUTE_NAME = PublicKeyCredentialCreationOptions.class.getName() + "ATTR_NAME";
    private static final String SHARED_PREFIX = "webauthn:creation:";

    private final PasskeyCreationOptionsCodec codec;
    @Nullable
    private final StepUpOptionsStore sharedStore;

    public SerializablePasskeyCreationOptionsRepository(PasskeyCreationOptionsCodec codec) {
        this(codec, null);
    }

    public SerializablePasskeyCreationOptionsRepository(PasskeyCreationOptionsCodec codec,
                                                        @Nullable StepUpOptionsStore sharedStore) {
        this.codec = Objects.requireNonNull(codec);
        this.sharedStore = sharedStore;
    }

    @Override
    public void save(HttpServletRequest request, HttpServletResponse response,
            PublicKeyCredentialCreationOptions options) {
        PasskeyCreationOptionsState state = options == null ? null : codec.encode(options);
        String sharedKey = sharedKey(request);
        if (sharedStore != null && sharedKey != null) {
            if (state == null) {
                sharedStore.take(sharedKey, PasskeyCreationOptionsState.class);
            } else {
                sharedStore.put(sharedKey, state);
            }
            if (isStatelessBearerRequest(request) && request.getSession(false) == null) {
                return;
            }
        }
        request.getSession().setAttribute(ATTRIBUTE_NAME, state);
    }

    @Override
    public PublicKeyCredentialCreationOptions load(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            Object value = session.getAttribute(ATTRIBUTE_NAME);
            if (value != null) {
                if (value instanceof PublicKeyCredentialCreationOptions options) {
                    return options;
                }
                if (value instanceof PasskeyCreationOptionsState state) {
                    return codec.decode(state);
                }
                throw new IllegalStateException("Unsupported passkey creation options session value");
            }
        }
        String sharedKey = sharedKey(request);
        if (sharedStore != null && sharedKey != null) {
            PasskeyCreationOptionsState state = sharedStore.take(sharedKey, PasskeyCreationOptionsState.class);
            if (state != null) {
                return codec.decode(state);
            }
        }
        return null;
    }

    @Nullable
    private static String sharedKey(HttpServletRequest request) {
        String userId = ContexaIdentity.userId(request);
        return StringUtils.hasText(userId) ? SHARED_PREFIX + userId : null;
    }

    private static boolean isStatelessBearerRequest(HttpServletRequest request) {
        String authorization = request.getHeader(HttpHeaders.AUTHORIZATION);
        return authorization != null && authorization.regionMatches(true, 0, "Bearer ", 0, 7);
    }
}
