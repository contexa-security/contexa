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
package io.contexa.contexaidentity.security.core.adapter.state.oauth2;

import com.github.benmanes.caffeine.cache.Cache;
import io.contexa.contexacommon.cache.ContexaCaffeine;
import io.contexa.contexaidentity.security.token.service.TokenService;
import io.contexa.contexaidentity.security.token.transport.TokenTransportResult;
import io.contexa.contexaidentity.security.utils.WebUtil;
import io.contexa.contexaidentity.security.zerotrust.stepup.StepUpOptionsStore;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.lang.Nullable;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Shared handling of the token cookies of the cookie transport: renewing them through the token service,
 * which uses the Spring Authorization Server refresh_token grant, clearing them, and sending a browser
 * back to the page it asked for.
 */
@Slf4j
public final class OAuth2CookieTokenSupport {

    private static final Duration CONCURRENT_REFRESH_GRACE = Duration.ofSeconds(3);
    private static final long SHARED_WAIT_TIMEOUT_MS = 2500L;
    private static final long SHARED_WAIT_POLL_MS = 25L;
    private static final String SHARED_KEY_PREFIX = "oauth2:cookie-refresh:";
    private static final String SHARED_CIPHER_PREFIX = "enc:v1:";
    private static final String SHARED_KEY_DOMAIN = "ctxa-cookie-refresh-aes-gcm-v1:";
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final String FAILED_MARKER = "__FAILED__";

    private final TokenService tokenService;
    @Nullable
    private final StepUpOptionsStore sharedStore;
    private final ConcurrentHashMap<String, CompletableFuture<TokenService.RefreshResult>> inFlightRefreshes =
            new ConcurrentHashMap<>();
    private final Cache<String, TokenService.RefreshResult> recentRefreshes = ContexaCaffeine.newBuilder()
            .expireAfterWrite(CONCURRENT_REFRESH_GRACE)
            .maximumSize(1024)
            .build();

    public OAuth2CookieTokenSupport(TokenService tokenService) {
        this(tokenService, null);
    }

    public OAuth2CookieTokenSupport(TokenService tokenService, @Nullable StepUpOptionsStore sharedStore) {
        Assert.notNull(tokenService, "tokenService cannot be null");
        this.tokenService = tokenService;
        this.sharedStore = sharedStore;
    }

    /**
     * Renews the token cookies with the refresh token cookie of the request. A renewal that yields the
     * access token that has just failed is treated as no renewal, so a browser is never sent around in
     * a loop with a token the server rejects. Concurrent page navigations carrying the same refresh token
     * coalesce onto a single rotation so sibling tabs are not signed out by a rotated token race.
     *
     * @return {@code true} when new token cookies were written to the response
     */
    public boolean refreshCookies(HttpServletRequest request, HttpServletResponse response,
                                  @Nullable String failedAccessToken) {
        String refreshToken = tokenService.resolveRefreshToken(request);
        if (!StringUtils.hasText(refreshToken)) {
            return false;
        }
        TokenService.RefreshResult result = refreshCoalesced(refreshToken);
        if (result == null || !StringUtils.hasText(result.accessToken())
                || result.accessToken().equals(failedAccessToken)) {
            return false;
        }
        writeCookies(response, tokenService.prepareTokensForTransport(result.accessToken(), result.refreshToken()));
        return true;
    }

    @Nullable
    private TokenService.RefreshResult refreshCoalesced(String refreshToken) {
        TokenService.RefreshResult cached = recentRefreshes.getIfPresent(refreshToken);
        if (cached != null) {
            return cached;
        }
        String sharedKey = sharedStore != null ? sharedRefreshKey(refreshToken) : null;
        if (sharedKey != null) {
            SharedLookup shared = lookupShared(sharedKey, refreshToken);
            if (shared.resolved()) {
                if (shared.result() != null) {
                    recentRefreshes.put(refreshToken, shared.result());
                }
                return shared.result();
            }
        }
        CompletableFuture<TokenService.RefreshResult> mine = new CompletableFuture<>();
        CompletableFuture<TokenService.RefreshResult> existing = inFlightRefreshes.putIfAbsent(refreshToken, mine);
        if (existing != null) {
            try {
                return existing.join();
            } catch (RuntimeException ex) {
                return null;
            }
        }
        try {
            TokenService.RefreshResult result = refreshAcrossNodes(refreshToken, sharedKey);
            if (result != null && StringUtils.hasText(result.accessToken())) {
                recentRefreshes.put(refreshToken, result);
            }
            mine.complete(result);
            return result;
        } catch (RuntimeException ex) {
            log.error("Token cookie refresh failed unexpectedly", ex);
            mine.complete(null);
            return null;
        } finally {
            inFlightRefreshes.remove(refreshToken, mine);
        }
    }

    @Nullable
    private TokenService.RefreshResult refreshAcrossNodes(String refreshToken, @Nullable String sharedKey) {
        if (sharedStore == null || sharedKey == null) {
            return executeTokenRefresh(refreshToken);
        }
        boolean claimed = sharedStore.claim(sharedKey, CONCURRENT_REFRESH_GRACE);
        if (claimed) {
            try {
                SharedLookup recheck = lookupShared(sharedKey, refreshToken);
                if (recheck.resolved()) {
                    return recheck.result();
                }
                TokenService.RefreshResult result = executeTokenRefresh(refreshToken);
                if (result != null && StringUtils.hasText(result.accessToken())) {
                    sharedStore.put(sharedKey, encodeResult(result, refreshToken), CONCURRENT_REFRESH_GRACE);
                } else {
                    sharedStore.put(sharedKey, FAILED_MARKER, CONCURRENT_REFRESH_GRACE);
                }
                return result;
            } finally {
                sharedStore.release(sharedKey);
            }
        }
        // Another node is currently rotating this refresh token (or Redis is temporarily unavailable).
        long deadline = System.currentTimeMillis() + SHARED_WAIT_TIMEOUT_MS;
        while (System.currentTimeMillis() < deadline) {
            SharedLookup peer = lookupShared(sharedKey, refreshToken);
            if (peer.resolved()) {
                return peer.result();
            }
            try {
                Thread.sleep(SHARED_WAIT_POLL_MS);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return null;
            }
        }
        // If no peer wrote a result (e.g. shared Redis outage where claim failed), try locally once.
        return executeTokenRefresh(refreshToken);
    }

    @Nullable
    private TokenService.RefreshResult executeTokenRefresh(String refreshToken) {
        try {
            return tokenService.refresh(refreshToken);
        } catch (OAuth2AuthenticationException | OAuth2AuthorizationException ex) {
            // An expired, rotated or revoked refresh token is an ordinary end of the login.
            return null;
        } catch (RuntimeException ex) {
            log.error("Token cookie refresh failed unexpectedly", ex);
            return null;
        }
    }

    private SharedLookup lookupShared(String sharedKey, String refreshToken) {
        if (sharedStore == null) {
            return SharedLookup.MISSING;
        }
        String raw = sharedStore.peek(sharedKey, String.class);
        if (raw == null) {
            return SharedLookup.MISSING;
        }
        if (FAILED_MARKER.equals(raw)) {
            return SharedLookup.FAILED;
        }
        if (!raw.startsWith(SHARED_CIPHER_PREFIX)) {
            return SharedLookup.MISSING;
        }
        String decoded = decryptResult(raw.substring(SHARED_CIPHER_PREFIX.length()), refreshToken);
        if (decoded == null) {
            return SharedLookup.MISSING;
        }
        int sep = decoded.indexOf('\n');
        String access = sep >= 0 ? decoded.substring(0, sep) : decoded;
        String refresh = sep >= 0 && sep + 1 < decoded.length() ? decoded.substring(sep + 1) : null;
        if (!StringUtils.hasText(access)) {
            return SharedLookup.MISSING;
        }
        return new SharedLookup(true, new TokenService.RefreshResult(access, refresh));
    }

    private static String encodeResult(TokenService.RefreshResult result, String refreshToken) {
        String access = result.accessToken() != null ? result.accessToken() : "";
        String refresh = result.refreshToken() != null ? result.refreshToken() : "";
        byte[] plaintext = (access + "\n" + refresh).getBytes(StandardCharsets.UTF_8);
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            SECURE_RANDOM.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, deriveSharedKey(refreshToken), new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] combined = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ciphertext, 0, combined, iv.length, ciphertext.length);
            return SHARED_CIPHER_PREFIX + Base64.getEncoder().encodeToString(combined);
        } catch (GeneralSecurityException ex) {
            throw new IllegalStateException("Failed to encrypt shared cookie refresh payload", ex);
        }
    }

    @Nullable
    private static String decryptResult(String encoded, String refreshToken) {
        try {
            byte[] combined = Base64.getDecoder().decode(encoded);
            if (combined.length <= GCM_IV_BYTES + (GCM_TAG_BITS / 8)) {
                return null;
            }
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deriveSharedKey(refreshToken),
                    new GCMParameterSpec(GCM_TAG_BITS, combined, 0, GCM_IV_BYTES));
            byte[] plaintext = cipher.doFinal(combined, GCM_IV_BYTES, combined.length - GCM_IV_BYTES);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException | GeneralSecurityException ex) {
            log.debug("Ignoring unreadable shared cookie refresh payload", ex);
            return null;
        }
    }

    private static SecretKeySpec deriveSharedKey(String refreshToken) throws NoSuchAlgorithmException {
        byte[] keyBytes = MessageDigest.getInstance("SHA-256")
                .digest((SHARED_KEY_DOMAIN + refreshToken).getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(keyBytes, "AES");
    }

    private static String sharedRefreshKey(String refreshToken) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(refreshToken.getBytes(StandardCharsets.UTF_8));
            return SHARED_KEY_PREFIX + HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    private record SharedLookup(boolean resolved, @Nullable TokenService.RefreshResult result) {
        private static final SharedLookup MISSING = new SharedLookup(false, null);
        private static final SharedLookup FAILED = new SharedLookup(true, null);
    }

    public void clearCookies(HttpServletResponse response) {
        writeCookies(response, tokenService.prepareClearTokens());
    }

    public TokenService tokenService() {
        return tokenService;
    }

    @Nullable
    public String resolveAccessToken(HttpServletRequest request) {
        return tokenService.resolveAccessToken(request);
    }

    public boolean hasRefreshCookie(HttpServletRequest request) {
        return StringUtils.hasText(tokenService.resolveRefreshToken(request));
    }

    public boolean hasAccessToken(HttpServletRequest request) {
        return StringUtils.hasText(request.getHeader(HttpHeaders.AUTHORIZATION))
                || StringUtils.hasText(tokenService.resolveAccessToken(request));
    }

    /**
     * Whether the request is a page navigation of a browser: a GET for HTML that is neither an API nor
     * an XHR request. Only such requests are answered with a redirect.
     */
    public static boolean isPageNavigation(HttpServletRequest request) {
        if (!HttpMethod.GET.matches(request.getMethod()) || WebUtil.isApiOrAjaxRequest(request)) {
            return false;
        }
        String accept = request.getHeader(HttpHeaders.ACCEPT);
        return accept != null && accept.contains(MediaType.TEXT_HTML_VALUE);
    }

    /**
     * Sends the browser to the same path and query on this application.
     */
    public static void redirectToSameUrl(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String query = request.getQueryString();
        response.sendRedirect(request.getRequestURI() + (StringUtils.hasText(query) ? "?" + query : ""));
    }

    private static void writeCookies(HttpServletResponse response, @Nullable TokenTransportResult result) {
        if (result == null) {
            return;
        }
        write(response, result.getCookiesToSet());
        write(response, result.getCookiesToRemove());
    }

    private static void write(HttpServletResponse response, @Nullable List<ResponseCookie> cookies) {
        if (cookies == null) {
            return;
        }
        for (ResponseCookie cookie : cookies) {
            response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
        }
    }
}
