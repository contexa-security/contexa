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

import io.contexa.contexacore.autonomous.store.LoginFailureRecording;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import io.contexa.contexacore.autonomous.utils.SessionFingerprintUtil;
import io.contexa.contexacommon.entity.LoginAttemptIp;
import io.contexa.contexacommon.entity.PasswordPolicy;
import io.contexa.contexacommon.repository.LoginAttemptIpRepository;
import io.contexa.contexacommon.repository.UserRepository;
import io.contexa.contexacommon.security.LoginAddressBlockedException;
import io.contexa.contexacommon.security.LoginPolicyHandler;
import io.contexa.contexaiam.admin.web.auth.service.PasswordPolicyService;
import io.contexa.contexacore.autonomous.store.SecurityContextDataStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Login policy enforcement with atomic, race-free counters.
 *
 * <p>Concurrency design:</p>
 * <ul>
 *   <li><b>Per-username counter</b> — a single SQL {@code UPDATE ... SET counter = counter + 1}
 *       avoids the read-modify-write race the legacy implementation suffered from.</li>
 *   <li><b>Per-IP counter</b> — same atomic increment via {@link LoginAttemptIpRepository}.</li>
 *   <li><b>Idempotent guard</b> — a request-scoped {@link ThreadLocal} marker ensures the
 *       same authentication outcome is recorded only once even when both an
 *       {@code AuthenticationEvent} listener and a legacy {@code AuthenticationHandler}
 *       call this service for the same request.</li>
 *   <li><b>Lock flip</b> — runs inside the outer authentication transaction. The outer
 *       method swallows all exceptions in a try/catch so a stray failure cannot abort the
 *       lock; using REQUIRES_NEW would be defeated by Spring's self-invocation rules and
 *       offers no real isolation here.</li>
 * </ul>
 */
@Slf4j
@RequiredArgsConstructor
public class LoginPolicyService implements LoginPolicyHandler {

    private static final ThreadLocal<Set<String>> HANDLED_KEYS =
            ThreadLocal.withInitial(HashSet::new);

    /** How often an unnamed proxy is reported: every sign-in behind it would repeat the same line. */
    private static final long UNNAMED_PROXY_REPORT_INTERVAL_MS = Duration.ofHours(1).toMillis();

    /** How many times the policy's address limit a peer gets that may be a proxy nobody named. */
    private static final int UNNAMED_PROXY_LIMIT_FACTOR = 10;

    private final UserRepository userRepository;
    private final LoginAttemptIpRepository loginAttemptIpRepository;
    private final PasswordPolicyService passwordPolicyService;
    private final LoginAttemptIpUpserter loginAttemptIpUpserter;
    private final ObjectProvider<SecurityContextDataStore> securityContextDataStoreProvider;
    private final AtomicLong nextUnnamedProxyReportAt = new AtomicLong();

    // ---------------------------------------------------------------------
    // Public API — legacy signatures delegate to the extended ones
    // ---------------------------------------------------------------------

    // The short forms call the long ones on this object, past the proxy: without their own transaction the write ran
    // with none ("No EntityManager with actual transaction available") and the sign-in was not recorded.
    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void onLoginSuccess(String username, String ip) {
        onLoginSuccess(username, ip, "HANDLER");
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void onLoginFailure(String username) {
        onLoginFailure(username, null, "UNKNOWN", "HANDLER");
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void onLoginSuccess(String username, String ip, String sourceTag) {
        if (username == null || username.isBlank()) return;
        if (!firstHandle("S:" + username)) return; // idempotent guard

        try {
            int rows = userRepository.resetOnSuccess(username, LocalDateTime.now(), ip);
            if (rows == 0) {
                log.debug("[login-policy] success reset skipped — unknown user {} (sourceTag={})", username, sourceTag);
            }
            // The address keeps its count: it stands for the failures of every account tried from there, and an account
            // of one's own would wipe the guesses at the others. Its window ends them.
        } catch (Exception e) {
            log.error("[login-policy] onLoginSuccess failed for {}", username, e);
        }
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void onLoginFailure(String username, String ip, String failureType, String sourceTag) {
        if (username == null || username.isBlank()) {
            recordLoginFailureContext(null, ip);
            applyIpThrottle(ip, null, "MISSING_USERNAME");
            return;
        }
        // One failure is handled once per request, whether it arrives from the failure event (with the address) or
        // from the failure handler (without it).
        if (!firstHandle("F:" + username)) return;
        recordLoginFailureContext(username, ip);

        try {
            // Self-heal: clear an expired lock before counting, otherwise the next failure
            // immediately re-triggers the threshold and creates a perpetual lock.
            userRepository.clearExpiredLock(username, LocalDateTime.now());

            int rows = userRepository.incrementFailedAttempts(username);
            if (rows == 0) {
                // Unknown username — do not write per-user row, but throttle the IP
                applyIpThrottle(ip, username, "UNKNOWN_USERNAME");
                return;
            }
            int attempts = userRepository.findFailedAttempts(username).orElse(0);

            PasswordPolicy policy = passwordPolicyService.getCurrentPolicy();
            if (policy.getMaxFailedAttempts() > 0 && attempts >= policy.getMaxFailedAttempts()) {
                applyUserLock(username, policy.getLockoutDurationMinutes(), attempts, failureType);
            }
            applyIpThrottle(ip, username, failureType);
        } catch (Exception e) {
            log.error("[login-policy] onLoginFailure failed for {}", username, e);
        }
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public void onHostSignInFailure(String username, String ip, String failureType, String sourceTag) {
        if (username == null || username.isBlank()) {
            recordLoginFailureContext(null, ip);
            applyIpThrottle(ip, null, "MISSING_USERNAME");
            return;
        }
        if (!firstHandle("F:" + username)) return;
        recordLoginFailureContext(username, ip);
        try {
            applyIpThrottle(ip, username, failureType);
        } catch (Exception e) {
            log.error("[login-policy] onHostSignInFailure failed for {}", username, e);
        }
    }

    private void recordLoginFailureContext(String username, String ip) {
        try {
            SecurityContextDataStore dataStore = securityContextDataStoreProvider == null
                    ? null
                    : securityContextDataStoreProvider.getIfAvailable();
            if (dataStore != null) {
                LoginFailureRecording.recordOnce(dataStore, username, ip);
            }
        } catch (Exception e) {
            log.warn("[login-policy] authentication failure context recording failed username={} ip={}",
                    username, ip, e);
        }
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public boolean checkAndUnlockIfExpired(String username) {
        if (username == null || username.isBlank()) return false;
        return userRepository.clearExpiredLock(username, LocalDateTime.now()) > 0;
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public boolean isCredentialsExpired(String username) {
        PasswordPolicy policy = passwordPolicyService.getCurrentPolicy();
        // Passwords that live for ever: the policy's save cleared every account's column (PasswordPolicyService)
        if (policy.getPasswordExpiryDays() <= 0) return false;
        return userRepository.findByUsername(username).map(user -> {
            LocalDateTime changedAt = user.getPasswordChangedAt();
            boolean expired = changedAt != null
                    && LocalDateTime.now().isAfter(changedAt.plusDays(policy.getPasswordExpiryDays()));
            // The account's column says what the policy read, so a reader of the account sees the same
            if (user.isCredentialsExpired() != expired) {
                userRepository.markCredentialsExpired(username, expired);
            }
            return expired;
        }).orElse(false);
    }

    @Override
    @Transactional(transactionManager = "contexaTransactionManager")
    public boolean isIpBlocked(String ip) {
        if (ip == null || ip.isBlank()) return false;
        return loginAttemptIpRepository.findByIpAddress(ip)
                .map(row -> row.getBlockedUntil() != null
                        && row.getBlockedUntil().isAfter(LocalDateTime.now()))
                .orElse(false);
    }

    /**
     * The address of the current request, by the rule of every other decision of Contexa: a forwarded header counts only
     * from a trusted proxy ({@code contexa.security.tiered.security.trusted-proxies}). Anything else a client could set
     * itself, and a new address on every attempt would keep the count at zero. Null outside a request.
     */
    public static String currentAddress() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes) {
            return SessionFingerprintUtil.extractClientIp(attributes.getRequest());
        }
        return null;
    }

    @Override
    public void checkSignInAddress(String username) {
        if (!isCurrentAddressBlocked()) {
            return;
        }
        // Marks the failure this request is about to report as handled: a refused attempt says nothing about the
        // account it names, and counting it would let a blocked address lock anyone's account.
        if (username != null) {
            firstHandle("F:" + username);
        }
        throw new LoginAddressBlockedException("Sign-in from this address is blocked for a while");
    }

    /** The throttle lives in Contexa's database: when it cannot be read the sign-in is not refused for it. */
    private boolean isCurrentAddressBlocked() {
        try {
            String address = currentAddress();
            // Every sign-in comes by here, so the first one names the setting, not the first failure.
            if (behindUnnamedProxy(address)) {
                reportUnnamedProxy(address);
            }
            return isIpBlocked(address);
        } catch (RuntimeException e) {
            log.warn("[login-policy] the address throttle could not be read; the sign-in goes on: {}", e.toString());
            return false;
        }
    }

    // ---------------------------------------------------------------------
    // Internal helpers
    // ---------------------------------------------------------------------

    /** Returns true the FIRST time this key is seen on the current thread. */
    private boolean firstHandle(String key) {
        Set<String> seen = HANDLED_KEYS.get();
        if (!seen.add(key)) {
            return false;
        }
        // Best-effort cleanup: cap memory if a thread is reused for many requests
        if (seen.size() > 32) {
            seen.clear();
            seen.add(key);
        }
        return true;
    }

    /**
     * Removes the per-thread idempotency marker. Invoked by
     * {@link LoginAttemptCleanupFilter} at the end of every HTTP request so that a recycled
     * Tomcat worker thread cannot carry deduplication state into the next request.
     */
    public static void clearRequestState() {
        HANDLED_KEYS.remove();
    }

    /**
     * Joins the surrounding transaction (REQUIRED). REQUIRES_NEW would be silently dropped
     * here because this is a self-invocation from {@link #onLoginFailure(String, String, String, String)}
     * and would not be intercepted by the Spring transactional proxy.
     */
    private void applyUserLock(String username, int lockoutMinutes, int attempts, String failureType) {
        LocalDateTime expiresAt = LocalDateTime.now().plusMinutes(Math.max(1, lockoutMinutes));
        if (userRepository.lockAccount(username, expiresAt) > 0) {
            log.warn("[login-policy] account locked username={} attempts={} until={} failureType={}",
                    username, attempts, expiresAt, failureType);
        }
    }

    /** IP-dimension throttling: rolling window + threshold lock. */
    /** How many locks stand for the addresses: an address takes the one its hash names, so two addresses may share one. */
    private static final int NEW_ADDRESS_LOCKS = 64;
    private final ReentrantLock[] newAddressLocks = newLocks();

    private static ReentrantLock[] newLocks() {
        ReentrantLock[] locks = new ReentrantLock[NEW_ADDRESS_LOCKS];
        for (int i = 0; i < locks.length; i++) {
            locks[i] = new ReentrantLock();
        }
        return locks;
    }

    /**
     * The first failure of an address inserts its row. Failures of one new address that come at once (a company behind one
     * address, a burst of sign-ins) took turns only on the unique key: all missed the row, all inserted, and the database
     * logged a failed statement for every one that lost. Here they take turns before the insert and the later ones see the row
     * the first made. The lock is held until that insert has committed (the upserter commits before it returns). Servers that
     * meet a new address together still lose on the key, and that loss is taken as "the row exists".
     */
    private void insertNewAddress(String ip, LocalDateTime now, String tag) {
        ReentrantLock addressLock = newAddressLocks[Math.floorMod(ip.hashCode(), NEW_ADDRESS_LOCKS)];
        addressLock.lock();
        try {
            if (loginAttemptIpRepository.findByIpAddress(ip).isPresent()) {
                return;
            }
            try {
                loginAttemptIpUpserter.insertIfAbsent(ip, now, tag);
            } catch (DataIntegrityViolationException lostTheRace) {
                // Another server inserted the row first: a row exists, which is what is wanted.
                log.debug("[login-policy] the insert of a new address lost the race: ip={}", ip);
            }
        } finally {
            addressLock.unlock();
        }
    }

    private void applyIpThrottle(String ip, String username, String failureType) {
        if (ip == null || ip.isBlank()) return;
        PasswordPolicy policy = passwordPolicyService.getCurrentPolicy();
        if (policy.getIpMaxFailedAttempts() <= 0) return;

        long limit = addressLimit(ip, policy);
        LocalDateTime now = LocalDateTime.now();
        LocalDateTime windowStart = now.minusMinutes(Math.max(1, policy.getIpWindowMinutes()));
        String tag = username == null ? "" : LoginAttemptIp.fitLastUsername(username);

        // Self-heal: clear an expired IP block before counting (mirrors per-user logic)
        loginAttemptIpRepository.clearExpiredBlock(ip, now);

        // A blocked address is not counted again: whoever keeps trying would keep extending the block of all behind it.
        if (isIpBlocked(ip)) {
            return;
        }

        int updated = loginAttemptIpRepository.incrementFailedAttempts(ip, now, tag);
        if (updated == 0) {
            // First-seen IP — insert via a separate REQUIRES_NEW transaction so a
            // duplicate-key collision does not poison the outer transaction (which
            // already incremented the per-username counter).
            insertNewAddress(ip, now, tag);
            // Re-attempt the increment: regardless of who won the insert race, a row now exists.
            loginAttemptIpRepository.incrementFailedAttempts(ip, now, tag);
        }

        loginAttemptIpRepository.findByIpAddress(ip).ifPresent(row -> {
            // Reset window if it has rolled over
            if (row.getWindowStartAt() == null || row.getWindowStartAt().isBefore(windowStart)) {
                loginAttemptIpRepository.resetWindow(ip, now, now, tag);
                return;
            }
            if (row.getFailedAttempts() >= limit) {
                LocalDateTime blockUntil = now.plusMinutes(Math.max(1, policy.getIpWindowMinutes()));
                loginAttemptIpRepository.blockIp(ip, blockUntil);
                log.warn("[login-policy] ip blocked ip={} attempts={} until={} username={} failureType={}",
                        ip, row.getFailedAttempts(), blockUntil, tag, failureType);
                reportUnlistedProxy(ip);
            }
        });
    }

    /**
     * The failures the address may reach in the window. A failure always counts against the address the request connected
     * from, and one count stands for that address. Behind a proxy Contexa was not told about everyone arrives from it, so
     * such a peer gets ten times the policy's limit: a few mistyped passwords do not stop all its users, and the limit
     * stays. The limit is the one of the request at hand and is compared only when a failure is counted, so a request
     * without the header meets the plain limit on the count the others raised: sending the header now and then gets no
     * further than sending it always. A sign-in is refused by the block alone. The lock of each account is not touched.
     */
    private long addressLimit(String ip, PasswordPolicy policy) {
        long limit = policy.getIpMaxFailedAttempts();
        if (!behindUnnamedProxy(ip)) {
            return limit;
        }
        reportUnnamedProxy(ip);
        return limit * UNNAMED_PROXY_LIMIT_FACTOR;
    }

    /**
     * Whether the address may be a proxy Contexa was not told about. Nothing proves it: anyone on that network can send the
     * header, so the answer eases the limit of the address and never lifts it.
     */
    private static boolean behindUnnamedProxy(String ip) {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                && SessionFingerprintUtil.forwardedWithoutTrustedProxy(attributes.getRequest())
                && attributes.getRequest().getRemoteAddr().equals(ip);
    }

    private void reportUnnamedProxy(String peer) {
        long now = System.currentTimeMillis();
        long due = nextUnnamedProxyReportAt.get();
        if (now >= due && nextUnnamedProxyReportAt.compareAndSet(due, now + UNNAMED_PROXY_REPORT_INTERVAL_MS)) {
            log.error("[login-policy] {} sends X-Forwarded-For and no proxy is trusted, so everyone behind it counts as this "
                    + "one address, at {} times the address limit of sign-ins (the lock of each account stays as it is). Set "
                    + "contexa.security.tiered.security.trusted-proxies to your proxies to count each client on its own",
                    peer, UNNAMED_PROXY_LIMIT_FACTOR);
        }
    }

    /** Behind a proxy that is not listed all users arrive from its address, and one block stops them all. */
    private static void reportUnlistedProxy(String ip) {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                && attributes.getRequest().getHeader("X-Forwarded-For") != null
                && ip.equals(attributes.getRequest().getRemoteAddr())) {
            log.error("[login-policy] the blocked address {} sends X-Forwarded-For and is not a trusted proxy. If it is "
                    + "your proxy, all users behind it share this block: list it in "
                    + "contexa.security.tiered.security.trusted-proxies", ip);
        }
    }
}
