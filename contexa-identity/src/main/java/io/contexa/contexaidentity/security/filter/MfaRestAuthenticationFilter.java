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
package io.contexa.contexaidentity.security.filter;

import io.contexa.contexacommon.enums.AuthType;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.infra.session.SessionIdGenerationException;
import io.contexa.contexaidentity.domain.LoginRequest;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.handler.PrimaryAuthenticationSuccessHandler;
import io.contexa.contexaidentity.security.handler.UnifiedAuthenticationFailureHandler;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContextAttributes;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import io.contexa.contexaidentity.security.core.mfa.util.MfaPendingSessionMarker;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.ServletException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.web.authentication.session.SessionAuthenticationException;
import org.springframework.security.crypto.keygen.BytesKeyGenerator;
import org.springframework.security.crypto.keygen.KeyGenerators;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import io.contexa.contexacommon.enums.StateType;

@Slf4j
public class MfaRestAuthenticationFilter extends BaseAuthenticationFilter {

    private final MfaStateMachineIntegrator stateMachineIntegrator;
    private final MfaSessionRepository sessionRepository;

    private final BytesKeyGenerator sessionIdGenerator;
    private final SecureRandom secureRandom;
    private final long authDelay;

    private static final int MAX_SESSION_ID_GENERATION_ATTEMPTS = 5;
    private static final int MAX_COLLISION_RESOLUTION_ATTEMPTS = 3;
    private String flowTypeName;
    private StateType stateType;

    public MfaRestAuthenticationFilter(AuthenticationManager authenticationManager,
                                       ApplicationContext applicationContext,
                                       AuthContextProperties properties,
                                       RequestMatcher requestMatcher) {
        super(requestMatcher, authenticationManager, properties);

        Assert.notNull(authenticationManager, "authenticationManager cannot be null");
        Assert.notNull(properties, "mfaSettings cannot be null");

        this.stateMachineIntegrator = applicationContext.getBean(MfaStateMachineIntegrator.class);
        this.sessionRepository = applicationContext.getBean(MfaSessionRepository.class);

        this.sessionIdGenerator = KeyGenerators.secureRandom(32);
        this.secureRandom = new SecureRandom();
        this.authDelay = properties.getMfa().getMinimumDelayMs();
    }

    public void successfulAuthentication(HttpServletRequest request, HttpServletResponse response, FilterChain chain,
                                         Authentication authentication) throws IOException, ServletException {

        String flowTypeNameForContext = (this.flowTypeName != null) ? this.flowTypeName : MfaFlowTypeUtils.getBaseMfaTypeName();

        // The session must never hold this primary-only authentication without the MFA pending marker.
        MfaPendingSessionMarker.mark(request, flowTypeNameForContext, stateType);

        SecurityContext context = securityContextHolderStrategy.createEmptyContext();
        context.setAuthentication(authentication);
        securityContextHolderStrategy.setContext(context);
        securityContextRepository.saveContext(context, request, response);

        cleanupExistingSession(request, response);

        String mfaSessionId = generateSecureDistributedSessionId(request);

        FactorContext factorContext = new FactorContext(
                mfaSessionId,
                authentication,
                MfaState.NONE,
                flowTypeNameForContext
        );

        enhanceFactorContextWithSecurityInfo(factorContext, request);
        try {
            stateMachineIntegrator.initializeStateMachine(factorContext, request, response);
            MfaState actualState = stateMachineIntegrator.getCurrentState(factorContext.getMfaSessionId());
            if (actualState != factorContext.getCurrentState()) {
                log.error("State mismatch! FactorContext: {}, StateMachine: {} for session: {}",
                        factorContext.getCurrentState(), actualState, factorContext.getMfaSessionId());
            }
            // A sign-in that ends at this step is kept by the handler: it applies the session strategy of this chain,
            // which is none unless the flow keeps its sign-in in the session.
            request.setAttribute(PrimaryAuthenticationSuccessHandler.SESSION_STRATEGY_ATTRIBUTE, sessionStrategy);
            successHandler.onAuthenticationSuccess(request, response, authentication);

        } catch (SessionAuthenticationException refused) {
            // The session strategy refused a sign-in that ended at this step (the limit of sessions): a failed
            // sign-in as it is, and no failure of the state machine.
            cleanupFailedSession(mfaSessionId, request, response);
            unsuccessfulAuthentication(request, response, refused);
        } catch (Exception e) {
            log.error("Failed to initialize unified State Machine for session: {}", mfaSessionId, e);
            cleanupFailedSession(mfaSessionId, request, response);
            unsuccessfulAuthentication(request, response, new AuthenticationException("State Machine initialization failed", e) {
            });
        }
    }

    private String generateSecureDistributedSessionId(HttpServletRequest request) {
        if (sessionRepository.supportsDistributedSync()) {
            return generateDistributedUniqueSessionId(request);
        } else {
            return generateSecureSessionId();
        }
    }

    private String generateDistributedUniqueSessionId(HttpServletRequest request) {

        for (int attempt = 0; attempt < MAX_SESSION_ID_GENERATION_ATTEMPTS; attempt++) {
            try {
                String baseId = generateSecureSessionId();
                return sessionRepository.generateUniqueSessionId(baseId, request);

            } catch (SessionIdGenerationException e) {
                log.error("Session ID generation failed (attempt: {}): {}", attempt + 1, e.getMessage());

                if (attempt == MAX_SESSION_ID_GENERATION_ATTEMPTS - 1) {
                    return resolveSessionIdGenerationFailure(request);
                }

                try {
                    Thread.sleep(50L * (1L << Math.min(attempt, 4)));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new RuntimeException("Session ID generation interrupted", ie);
                }
            }
        }

        log.error("All distributed session ID generation attempts failed, using fallback method");
        return generateSecureSessionId();
    }

    private String resolveSessionIdGenerationFailure(HttpServletRequest request) {

        try {
            String originalId = generateSecureSessionId();
            return sessionRepository.resolveSessionIdCollision(originalId, request, MAX_COLLISION_RESOLUTION_ATTEMPTS);
        } catch (Exception e) {
            log.error("Failed to resolve session ID collision", e);
            return generateSecureSessionId();
        }
    }

    private void enhanceFactorContextWithSecurityInfo(FactorContext factorContext, HttpServletRequest request) {
        String deviceId = getOrCreateDeviceId(request);
        factorContext.setAttribute(FactorContextAttributes.DeviceAndSession.DEVICE_ID, deviceId);
        factorContext.setAttribute(FactorContextAttributes.DeviceAndSession.CLIENT_IP,
                getClientIpAddress(request));
        factorContext.setAttribute(FactorContextAttributes.DeviceAndSession.USER_AGENT,
                request.getHeader("User-Agent"));
        factorContext.setAttribute(FactorContextAttributes.Timestamps.LOGIN_TIMESTAMP,
                System.currentTimeMillis());

    }

    private void cleanupFailedSession(String mfaSessionId, HttpServletRequest request, HttpServletResponse response) {
        try {
            // Remove the primary-only authentication persisted before initialization; keep MfaPendingSessionMarker intact.
            securityContextRepository.saveContext(securityContextHolderStrategy.createEmptyContext(), request, response);
        } catch (Exception e) {
            log.error("Failed to clear security context for failed session: {}", mfaSessionId, e);
        }
        try {
            if (sessionRepository.existsSession(mfaSessionId)) {
                sessionRepository.removeSession(mfaSessionId, request, response);
            }
        } catch (Exception e) {
            log.error("Failed to cleanup failed session: {}", mfaSessionId, e);
        }
    }

    public void unsuccessfulAuthentication(HttpServletRequest request, HttpServletResponse response,
                                           AuthenticationException failed) throws IOException, ServletException {
        securityContextHolderStrategy.clearContext();
        stateMachineIntegrator.cleanupSession(request, response);

        log.warn("Authentication failed for user: {} from IP: {} using repository: {}",
                failed.getAuthenticationRequest() != null ?
                        failed.getAuthenticationRequest().getName() : "unknown",
                getClientIpAddress(request),
                sessionRepository.getRepositoryType());

        // nothing of the flow exists after a failed password step, so the request carries the flow's name to the handler
        request.setAttribute(UnifiedAuthenticationFailureHandler.FAILED_FLOW_TYPE_NAME_ATTRIBUTE,
                (this.flowTypeName != null) ? this.flowTypeName : MfaFlowTypeUtils.getBaseMfaTypeName());
        failureHandler.onAuthenticationFailure(request, response, failed);
    }

    private void cleanupExistingSession(HttpServletRequest request, HttpServletResponse response) {
        try {
            stateMachineIntegrator.cleanupSession(request, response);
        } catch (Exception e) {
            log.error("Failed to cleanup existing session using {}: {}", sessionRepository.getRepositoryType(), e.getMessage());
        }
    }

    public void ensureMinimumDelay(long startTime) {
        long elapsed = System.currentTimeMillis() - startTime;
        if (elapsed < authDelay) {
            try {
                Thread.sleep(authDelay - elapsed);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }

    public void validateLoginRequest(LoginRequest login) {
        if (!StringUtils.hasText(login.username()) || !StringUtils.hasText(login.password())) {
            throw new IllegalArgumentException("Username and password must not be empty");
        }

        if (login.username().length() > 100) {
            throw new IllegalArgumentException("Username too long");
        }

        if (login.password().length() > 200) {
            throw new IllegalArgumentException("Password too long");
        }
    }

    private String generateSecureSessionId() {
        byte[] bytes = sessionIdGenerator.generateKey();
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public String getClientIpAddress(HttpServletRequest request) {
        String[] headers = {
                "X-Forwarded-For", "Proxy-Client-IP", "WL-Proxy-Client-IP",
                "HTTP_X_FORWARDED_FOR", "HTTP_X_FORWARDED", "HTTP_X_CLUSTER_CLIENT_IP",
                "HTTP_CLIENT_IP", "HTTP_FORWARDED_FOR", "HTTP_FORWARDED", "HTTP_VIA", "REMOTE_ADDR"
        };

        for (String header : headers) {
            String ip = request.getHeader(header);
            if (ip != null && ip.length() != 0 && !"unknown".equalsIgnoreCase(ip)) {
                return ip.split(",")[0].trim();
            }
        }

        return request.getRemoteAddr();
    }

    private String getOrCreateDeviceId(HttpServletRequest request) {
        String deviceId = request.getHeader("X-Device-Id");
        if (StringUtils.hasText(deviceId) && isValidDeviceId(deviceId)) {
            return deviceId;
        }

        if (sessionRepository.supportsDistributedSync()) {
            deviceId = generateDistributedDeviceId(request);
        } else {
            deviceId = generateSecureDeviceId();
        }

        return deviceId;
    }

    private String generateDistributedDeviceId(HttpServletRequest request) {
        String clientInfo = getClientIpAddress(request) + "|" +
                (request.getHeader("User-Agent") != null ? request.getHeader("User-Agent") : "") + "|" +
                System.currentTimeMillis();

        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] hash = md.digest(clientInfo.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
        } catch (Exception e) {
            log.error("Failed to generate distributed device ID, using fallback", e);
            return generateSecureDeviceId();
        }
    }

    private boolean isValidDeviceId(String deviceId) {
        return deviceId.matches("^[a-zA-Z0-9_-]{22,}$") ||
                deviceId.matches("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    }

    private String generateSecureDeviceId() {
        byte[] bytes = new byte[24];
        secureRandom.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    public void setStateType(StateType stateType) {
        this.stateType = stateType;
    }

    public void setFlowTypeName(String flowTypeName) {
        this.flowTypeName = flowTypeName;
    }
}
