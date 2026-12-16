/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 */
package io.contexa.contexacore.security.zerotrust;

import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.ThreatScoreUtil;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import org.junit.jupiter.api.Test;
import org.springframework.data.redis.RedisConnectionFailureException;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.core.SetOperations;
import org.springframework.data.redis.core.ValueOperations;
import org.springframework.data.redis.core.ZSetOperations;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextImpl;

import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RedisZeroTrustDeferredInvalidationTest {

    @Test
    @SuppressWarnings("unchecked")
    void defersSingleSessionInvalidationOnStoreFailureAndReplaysWithSuccessOutcomeOnForcedLogout() {
        RedisTemplate<String, Object> redis = mock(RedisTemplate.class);
        ValueOperations<String, Object> values = mock(ValueOperations.class);
        SetOperations<String, Object> sets = mock(SetOperations.class);
        ZSetOperations<String, Object> zsets = mock(ZSetOperations.class);
        when(redis.opsForValue()).thenReturn(values);
        when(redis.opsForSet()).thenReturn(sets);
        when(redis.opsForZSet()).thenReturn(zsets);

        AtomicBoolean redisDown = new AtomicBoolean(true);
        doAnswer(inv -> {
            if (redisDown.get()) {
                throw new RedisConnectionFailureException("down");
            }
            return null;
        }).when(values).set(anyString(), any(), any(Duration.class));
        when(sets.members(anyString())).thenAnswer(inv -> {
            if (redisDown.get()) {
                throw new RedisConnectionFailureException("down");
            }
            return Set.of("s-bulk");
        });
        when(zsets.range(anyString(), any(Long.class), any(Long.class))).thenReturn(Set.of());

        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.setEnabled(true);
        CentralAuditFacade audit = mock(CentralAuditFacade.class);
        RedisZeroTrustSecurityService service = new RedisZeroTrustSecurityService(
                redis, mock(ThreatScoreUtil.class), properties, mock(ZeroTrustActionRepository.class));
        service.setAudit(() -> audit);

        service.invalidateSession("s-single", "alice", "User logout");
        service.invalidateAllUserSessions("bob", "forced");
        assertThat(service.sessionInvalidationsWaiting()).isEqualTo(1);
        assertThat(service.forcedLogoutsWaiting()).isEqualTo(1);

        redisDown.set(false);
        service.removeExpiredEntries();

        assertThat(service.sessionInvalidationsWaiting()).isZero();
        assertThat(service.forcedLogoutsWaiting()).isZero();
        verify(values, times(3)).set(anyString(), any(), any(Duration.class));

        List<String> outcomes = mockingDetails(audit).getInvocations().stream()
                .map(inv -> ((AuditRecord) inv.getArgument(0)).getOutcome())
                .toList();
        assertThat(outcomes).contains("STORE_UNAVAILABLE", "SUCCESS");
    }

    @Test
    @SuppressWarnings("unchecked")
    void doRegisterSessionFailureReleasesRegistrationSoNextRequestRetries() {
        RedisTemplate<String, Object> redis = mock(RedisTemplate.class);
        when(redis.execute(any(RedisScript.class), anyList(), any(), any(), any()))
                .thenThrow(new RedisConnectionFailureException("down"))
                .thenReturn(List.of());

        SecurityZeroTrustProperties properties = new SecurityZeroTrustProperties();
        properties.setEnabled(true);
        properties.setMode(SecurityZeroTrustProperties.EnforcementMode.SHADOW);
        RedisZeroTrustSecurityService service = new RedisZeroTrustSecurityService(
                redis, mock(ThreatScoreUtil.class), properties, mock(ZeroTrustActionRepository.class));

        SecurityContextImpl ctx = new SecurityContextImpl(new UsernamePasswordAuthenticationToken(
                "alice", "pw", List.of(new SimpleGrantedAuthority("ROLE_USER"))));

        service.applyZeroTrustToContext(ctx, "alice", "sess-retry", null);
        service.applyZeroTrustToContext(ctx, "alice", "sess-retry", null);

        verify(redis, times(2)).execute(any(RedisScript.class), anyList(), any(), any(), any());
    }
}
