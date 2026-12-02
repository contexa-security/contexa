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
package io.contexa.contexacore.autonomous.event.publisher;

import io.contexa.contexacore.autonomous.event.domain.ZeroTrustSpringEvent;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Spring Security 7 adds a factor authority to a user who signs in with a one-time code, a passkey or a bearer token.
 * The evidence a decision reads (its authorities, permissions and roles) leaves those out, so that the same request
 * gives the same input as before them; the authentication keeps them for the authorization that asks for them.
 */
@DisplayName("The evidence of an event leaves out the factor authorities Spring Security 7 adds")
class ZeroTrustEventFactorAuthorityEvidenceTest {

    @AfterEach
    void resetRequest() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    @DisplayName("Factor authorities are neither authorities nor permissions of the evidence, the user's own are kept")
    @SuppressWarnings("unchecked")
    void factorAuthoritiesAreLeftOutOfTheEvidence() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders/1");
        request.addHeader("User-Agent", "JUnit");
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
        MethodInvocation invocation = mock(MethodInvocation.class);
        when(invocation.getMethod()).thenReturn(Orders.class.getDeclaredMethod("read"));
        UsernamePasswordAuthenticationToken authentication = UsernamePasswordAuthenticationToken.authenticated(
                "alice", "n/a", List.of(
                        new SimpleGrantedAuthority("ROLE_ANALYST"),
                        new SimpleGrantedAuthority("report.export"),
                        FactorGrantedAuthority.fromAuthority("FACTOR_OTT"),
                        new SimpleGrantedAuthority("FACTOR_PASSWORD")));

        ZeroTrustSpringEvent event = new ZeroTrustEventPublisher(mock(ApplicationEventPublisher.class),
                new TieredStrategyProperties()).buildMethodAuthorizationEvent(invocation, authentication, true, null);

        assertThat((List<String>) event.getPayload().get("authorities"))
                .contains("ROLE_ANALYST", "report.export")
                .doesNotContain("FACTOR_OTT", "FACTOR_PASSWORD");
        assertThat((List<String>) event.getPayload().get("effectivePermissions"))
                .contains("report.export")
                .doesNotContain("FACTOR_OTT", "FACTOR_PASSWORD");
        assertThat((List<String>) event.getPayload().get("effectiveRoles")).containsExactly("ANALYST");
        assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .contains("FACTOR_OTT", "FACTOR_PASSWORD");
    }

    /** A protected service whose method the event names. */
    static class Orders {

        void read() {
        }
    }
}
