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
package io.contexa.contexaiam.admin.web.auth.filter;

import io.contexa.contexacommon.store.RequestPathScope;
import io.contexa.contexacore.properties.TieredStrategyProperties;
import io.contexa.contexaiam.admin.web.auth.service.IpAccessRuleService;
import io.contexa.contexaiam.domain.entity.IpAccessRule;
import io.contexa.contexaiam.repository.IpAccessRuleRepository;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class IpAccessFilterTest {

    private final IpAccessRuleService ipAccessRuleService = mock(IpAccessRuleService.class);

    @Test
    @DisplayName("Denies when deny rule matches")
    void deniesWhenDenyRuleMatches() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(true);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(403);
        verify(ipAccessRuleService, never()).hasActiveAllowRules();
        verify(ipAccessRuleService, never()).isIpAllowed("203.0.113.10");
    }

    @Test
    @DisplayName("Allows when no deny rule and no active allow rules")
    void allowsWhenNoDenyRuleAndNoActiveAllowRules() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(false);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
        verify(ipAccessRuleService, never()).isIpAllowed("203.0.113.10");
    }

    @Test
    @DisplayName("Denies when allow list is active and client does not match allow rule")
    void deniesWhenAllowListIsActiveAndClientDoesNotMatchAllowRule() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(true);
        when(ipAccessRuleService.isIpAllowed("203.0.113.10")).thenReturn(false);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(403);
    }

    @Test
    @DisplayName("Allows when allow list is active and client matches allow rule")
    void allowsWhenAllowListIsActiveAndClientMatchesAllowRule() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(true);
        when(ipAccessRuleService.isIpAllowed("203.0.113.10")).thenReturn(true);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("Deny rule wins when deny and allow both match")
    void denyRuleWinsWhenDenyAndAllowBothMatch() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(true);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(true);
        when(ipAccessRuleService.isIpAllowed("203.0.113.10")).thenReturn(true);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(403);
        verify(ipAccessRuleService, never()).hasActiveAllowRules();
        verify(ipAccessRuleService, never()).isIpAllowed("203.0.113.10");
    }

    @Test
    @DisplayName("Ignores forwarded header when trusted proxy list is empty")
    void ignoresForwardedHeaderWhenTrustedProxyListIsEmpty() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        MockHttpServletRequest request = requestFrom("10.0.0.1");
        request.addHeader("X-Forwarded-For", "203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("10.0.0.1")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(false);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
        verify(ipAccessRuleService).isIpDenied("10.0.0.1");
        verify(ipAccessRuleService, never()).isIpDenied("203.0.113.10");
    }

    @Test
    @DisplayName("Uses forwarded header only when remote address is trusted proxy")
    void usesForwardedHeaderOnlyWhenRemoteAddressIsTrustedProxy() throws Exception {
        TieredStrategyProperties.Security security = new TieredStrategyProperties.Security();
        security.setTrustedProxies(List.of("10.0.0.1"));
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService, security);
        MockHttpServletRequest request = requestFrom("10.0.0.1");
        request.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.1");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(false);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
        verify(ipAccessRuleService).isIpDenied("203.0.113.10");
        verify(ipAccessRuleService, never()).isIpDenied("10.0.0.1");
    }

    @Test
    @DisplayName("Ignores forwarded header when remote address is not trusted proxy")
    void ignoresForwardedHeaderWhenRemoteAddressIsNotTrustedProxy() throws Exception {
        TieredStrategyProperties.Security security = new TieredStrategyProperties.Security();
        security.setTrustedProxies(List.of("10.0.0.1"));
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService, security);
        MockHttpServletRequest request = requestFrom("198.51.100.20");
        request.addHeader("X-Forwarded-For", "203.0.113.10");
        MockHttpServletResponse response = new MockHttpServletResponse();

        when(ipAccessRuleService.isIpDenied("198.51.100.20")).thenReturn(false);
        when(ipAccessRuleService.hasActiveAllowRules()).thenReturn(false);

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(200);
        verify(ipAccessRuleService).isIpDenied("198.51.100.20");
        verify(ipAccessRuleService, never()).isIpDenied("203.0.113.10");
    }

    private MockHttpServletRequest requestFrom(String remoteAddr) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/contexa/admin/users");
        request.setRemoteAddr(remoteAddr);
        return request;
    }

    /** "/favicon" as a prefix once let a denied address through to the application's /favicon-report. */
    @Test
    @DisplayName("A path that only starts like a static file meets the rules")
    void aPathThatOnlyStartsLikeAStaticFileMeetsTheRules() throws Exception {
        IpAccessRuleService service = mock(IpAccessRuleService.class);
        IpAccessFilter filter = new IpAccessFilter(service, new TieredStrategyProperties.Security());

        for (String path : List.of("/favicon-report", "/faviconreport", "/contexa/js/..;/..;/owners/1",
                "/contexa/css/%2e%2e/%2e%2e/owners/1")) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
            assertThat(filter.shouldNotFilter(request)).as(path).isFalse();
        }
        for (String path : List.of("/favicon.ico", "/contexa/js/toast.js", "/contexa/css/main.css", "/contexa/img/logo.png")) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", path);
            assertThat(filter.shouldNotFilter(request)).as(path).isTrue();
        }
    }

    /**
     * The address control covers every path of the application unless the
     * operator narrows it, so without rules it must leave the application's request exactly as it came: the same request
     * and response go on once, and nothing is written, set or committed on the response.
     */
    @Test
    @DisplayName("Without address rules the application's request goes on to the application as it came")
    void withoutRulesTheApplicationsRequestGoesOnUntouched() throws Exception {
        IpAccessRuleRepository repository = mock(IpAccessRuleRepository.class);
        when(repository.findByRuleTypeAndEnabledTrueOrderByCreatedAtDesc(IpAccessRule.RuleType.DENY)).thenReturn(List.of());
        when(repository.findByRuleTypeAndEnabledTrueOrderByCreatedAtDesc(IpAccessRule.RuleType.ALLOW)).thenReturn(List.of());
        IpAccessFilter filter = new IpAccessFilter(new IpAccessRuleService(repository), new TieredStrategyProperties.Security());
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/orders/42");
        request.setRemoteAddr("203.0.113.10");
        request.addHeader("X-Forwarded-For", "198.51.100.7");
        request.setContentType("application/json");
        request.setContent("{\"quantity\":3}".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response = new MockHttpServletResponse();
        List<Object[]> passedOn = new ArrayList<>();
        FilterChain chain = (passedRequest, passedResponse) -> passedOn.add(new Object[]{passedRequest, passedResponse});

        filter.doFilter(request, response, chain);

        assertThat(passedOn).hasSize(1);
        assertThat(passedOn.get(0)[0]).isSameAs(request);
        assertThat(passedOn.get(0)[1]).isSameAs(response);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(response.isCommitted()).isFalse();
        assertThat(response.getHeaderNames()).isEmpty();
        assertThat(response.getContentAsByteArray()).isEmpty();
        assertThat(new String(request.getContentAsByteArray(), StandardCharsets.UTF_8)).isEqualTo("{\"quantity\":3}");
    }

    /** The rules are read as Contexa's own work; the application's part of the request is not. */
    @Test
    @DisplayName("The rules are read as Contexa's own work and the application runs outside it")
    void theRulesAreReadAsContexasOwnWorkAndTheApplicationRunsOutsideIt() throws Exception {
        IpAccessFilter filter = new IpAccessFilter(ipAccessRuleService);
        List<String> seen = new ArrayList<>();
        when(ipAccessRuleService.isIpDenied("203.0.113.10")).thenAnswer(call -> {
            seen.add("denied " + RequestPathScope.inContexaWork());
            return false;
        });
        when(ipAccessRuleService.hasActiveAllowRules()).thenAnswer(call -> {
            seen.add("allow-list " + RequestPathScope.inContexaWork());
            return false;
        });
        FilterChain chain = (request, response) -> seen.add("application " + RequestPathScope.inContexaWork());

        filter.doFilter(requestFrom("203.0.113.10"), new MockHttpServletResponse(), chain);

        assertThat(seen).containsExactly("denied true", "allow-list true", "application false");
        assertThat(RequestPathScope.inContexaWork()).isFalse();
    }
}
