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

import io.contexa.contexacore.autonomous.agent.IngressRateLimitService;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AgentRedteamV5IngressFilterRegressionTest {

    @Test
    @SuppressWarnings("unchecked")
    void slashAuthzenBasePathDoesNotClassifyEveryPathAsAuthzenAndCoversConfirmationPost() throws Exception {
        IngressRateLimitService limiter = mock(IngressRateLimitService.class);
        when(limiter.isEnabled()).thenReturn(true);
        when(limiter.tryAdmitAll(anyMap())).thenReturn(new IngressRateLimitService.Decision(true, null, 0L, 0, 0L));

        IngressRateLimitFilter filter = new IngressRateLimitFilter(limiter, null, "/");
        FilterChain chain = mock(FilterChain.class);

        MockHttpServletRequest normalReq = new MockHttpServletRequest("GET", "/api/orders");
        normalReq.setRemoteAddr("198.51.100.1");
        filter.doFilter(normalReq, new MockHttpServletResponse(), chain);

        ArgumentCaptor<Map<IngressRateLimitService.Tier, String>> captor = ArgumentCaptor.forClass(Map.class);
        verify(limiter).tryAdmitAll(captor.capture());
        assertThat(captor.getValue()).doesNotContainKey(IngressRateLimitService.Tier.AUTHZEN);

        IngressRateLimitService limiter2 = mock(IngressRateLimitService.class);
        when(limiter2.isEnabled()).thenReturn(true);
        when(limiter2.tryAdmitAll(anyMap())).thenReturn(new IngressRateLimitService.Decision(true, null, 0L, 0, 0L));
        IngressRateLimitFilter filter2 = new IngressRateLimitFilter(limiter2, null, "/contexa/authzen");
        MockHttpServletRequest askReq = new MockHttpServletRequest("POST", "/contexa/api/agent-confirmations");
        askReq.setRemoteAddr("198.51.100.2");
        filter2.doFilter(askReq, new MockHttpServletResponse(), chain);

        ArgumentCaptor<Map<IngressRateLimitService.Tier, String>> captor2 = ArgumentCaptor.forClass(Map.class);
        verify(limiter2).tryAdmitAll(captor2.capture());
        assertThat(captor2.getValue()).containsKey(IngressRateLimitService.Tier.CONFIRMATION_POLL);
    }
}
