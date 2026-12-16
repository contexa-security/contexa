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
package io.contexa.contexacommon.security.network;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpResolverHardeningTest {

    @Test
    void rejectsOutOfRangeIpv4OctetInForwardedHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("10.0.0.1");
        request.addHeader("X-Forwarded-For", "999.1.2.3");
        ClientIpResolutionPolicy policy = ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/8"));

        assertThat(ClientIpResolver.resolve(request, policy)).isEqualTo("10.0.0.1");
        assertThat(ClientIpResolver.isPrivateOrLoopback("999.1.2.3")).isFalse();
    }

    @Test
    void ignoresHostnameCidrWithoutDnsLookup() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("10.0.0.5");
        request.addHeader("X-Forwarded-For", "203.0.113.10");
        ClientIpResolutionPolicy policy = ClientIpResolutionPolicy.trustedProxy(
                List.of("nonexistent.invalid/24", "10.0.0.0/8"));

        assertThat(ClientIpResolver.resolve(request, policy)).isEqualTo("203.0.113.10");
    }
}
