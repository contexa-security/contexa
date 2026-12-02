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
package io.contexa.contexacommon.bridge;

import io.contexa.contexacommon.security.network.ClientIpResolutionPolicy;
import io.contexa.contexacommon.security.network.ClientIpResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ClientIpResolverTest {

    @Test
    @DisplayName("Trusted proxy policy should ignore forwarded header when trusted proxy list is empty")
    void trustedProxyPolicyShouldIgnoreForwardedHeaderWhenTrustedProxyListIsEmpty() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "203.0.113.10");

        String clientIp = ClientIpResolver.resolve(request, ClientIpResolutionPolicy.trustedProxy(List.of()));

        assertThat(clientIp).isEqualTo("10.0.0.10");
    }

    @Test
    @DisplayName("Trusted proxy policy should resolve forwarded header from trusted CIDR")
    void trustedProxyPolicyShouldResolveForwardedHeaderFromTrustedCidr() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "203.0.113.10, 10.0.0.10");

        String clientIp = ClientIpResolver.resolve(
                request,
                ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.10");
    }

    @Test
    @DisplayName("Legacy policy should preserve existing forwarded header compatibility")
    void legacyPolicyShouldPreserveExistingForwardedHeaderCompatibility() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "unknown");
        request.addHeader("X-Real-IP", "203.0.113.20");

        String clientIp = ClientIpResolver.resolve(request, ClientIpResolutionPolicy.legacyForwardedHeaders());

        assertThat(clientIp).isEqualTo("203.0.113.20");
    }

    /** A proxy appends the address it saw, so what the client wrote stays on the left of it. */
    @Test
    @DisplayName("Trusted proxy policy should not take the address a client wrote before the proxy")
    void trustedProxyPolicyShouldNotTakeTheAddressAClientWroteBeforeTheProxy() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "198.51.100.77, 203.0.113.10");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.10");
    }

    @Test
    @DisplayName("Trusted proxy policy should walk back through every trusted proxy")
    void trustedProxyPolicyShouldWalkBackThroughEveryTrustedProxy() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "198.51.100.77, 203.0.113.10, 10.0.0.11, 10.0.0.12");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.10");
    }

    @Test
    @DisplayName("Trusted proxy policy should read the header lines as one list")
    void trustedProxyPolicyShouldReadTheHeaderLinesAsOneList() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "198.51.100.77");
        request.addHeader("X-Forwarded-For", "203.0.113.10");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.10");
    }

    @Test
    @DisplayName("Trusted proxy policy should stop at what is not an address")
    void trustedProxyPolicyShouldStopAtWhatIsNotAnAddress() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "attacker.example.com, 10.0.0.11");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("10.0.0.11");
    }

    @Test
    @DisplayName("Trusted proxy policy should keep only the address of a hop with a port")
    void trustedProxyPolicyShouldKeepOnlyTheAddressOfAHopWithAPort() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "203.0.113.10:50211");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.10");
    }

    @Test
    @DisplayName("Trusted proxy policy should fall back when the header names no address")
    void trustedProxyPolicyShouldFallBackWhenTheHeaderNamesNoAddress() {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");
        request.setRemoteAddr("10.0.0.10");
        request.addHeader("X-Forwarded-For", "unknown");
        request.addHeader("X-Real-IP", "203.0.113.20");

        String clientIp = ClientIpResolver.resolve(
                request, ClientIpResolutionPolicy.trustedProxy(List.of("10.0.0.0/24")));

        assertThat(clientIp).isEqualTo("203.0.113.20");
    }
}
