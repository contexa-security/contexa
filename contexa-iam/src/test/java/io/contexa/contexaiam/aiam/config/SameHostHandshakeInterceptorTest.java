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
package io.contexa.contexaiam.aiam.config;

import java.util.HashMap;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.socket.WebSocketHandler;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

@DisplayName("The console's WebSocket is open to the pages of its own host only")
class SameHostHandshakeInterceptorTest {

    @ParameterizedTest(name = "origin {0}, host {1}, forwarded {2}: {3}")
    @CsvSource(nullValues = "-", value = {
            "-, shop.example.com, -, true",
            "http://localhost:9080, localhost:9080, -, true",
            "https://shop.example.com, shop.example.com, -, true",
            "https://Shop.example.com, shop.example.com:443, -, true",
            "https://shop.example.com:8443, shop.example.com, -, true",
            "https://shop.example.com, backend:8080, shop.example.com, true",
            "https://shop.example.com, backend:8080, 'shop.example.com, inner.example.com', true",
            "http://[::1]:9080, [::1]:9080, -, true",
            "https://evil.example.com, shop.example.com, -, false",
            "https://shop.example.com.evil.example, shop.example.com, -, false",
            "http://localhost:3000, localhost:9080, -, false",
            "https://shop.example.com, backend:8080, -, false",
            "null, shop.example.com, -, false",
            "https://shop.example.com, -, -, false"
    })
    void onlyPagesOfItsOwnHostConnect(String origin, String host, String forwarded, boolean connects) {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/contexa/admin/api/ws-soar/1/a/websocket");
        if (origin != null) {
            request.addHeader("Origin", origin);
        }
        if (host != null) {
            request.addHeader("Host", host);
        }
        if (forwarded != null) {
            request.addHeader("X-Forwarded-Host", forwarded);
        }
        MockHttpServletResponse response = new MockHttpServletResponse();
        ServletServerHttpResponse answer = new ServletServerHttpResponse(response);

        boolean goesOn = new SameHostHandshakeInterceptor().beforeHandshake(
                new ServletServerHttpRequest(request), answer, mock(WebSocketHandler.class), new HashMap<>());
        answer.close();

        assertThat(goesOn).isEqualTo(connects);
        assertThat(response.getStatus()).isEqualTo(connects ? 200 : 403);
    }
}
