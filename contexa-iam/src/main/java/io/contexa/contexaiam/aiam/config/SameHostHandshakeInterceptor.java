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

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.lang.Nullable;
import org.springframework.util.StringUtils;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.server.HandshakeInterceptor;

/**
 * Lets only the pages of the console's own host connect to its WebSocket. A browser sends the administrator's session with a
 * connection any page opens, and the same-origin rule does not hold for a WebSocket, so a page of another host is refused.
 * <p>
 * The scheme is not compared: behind a proxy that ends TLS the page is https and the request http, which Spring's own
 * same-origin check would refuse. A client that is no browser sends no Origin and needs the session as any request does.
 */
final class SameHostHandshakeInterceptor implements HandshakeInterceptor {

    private static final Logger log = LoggerFactory.getLogger(SameHostHandshakeInterceptor.class);
    private static final String FORWARDED_HOST = "X-Forwarded-Host";

    @Override
    public boolean beforeHandshake(ServerHttpRequest request, ServerHttpResponse response, WebSocketHandler wsHandler,
                                   Map<String, Object> attributes) {
        HttpHeaders headers = request.getHeaders();
        String origin = headers.getOrigin();
        if (origin == null || isSameHost(origin, headers.getFirst(HttpHeaders.HOST))
                || isSameHost(origin, firstOf(headers.getFirst(FORWARDED_HOST)))) {
            return true;
        }
        log.warn("A page of {} asked for the console's WebSocket and was refused; only pages of the console's own host connect. "
                + "Behind a proxy that rewrites Host, let it send X-Forwarded-Host", origin.replaceAll("[\\r\\n]", ""));
        response.setStatusCode(HttpStatus.FORBIDDEN);
        return false;
    }

    @Override
    public void afterHandshake(ServerHttpRequest request, ServerHttpResponse response, WebSocketHandler wsHandler,
                               @Nullable Exception exception) {
    }

    /** The port counts when the host names one; a proxy may leave it out ("Host: console.example.com"). */
    private static boolean isSameHost(String origin, @Nullable String authority) {
        if (!StringUtils.hasText(authority)) {
            return false;
        }
        try {
            URI page = new URI(origin);
            URI console = new URI("//" + authority.trim());
            return page.getHost() != null && page.getHost().equalsIgnoreCase(console.getHost())
                    && (console.getPort() == -1 || console.getPort() == portOf(page));
        } catch (URISyntaxException unreadable) {
            return false;
        }
    }

    private static int portOf(URI page) {
        return page.getPort() != -1 ? page.getPort() : "https".equalsIgnoreCase(page.getScheme()) ? 443 : 80;
    }

    @Nullable
    private static String firstOf(@Nullable String forwarded) {
        return forwarded == null ? null : forwarded.split(",", 2)[0];
    }
}
