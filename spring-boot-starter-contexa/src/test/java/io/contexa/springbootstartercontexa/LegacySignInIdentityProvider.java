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
package io.contexa.springbootstartercontexa;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The company's own authorization server on a real port: the authorization code flow with and without OpenID Connect, the
 * user info, the introspection of opaque tokens, and the keys of its signed tokens. The person at the browser is the one
 * the header {@code X-At-The-Browser} names.
 */
final class LegacySignInIdentityProvider implements AutoCloseable {

    static final String PERSON = "X-At-The-Browser";

    private final HttpServer server;
    private final RSAKey key;
    private final Map<String, String[]> codes = new ConcurrentHashMap<>();

    LegacySignInIdentityProvider() throws IOException, JOSEException {
        key = new RSAKeyGenerator(2048).keyID("legacy").generate();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/authorize", this::authorize);
        server.createContext("/token", this::token);
        server.createContext("/userinfo", exchange -> json(exchange, person(bearer(exchange))));
        server.createContext("/introspect", exchange -> json(exchange, "{\"active\":true,\"scope\":\"sales.read\","
                + person(form(exchange).get("token")).substring(1)));
        server.createContext("/jwks", exchange -> json(exchange, new JWKSet(key.toPublicJWK()).toString()));
        server.start();
    }

    String issuer() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
    }

    private void authorize(HttpExchange exchange) throws IOException {
        Map<String, String> asked = parameters(exchange.getRequestURI().getRawQuery());
        String code = UUID.randomUUID().toString();
        codes.put(code, new String[]{exchange.getRequestHeaders().getFirst(PERSON), asked.get("nonce")});
        exchange.getResponseHeaders().add("Location", asked.get("redirect_uri") + "?code=" + code + "&state="
                + URLEncoder.encode(asked.get("state"), StandardCharsets.UTF_8));
        exchange.sendResponseHeaders(302, -1);
        exchange.close();
    }

    private void token(HttpExchange exchange) throws IOException {
        String[] granted = codes.remove(form(exchange).get("code"));
        String id = granted[1] == null ? "" : ",\"id_token\":\"" + token(granted[0], "legacy-client", granted[1]) + "\"";
        json(exchange, "{\"access_token\":\"" + granted[0] + "\",\"token_type\":\"Bearer\",\"scope\":\"sales.read\","
                + "\"expires_in\":300" + id + "}");
    }

    /** A signed token of a person, as the company's services send it. */
    String token(String person, String audience, String nonce) {
        return token(person, "sales.read", "Sales", audience, nonce);
    }

    String token(String person, String scope, String department, String audience, String nonce) {
        try {
            JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder().issuer(issuer()).subject(person).audience(audience)
                    .jwtID(UUID.randomUUID().toString()).claim("email", person + "@corp.example")
                    .claim("scope", scope).claim("department", department).issueTime(Date.from(Instant.now()))
                    .expirationTime(Date.from(Instant.now().plusSeconds(300)));
            if (nonce != null) {
                claims.claim("nonce", nonce);
            }
            SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                    claims.build());
            token.sign(new RSASSASigner(key));
            return token.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String person(String name) {
        return "{\"sub\":\"" + name + "\",\"username\":\"" + name + "\",\"login\":\"" + name + "\",\"email\":\"" + name
                + "@corp.example\"}";
    }

    private static String bearer(HttpExchange exchange) {
        return exchange.getRequestHeaders().getFirst("Authorization").substring("Bearer ".length());
    }

    private static Map<String, String> form(HttpExchange exchange) throws IOException {
        return parameters(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
    }

    private static Map<String, String> parameters(String query) {
        Map<String, String> parameters = new HashMap<>();
        for (String pair : query.split("&")) {
            List<String> parts = List.of(pair.split("=", 2));
            parameters.put(parts.get(0), parts.size() > 1 ? URLDecoder.decode(parts.get(1), StandardCharsets.UTF_8) : "");
        }
        return parameters;
    }

    private static void json(HttpExchange exchange, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }
}
