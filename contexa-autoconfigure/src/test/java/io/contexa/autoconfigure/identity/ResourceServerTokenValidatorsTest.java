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
package io.contexa.autoconfigure.identity;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.properties.OAuth2TokenSettings;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.transaction.support.TransactionTemplate;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ResourceServerTokenValidatorsTest {

    @Test
    void enforcesAllowedTokenTypesOnlyWhenConfigured() {
        OAuth2TokenSettings defaultSettings = new OAuth2TokenSettings();
        defaultSettings.setIssuerValidationEnabled(false);
        OAuth2TokenValidator<Jwt> open = ResourceServerTokenValidators.of(defaultSettings, null);
        assertThat(open.validate(jwtWithTyp("JWT")).getErrors()).isEmpty();
        assertThat(open.validate(jwtWithTyp("id_token")).hasErrors()).isTrue();

        OAuth2TokenSettings strict = new OAuth2TokenSettings();
        strict.setIssuerValidationEnabled(false);
        strict.setAllowedTokenTypes(List.of("at+jwt", "application/at+jwt"));
        OAuth2TokenValidator<Jwt> validator = ResourceServerTokenValidators.of(strict, null);

        assertThat(validator.validate(jwtWithTyp("at+jwt")).hasErrors()).isFalse();
        assertThat(validator.validate(jwtWithTyp("application/at+jwt")).hasErrors()).isFalse();
        assertThat(validator.validate(jwtWithTyp("id_token")).hasErrors()).isTrue();
        assertThat(validator.validate(jwtWithTyp("JWT")).hasErrors()).isTrue();
        assertThat(validator.validate(jwtWithTyp(null)).hasErrors()).isTrue();
    }

    @Test
    void jwtDecoderHonorsConfiguredAllowedTokenTypesEndToEnd() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) kp.getPublic())
                .privateKey((RSAPrivateKey) kp.getPrivate())
                .keyID("test-kid")
                .build();
        JWKSource<SecurityContext> jwkSource = new ImmutableJWKSet<>(new JWKSet(rsaKey));

        AuthContextProperties props = new AuthContextProperties();
        props.getOauth2().setIssuerUri("https://auth.example");
        props.getOauth2().setIssuerValidationEnabled(true);
        props.getOauth2().setAudiences(List.of("api-a"));
        props.getOauth2().setAllowedTokenTypes(List.of("at+jwt", "application/at+jwt"));

        IdentityOAuth2AutoConfiguration cfg = new IdentityOAuth2AutoConfiguration(new TransactionTemplate(), props);
        JwtDecoder decoder = cfg.jwtDecoder(jwkSource);

        Jwt decodedAtJwt = decoder.decode(sign(rsaKey, "at+jwt", "https://auth.example", List.of("api-a")));
        assertThat(decodedAtJwt.getSubject()).isEqualTo("alice");
        Jwt decodedAppAtJwt = decoder.decode(sign(rsaKey, "application/at+jwt", "https://auth.example", List.of("api-a")));
        assertThat(decodedAppAtJwt.getSubject()).isEqualTo("alice");

        assertThatThrownBy(() -> decoder.decode(sign(rsaKey, "id_token", "https://auth.example", List.of("api-a"))))
                .isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder.decode(sign(rsaKey, "JWT", "https://auth.example", List.of("api-a"))))
                .isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder.decode(sign(rsaKey, null, "https://auth.example", List.of("api-a"))))
                .isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder.decode(sign(rsaKey, "at+jwt", "https://evil.example", List.of("api-a"))))
                .isInstanceOf(JwtException.class);
        assertThatThrownBy(() -> decoder.decode(sign(rsaKey, "at+jwt", "https://auth.example", List.of("other-api"))))
                .isInstanceOf(JwtException.class);
    }

    private static String sign(RSAKey rsaKey, String typ, String issuer, List<String> audiences) throws Exception {
        JWSHeader.Builder hb = new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(rsaKey.getKeyID());
        if (typ != null) {
            hb.type(new JOSEObjectType(typ));
        }
        Instant now = Instant.now();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .subject("alice")
                .issuer(issuer)
                .audience(audiences)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(300)))
                .build();
        SignedJWT jwt = new SignedJWT(hb.build(), claims);
        jwt.sign(new RSASSASigner(rsaKey));
        return jwt.serialize();
    }

    private static Jwt jwtWithTyp(String typ) {
        Instant now = Instant.now();
        Map<String, Object> headers = typ != null ? Map.of("alg", "RS256", "typ", typ) : Map.of("alg", "RS256");
        return new Jwt("token-val", now, now.plusSeconds(300), headers, Map.of("sub", "alice"));
    }
}
