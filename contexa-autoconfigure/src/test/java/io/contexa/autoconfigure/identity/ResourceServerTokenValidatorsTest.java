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

import io.contexa.contexacommon.properties.OAuth2TokenSettings;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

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

    private static Jwt jwtWithTyp(String typ) {
        Instant now = Instant.now();
        Map<String, Object> headers = typ != null ? Map.of("alg", "RS256", "typ", typ) : Map.of("alg", "RS256");
        return new Jwt("token-val", now, now.plusSeconds(300), headers, Map.of("sub", "alice"));
    }
}
