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
package io.contexa.contexacommon.properties;

import lombok.Data;

import java.util.List;

@Data
public class OAuth2TokenSettings {

    private String clientId = "default-client";
    private String clientSecret;
    private String issuerUri = "http://localhost:9000";
    private String tokenEndpoint = "/oauth2/token";
    private String scope = "read";
    private String redirectUri = "http://localhost:8080";
    private String authorizedUri;

    /**
     * Clients whose own tokens (client credentials: the subject is the client) authenticate without a user account,
     * as service clients with the token's scopes as authorities. Approved agents come from the agent registry
     * instead, and the internal client never authenticates this way.
     */
    private List<String> serviceClientIds = List.of();

    /**
     * Whether the token endpoint accepts the RFC 8693 token exchange grant: a client registered with the
     * grant, such as an agent's client, exchanges a person's access token (and its own as the actor token) for a
     * token naming the person as the subject and itself as the actor ({@code act}). The exchanged token gets only scopes
     * both the client and the person's token hold, so a scope an agent asks for in a person's name is one {@code scope}
     * gives the person's tokens. It is refused while a decision in force stops the person or the account is disabled or
     * locked, as the person's renewal is. Off by default: the grant is then refused for every client.
     */
    private boolean tokenExchangeEnabled = false;

    /**
     * Whether a token an agent gets by token exchange for a person names the person's delegation to
     * that agent ({@code delegation_id}), when one holds; the decision then reads that delegation. A token is issued
     * the same with or without one.
     */
    private boolean delegationClaimEnabled = true;

    /**
     * Whether Contexa's resource server accepts only access tokens whose issuer ({@code iss}) is {@code issuer-uri}.
     * Checked when {@code issuer-uri} is set; a token from another issuer is refused with 401.
     */
    private boolean issuerValidationEnabled = true;

    /**
     * The audiences ({@code aud}) Contexa's resource server accepts: a token must name at least one of them, or
     * it is refused with 401. Contexa's authorization server names the client a token was issued to; list the clients
     * whose tokens this application serves. Empty, the default, does not check the audience.
     */
    private List<String> audiences = List.of();

    /**
     * Optional JWT {@code typ} header values accepted by Contexa's resource server (for example {@code at+jwt} or
     * {@code application/at+jwt}) to reject JWT type confusion such as {@code id_token} or {@code secevent+jwt}.
     * Empty, the default, preserves external IdP compatibility without enforcing {@code typ}.
     */
    private List<String> allowedTokenTypes = List.of();

    /**
     * Whether presenting an already-rotated refresh token revokes the entire authorization family (RFC 9700 section
     * 4.14.2) so both the stolen old token and the newly rotated refresh/access tokens are invalidated. On by default.
     */
    private boolean refreshTokenReuseDetectionEnabled = true;

    private String jwkKeyStorePath;
    private String jwkKeyStorePassword;
    private String jwkKeyAlias;
    private String jwkKeyPassword;
}
