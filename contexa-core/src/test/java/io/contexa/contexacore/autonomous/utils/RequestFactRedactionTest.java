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
package io.contexa.contexacore.autonomous.utils;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

import static org.assertj.core.api.Assertions.assertThat;

/** What of a request may be kept. */
class RequestFactRedactionTest {

    private static final String LIVE_SESSION = "F7A9C31D0B2E4F6A8C1D3E5F7A9B0C2D";

    @Test
    @DisplayName("A session reference tells the same session and opens nothing")
    void aSessionReferenceTellsTheSameSessionAndOpensNothing() {
        String reference = RequestFactRedaction.sessionReference(LIVE_SESSION);

        assertThat(reference).startsWith("sid-").hasSize(28).doesNotContain(LIVE_SESSION);
        assertThat(RequestFactRedaction.sessionReference(" " + LIVE_SESSION + " ")).isEqualTo(reference);
        assertThat(RequestFactRedaction.sessionReference("another-session")).isNotEqualTo(reference);
    }

    /** A sealed decision replayed names its session by the reference it kept, and the reference must not move. */
    @Test
    @DisplayName("A reference stays as it is")
    void aReferenceStaysAsItIs() {
        String reference = RequestFactRedaction.sessionReference(LIVE_SESSION);

        assertThat(RequestFactRedaction.sessionReference(reference)).isEqualTo(reference);
    }

    @Test
    @DisplayName("A session ID that starts like a reference is still a session ID")
    void aSessionIdThatStartsLikeAReferenceIsStillASessionId() {
        // An application names its own sessions: only the exact shape of a reference is one.
        String applicationSession = "sid-7f3a9c2e-live-session-of-the-application";

        assertThat(RequestFactRedaction.sessionReference(applicationSession))
                .doesNotContain("live-session").hasSize(28);
        assertThat(RequestFactRedaction.sessionReference("sid-ABCDEF0123456789ABCDEF01")).hasSize(28)
                .isNotEqualTo("sid-ABCDEF0123456789ABCDEF01");
    }

    @Test
    @DisplayName("No session has no reference")
    void noSessionHasNoReference() {
        assertThat(RequestFactRedaction.sessionReference(null)).isNull();
        assertThat(RequestFactRedaction.sessionReference("  ")).isNull();
    }

    @Test
    @DisplayName("A query keeps its names in order and no value")
    void aQueryKeepsItsNamesInOrderAndNoValue() {
        assertThat(RequestFactRedaction.queryNames("pin=1234&newPwd=s3cret&ssn=900101&token=abc.def"))
                .isEqualTo("pin&newPwd&ssn&token");
        assertThat(RequestFactRedaction.queryNames("id=1&id=2")).isEqualTo("id&id");
        assertThat(RequestFactRedaction.queryNames("a=b=c")).isEqualTo("a");
        assertThat(RequestFactRedaction.queryNames("empty=")).isEqualTo("empty");
    }

    /** A part without a name may be the secret itself: a signed link's token, or a value sent as the whole query. */
    @Test
    @DisplayName("A part that may be a value is left out")
    void aPartThatMayBeAValueIsLeftOut() {
        assertThat(RequestFactRedaction.queryNames("d41d8cd98f00b204e9800998ecf8427e")).isNull();
        assertThat(RequestFactRedaction.queryNames("=value")).isNull();
        assertThat(RequestFactRedaction.queryNames("&&")).isNull();
        assertThat(RequestFactRedaction.queryNames("page=2&d41d8cd98f00b204")).isEqualTo("page");
    }

    @Test
    @DisplayName("No query has no names")
    void noQueryHasNoNames() {
        assertThat(RequestFactRedaction.queryNames(null)).isNull();
        assertThat(RequestFactRedaction.queryNames(" ")).isNull();
    }

    /** Two requests for two records differ in a value only, and no record may keep a value. */
    @Test
    @DisplayName("A query reference tells one query from another and holds no value")
    void aQueryReferenceTellsOneQueryFromAnotherAndHoldsNoValue() {
        String reference = RequestFactRedaction.queryReference("id=4831&pin=1234");

        assertThat(reference).startsWith("qry-").hasSize(28).doesNotContain("4831").doesNotContain("1234");
        assertThat(RequestFactRedaction.queryReference("id=4831&pin=1234")).isEqualTo(reference);
        assertThat(RequestFactRedaction.queryReference("id=4832&pin=1234")).isNotEqualTo(reference);
        assertThat(RequestFactRedaction.queryReference(null)).isNull();
        assertThat(RequestFactRedaction.queryReference(" ")).isNull();
    }

    /** A short value could be tried against a plain digest of the query: the reference is keyed by the process. */
    @Test
    @DisplayName("A query reference is no plain digest of the query")
    void aQueryReferenceIsNoPlainDigestOfTheQuery() throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest("pin=1234".getBytes(StandardCharsets.UTF_8));

        assertThat(RequestFactRedaction.queryReference("pin=1234"))
                .isNotEqualTo("qry-" + HexFormat.of().formatHex(digest, 0, 12));
    }

    private static final String SECRET = "s3cr3t-value";
    private static final String SIGNED_TOKEN = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlLXZhbHVl";

    /** A person confirms what the agent asks, but what opens something is not for them to read, or for the record. */
    @ParameterizedTest
    @DisplayName("The value of a name that says secret is masked")
    @ValueSource(strings = {
            "token", "TOKEN", "Token", "access_token", "accessToken", "accesstoken", "refresh-token", "id_token", "token_value",
            "api_key", "apiKey", "apikey", "x-api-key", "X-API-KEY", "API-KEY", "secret", "client_secret", "clientSecret",
            "secret_key", "password", "PASSWORD", "newPassword", "new_password", "newpassword", "user[password]", "user.password",
            "passwd", "pwd", "newPwd", "newpwd", "pin", "PIN", "cardPin", "card_pin", "otp", "ssn", "user_ssn", "cvv", "cvc",
            "session", "sessionId", "session_id", "JSESSIONID", "sid", "signature", "sig", "authorization", "auth", "auth_code",
            "credential", "credentials", "cookie", "private_key", "access_key", "passphrase", "passcode",
            "%74oken", "pass%77ord", "api%5Fkey", "api%2Dkey", "user%5Bpassword%5D", "%70%69%6E", "token%00", "to%zzken"})
    void theValueOfANameThatSaysSecretIsMasked(String name) {
        String target = RequestFactRedaction.readableTarget("/api/reports?format=zip&" + name + "=" + SECRET + "&page=2");

        assertThat(target).doesNotContain(SECRET).startsWith("/api/reports?format=zip&" + name + "=")
                .endsWith("&page=2");
    }

    /** A value can give itself away, whatever the name in front of it. */
    @ParameterizedTest
    @DisplayName("A value that looks like a secret is masked")
    @ValueSource(strings = {
            SIGNED_TOKEN, "Bearer%20abcdef0123456789", "bearer+abcdef0123456789", "sk-abcdefghij0123456789",
            "AKIAIOSFODNN7EXAMPLE", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", "xoxb-1234567890-abcdefghij",
            "900101-1234567", "123-45-6789", "-----BEGIN%20PRIVATE%20KEY-----",
            "https%3A%2F%2Fa.test%2Fcb%3Ftoken%3Ds3cr3t-value",
            "https%253A%252F%252Fa.test%252Fcb%253Ftoken%253Ds3cr3t-value",
            "%2Fcb%3Fa%3D1%26password%3Ds3cr3t-value"})
    void aValueThatLooksLikeASecretIsMasked(String value) {
        String target = RequestFactRedaction.readableTarget("/api/reports?next=" + value);

        assertThat(target).isEqualTo("/api/reports?next=[MASKED]");
    }

    @Test
    @DisplayName("Every separator of a query is read and kept")
    void everySeparatorOfAQueryIsReadAndKept() {
        assertThat(RequestFactRedaction.readableTarget("/a?format=zip;token=" + SECRET + "&page=2"))
                .isEqualTo("/a?format=zip;token=[MASKED]&page=2");
        assertThat(RequestFactRedaction.readableTarget("/a?token=" + SECRET + "&token=" + SECRET))
                .isEqualTo("/a?token=[MASKED]&token=[MASKED]");
        assertThat(RequestFactRedaction.readableTarget("/a?token=a=b=" + SECRET)).isEqualTo("/a?token=[MASKED]");
        assertThat(RequestFactRedaction.readableTarget("/a?" + SIGNED_TOKEN)).as("a value sent as the whole query")
                .isEqualTo("/a?[MASKED]");
        assertThat(RequestFactRedaction.readableTarget("/a?page=2&" + SIGNED_TOKEN)).isEqualTo("/a?page=2&[MASKED]");
    }

    /** The path can carry them too. */
    @Test
    @DisplayName("The path is read as well")
    void thePathIsReadAsWell() {
        assertThat(RequestFactRedaction.readableTarget("/a;jsessionid=" + SECRET + "?format=zip"))
                .isEqualTo("/a;jsessionid=[MASKED]?format=zip");
        assertThat(RequestFactRedaction.readableTarget("/a;v=1;token=" + SECRET + "/b"))
                .isEqualTo("/a;v=1;token=[MASKED]/b");
        assertThat(RequestFactRedaction.readableTarget("/reset/" + SIGNED_TOKEN + "/confirm"))
                .isEqualTo("/reset/[MASKED]/confirm");
    }

    /** What a person is asked to confirm stays readable: the point is that they see it. */
    @ParameterizedTest
    @DisplayName("What is no secret stays as it is")
    @ValueSource(strings = {
            "/api/exports", "/api/exports?format=zip", "/api/exports?format=zip&project=HX-310&documents=40",
            "/api/search?q=hello%20world&author=bob&spinner=1&pinned=true&keyword=x&tokens=3&sessions=2&secretary=kim",
            "/api/a?b", "/api/a?", "/api/a?&&", "/api/a?=", "/api/orders/2026-11-05", "/api/orders/123456-1234"})
    void whatIsNoSecretStaysAsItIs(String target) {
        assertThat(RequestFactRedaction.readableTarget(target)).isEqualTo(target);
    }

    @Test
    @DisplayName("No target stays none")
    void noTargetStaysNone() {
        assertThat(RequestFactRedaction.readableTarget(null)).isNull();
        assertThat(RequestFactRedaction.readableTarget("")).isEmpty();
    }

    @Test
    @DisplayName("Configuring a shared cluster secret yields identical query references across nodes")
    void configuredClusterSecretAlignsQueryReferences() throws Exception {
        try {
            RequestFactRedaction.configureQueryReferenceKeyFromSecret("cluster-secret-A");
            String refA1 = RequestFactRedaction.queryReference("apprId=GW-R000863");
            RequestFactRedaction.resetQueryReferenceKeyForTest();
            RequestFactRedaction.configureQueryReferenceKeyFromSecret("cluster-secret-A");
            String refA2 = RequestFactRedaction.queryReference("apprId=GW-R000863");
            assertThat(refA1).startsWith("qry-").hasSize(28).isEqualTo(refA2);

            RequestFactRedaction.configureQueryReferenceKeyFromSecret("cluster-secret-B");
            String refB = RequestFactRedaction.queryReference("apprId=GW-R000863");
            assertThat(refB).isNotEqualTo(refA1);

            byte[] plainDigest = MessageDigest.getInstance("SHA-256")
                    .digest("apprId=GW-R000863".getBytes(StandardCharsets.UTF_8));
            assertThat(refA1).isNotEqualTo("qry-" + HexFormat.of().formatHex(plainDigest, 0, 12));
        } finally {
            RequestFactRedaction.resetQueryReferenceKeyForTest();
        }
    }
}
