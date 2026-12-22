package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexaidentity.security.zerotrust.stepup.ContexaPasskeyStores;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.webauthn.api.Bytes;
import org.springframework.security.web.webauthn.api.ImmutableCredentialRecord;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCose;
import org.springframework.security.web.webauthn.api.ImmutablePublicKeyCredentialUserEntity;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialType;
import org.springframework.security.web.webauthn.api.PublicKeyCredentialUserEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/** What the integration tests of the sign-in's boundaries share: databases, a browser and a passkey of the test's own. */
final class SignInBoundarySupport {

    static final ObjectMapper JSON = ContexaJsonMappers.mapper();
    private static final Pattern MAILED_CODE = Pattern.compile("(?<![0-9])[0-9]{6}(?![0-9])");

    private SignInBoundarySupport() {
    }

    /** A free port, for an application whose passkeys name their origin before it starts. */
    static int freePort() throws Exception {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    static String databaseUrl(String name) {
        String url = System.getenv("CONTEXA_TEST_DB_URL");
        int query = url.indexOf('?');
        String path = query < 0 ? url : url.substring(0, query);
        return path.substring(0, path.lastIndexOf('/') + 1) + name + (query < 0 ? "" : url.substring(query));
    }

    static void administer(String sql) throws Exception {
        try (Connection connection = DriverManager.getConnection(databaseUrl("postgres"),
                System.getenv("CONTEXA_TEST_DB_USERNAME"), System.getenv("CONTEXA_TEST_DB_PASSWORD"));
             Statement statement = connection.createStatement()) {
            statement.execute(sql);
        }
    }

    static String mailedCode(FakeSmtpServer mail) {
        List<String> messages = mail.messages();
        Matcher code = MAILED_CODE.matcher(FakeSmtpServer.body(messages.get(messages.size() - 1)));
        if (!code.find()) {
            throw new IllegalStateException("No code in the last mail");
        }
        return code.group();
    }

    /** Keeps the passkey for the account in Contexa's passkey stores, as its registration would. */
    static void register(ConfigurableApplicationContext application, String username, SoftPasskey passkey) {
        ContexaPasskeyStores stores = application.getBean(ContexaPasskeyStores.class);
        PublicKeyCredentialUserEntity entity = stores.userEntities().findByUsername(username);
        if (entity == null) {
            entity = ImmutablePublicKeyCredentialUserEntity.builder().name(username).id(Bytes.random())
                    .displayName(username).build();
            stores.userEntities().save(entity);
        }
        passkey.userHandle = entity.getId().getBytes();
        stores.userCredentials().save(ImmutableCredentialRecord.builder()
                .credentialType(PublicKeyCredentialType.PUBLIC_KEY)
                .credentialId(new Bytes(passkey.credentialId))
                .userEntityUserId(entity.getId())
                .publicKey(new ImmutablePublicKeyCose(passkey.cose()))
                .attestationObject(new Bytes(passkey.attestationObject("localhost")))
                .attestationClientDataJSON(new Bytes("{}".getBytes(StandardCharsets.UTF_8)))
                .signatureCount(0).uvInitialized(true).label("test passkey").build());
    }

    /** The application's page on a path of its own chain. */
    @RestController
    static class Me {

        @GetMapping("/h/me")
        Map<String, Object> me(Authentication authentication) {
            return Map.of("name", authentication.getName());
        }
    }

    /** One person's browser, with its own cookies, sending what contexa-mfa-sdk.js sends. */
    static final class Browser {

        private static final List<Pattern> CSRF = List.of(
                Pattern.compile("<meta name=\"_csrf\" content=\"([^\"]+)\""),
                Pattern.compile("name=\"_csrf\"[^>]*value=\"([^\"]+)\""));

        private final HttpClient http = HttpClient.newBuilder()
                .cookieHandler(new CookieManager(null, CookiePolicy.ACCEPT_ALL))
                .followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        private final String base;
        private String csrf = "";
        private String mfaSession;
        private String step;

        Browser(String base) {
            this.base = base;
        }

        HttpResponse<String> get(String path, String accept) throws Exception {
            return http.send(HttpRequest.newBuilder(URI.create(base + path)).header("Accept", accept)
                            .timeout(Duration.ofSeconds(30)).GET().build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        }

        /** Opens a page, following the address it redirects to once, and keeps the page's CSRF token. */
        HttpResponse<String> page(String path) throws Exception {
            HttpResponse<String> page = get(path, "text/html");
            if (page.statusCode() == 302) {
                URI next = URI.create(base + "/").resolve(page.headers().firstValue("Location").orElseThrow());
                page = get(next.getRawPath(), "text/html");
            }
            for (Pattern pattern : CSRF) {
                Matcher found = pattern.matcher(page.body());
                if (found.find()) {
                    csrf = found.group(1);
                    break;
                }
            }
            return page;
        }

        HttpResponse<String> form(String path, Map<String, String> fields) throws Exception {
            Map<String, String> all = new LinkedHashMap<>(fields);
            all.put("_csrf", csrf);
            return post(path, all.entrySet().stream()
                    .map(field -> URLEncoder.encode(field.getKey(), StandardCharsets.UTF_8) + "="
                            + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
                    .collect(Collectors.joining("&")), "application/x-www-form-urlencoded");
        }

        HttpResponse<String> json(String path, Object body) throws Exception {
            return post(path, body instanceof String text ? text : JSON.writeValueAsString(body), "application/json");
        }

        private HttpResponse<String> post(String path, String body, String contentType) throws Exception {
            HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(base + path))
                    .header("Accept", "application/json")
                    .header("Content-Type", contentType)
                    .header("X-Device-Id", "sign-in-boundary-device")
                    .header("X-CSRF-TOKEN", csrf)
                    .timeout(Duration.ofSeconds(60))
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
            if (step != null) {
                request.header("X-MFA-Step-Id", step);
            }
            if (mfaSession != null) {
                request.header("X-MFA-Session-Id", mfaSession);
            }
            HttpResponse<String> answer = http.send(request.build(),
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            note(answer);
            return answer;
        }

        private void note(HttpResponse<String> answer) {
            try {
                JsonNode body = JSON.readTree(answer.body());
                if (body.hasNonNull("mfaSessionId")) {
                    mfaSession = body.get("mfaSessionId").asText();
                }
                if (body.hasNonNull("nextStepId")) {
                    step = body.get("nextStepId").asText();
                }
            } catch (Exception notJson) {
                // a page, not an answer to read
            }
        }
    }

    /** A passkey held by the test: a real ES256 key, so that Spring Security's own verification runs. */
    static final class SoftPasskey {

        private final byte[] credentialId = new byte[32];
        private final KeyPair pair;
        private byte[] userHandle;

        SoftPasskey() throws Exception {
            new SecureRandom().nextBytes(credentialId);
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec("secp256r1"));
            pair = generator.generateKeyPair();
        }

        /** What the browser sends to sign the challenge of an assertion. */
        String assertion(String challenge, String origin) throws Exception {
            byte[] client = ("{\"type\":\"webauthn.get\",\"challenge\":\"" + challenge + "\",\"origin\":\"" + origin
                    + "\",\"crossOrigin\":false}").getBytes(StandardCharsets.UTF_8);
            byte[] data = authenticatorData("localhost", 0x05, 1).toByteArray();
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(pair.getPrivate());
            signature.update(data);
            signature.update(sha256(client));
            Map<String, Object> response = new LinkedHashMap<>();
            response.put("authenticatorData", base64(data));
            response.put("clientDataJSON", base64(client));
            response.put("signature", base64(signature.sign()));
            response.put("userHandle", base64(userHandle));
            Map<String, Object> credential = new LinkedHashMap<>();
            credential.put("id", base64(credentialId));
            credential.put("rawId", base64(credentialId));
            credential.put("response", response);
            credential.put("type", "public-key");
            credential.put("clientExtensionResults", Map.of());
            credential.put("authenticatorAttachment", "platform");
            return JSON.writeValueAsString(credential);
        }

        private byte[] cose() {
            ECPublicKey key = (ECPublicKey) pair.getPublic();
            Map<Object, Object> map = new LinkedHashMap<>();
            map.put(1, 2);
            map.put(3, -7);
            map.put(-1, 1);
            map.put(-2, coordinate(key.getW().getAffineX()));
            map.put(-3, coordinate(key.getW().getAffineY()));
            return cbor(map);
        }

        private byte[] attestationObject(String rpId) {
            ByteArrayOutputStream data = authenticatorData(rpId, 0x45, 0);
            data.writeBytes(new byte[16]);
            data.write(0);
            data.write(credentialId.length);
            data.writeBytes(credentialId);
            data.writeBytes(cose());
            Map<Object, Object> object = new LinkedHashMap<>();
            object.put("fmt", "none");
            object.put("attStmt", new LinkedHashMap<>());
            object.put("authData", data.toByteArray());
            return cbor(object);
        }

        private static ByteArrayOutputStream authenticatorData(String rpId, int flags, int counter) {
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            data.writeBytes(sha256(rpId.getBytes(StandardCharsets.UTF_8)));
            data.write(flags);
            data.writeBytes(new byte[]{0, 0, 0, (byte) counter});
            return data;
        }

        private static byte[] sha256(byte[] value) {
            try {
                return MessageDigest.getInstance("SHA-256").digest(value);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        }

        private static byte[] coordinate(BigInteger value) {
            byte[] raw = value.toByteArray();
            byte[] out = new byte[32];
            int length = Math.min(raw.length, 32);
            System.arraycopy(raw, raw.length - length, out, 32 - length, length);
            return out;
        }

        private static String base64(byte[] value) {
            return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
        }

        private static byte[] cbor(Object value) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            write(out, value);
            return out.toByteArray();
        }

        private static void write(ByteArrayOutputStream out, Object value) {
            if (value instanceof Integer number) {
                head(out, number >= 0 ? 0 : 1, number >= 0 ? number : -1 - number);
            } else if (value instanceof byte[] bytes) {
                head(out, 2, bytes.length);
                out.writeBytes(bytes);
            } else if (value instanceof String text) {
                byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
                head(out, 3, bytes.length);
                out.writeBytes(bytes);
            } else if (value instanceof Map<?, ?> map) {
                head(out, 5, map.size());
                map.forEach((key, item) -> {
                    write(out, key);
                    write(out, item);
                });
            }
        }

        private static void head(ByteArrayOutputStream out, int major, int length) {
            if (length < 24) {
                out.write(major << 5 | length);
            } else if (length < 256) {
                out.write(major << 5 | 24);
                out.write(length);
            } else {
                out.write(major << 5 | 25);
                out.write(length >> 8);
                out.write(length & 0xff);
            }
        }
    }
}
