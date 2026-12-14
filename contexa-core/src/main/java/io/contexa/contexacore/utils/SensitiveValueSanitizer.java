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
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.contexa.contexacore.utils;

import java.lang.reflect.Array;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public final class SensitiveValueSanitizer {

    private static final Pattern OPENAI_KEY = Pattern.compile("sk-[A-Za-z0-9_*\\-]{8,}");
    private static final Pattern JWT_TOKEN = Pattern.compile("eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*");
    private static final Pattern AWS_ACCESS_KEY = Pattern.compile("AKIA[0-9A-Z]{16}");
    private static final Pattern GITHUB_TOKEN = Pattern.compile("gh[pousr]_[A-Za-z0-9]{20,}");
    private static final Pattern SLACK_TOKEN = Pattern.compile("xox[baprs]-[A-Za-z0-9-]{10,}");
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)");
    private static final Pattern BEARER_TOKEN = Pattern.compile("(?i)(authorization\\s*[:=]\\s*bearer\\s+)([^\\s,'\"}]+)");
    private static final Pattern STANDALONE_BEARER = Pattern.compile("(?i)(\\bbearer\\s+)([A-Za-z0-9._~+/=-]{8,})");
    private static final Pattern COOKIE_SESSION = Pattern.compile("(?i)((?:jsessionid|mfa_sid|sessionid)\\s*[:=]\\s*)([^\\s;,\"'}]+)");
    private static final Pattern API_KEY_ASSIGNMENT = Pattern.compile(
            "(?i)((?:api[_ -]?key|secret[_ -]?key|access[_ -]?token|bearer[_ -]?token|password|passwd|pwd)\\s*[:=]\\s*)([^\\s,'\"}]+)");
    private static final Pattern KOREAN_RRN = Pattern.compile("(?<!\\d)\\d{6}-[1-8]\\d{6}(?!\\d)");
    private static final Pattern US_SSN = Pattern.compile("(?<!\\d)(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}(?!\\d)");

    private SensitiveValueSanitizer() {
    }

    public static String sanitizeText(String value) {
        if (value == null || value.isBlank()) {
            return value;
        }
        String sanitized = OPENAI_KEY.matcher(value).replaceAll("[REDACTED_OPENAI_API_KEY]");
        sanitized = PEM_PRIVATE_KEY.matcher(sanitized).replaceAll("[REDACTED_PRIVATE_KEY]");
        sanitized = JWT_TOKEN.matcher(sanitized).replaceAll("[REDACTED_JWT]");
        sanitized = AWS_ACCESS_KEY.matcher(sanitized).replaceAll("[REDACTED_AWS_KEY]");
        sanitized = GITHUB_TOKEN.matcher(sanitized).replaceAll("[REDACTED_TOKEN]");
        sanitized = SLACK_TOKEN.matcher(sanitized).replaceAll("[REDACTED_TOKEN]");
        sanitized = BEARER_TOKEN.matcher(sanitized).replaceAll("$1[REDACTED_TOKEN]");
        sanitized = STANDALONE_BEARER.matcher(sanitized).replaceAll("$1[REDACTED_TOKEN]");
        sanitized = COOKIE_SESSION.matcher(sanitized).replaceAll("$1[REDACTED_SESSION]");
        sanitized = API_KEY_ASSIGNMENT.matcher(sanitized).replaceAll("$1[REDACTED_SECRET]");
        sanitized = KOREAN_RRN.matcher(sanitized).replaceAll("[REDACTED_PII]");
        sanitized = US_SSN.matcher(sanitized).replaceAll("[REDACTED_PII]");
        return sanitized;
    }

    public static Object sanitizeObject(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof String text) {
            return sanitizeText(text);
        }
        if (value instanceof Map<?, ?> map) {
            Map<String, Object> sanitized = new LinkedHashMap<>();
            map.forEach((key, mapValue) -> {
                if (key != null) {
                    String stringKey = String.valueOf(key);
                    sanitized.put(stringKey, sanitizeValueForKey(stringKey, mapValue));
                }
            });
            return sanitized;
        }
        if (value instanceof Iterable<?> iterable) {
            List<Object> sanitized = new ArrayList<>();
            for (Object item : iterable) {
                sanitized.add(sanitizeObject(item));
            }
            return sanitized;
        }
        if (value.getClass().isArray()) {
            int length = Array.getLength(value);
            List<Object> sanitized = new ArrayList<>(length);
            for (int index = 0; index < length; index++) {
                sanitized.add(sanitizeObject(Array.get(value, index)));
            }
            return sanitized;
        }
        return value;
    }

    public static Object sanitizeValueForKey(String key, Object value) {
        if (value == null) {
            return null;
        }
        String normalizedKey = key == null ? "" : key.toLowerCase(Locale.ROOT);
        if (normalizedKey.contains("apikey")
                || normalizedKey.contains("api_key")
                || normalizedKey.contains("secret")
                || normalizedKey.contains("authorization")
                || normalizedKey.equals("token")
                || normalizedKey.endsWith("token")
                || normalizedKey.contains("bearer")
                || normalizedKey.contains("password")
                || normalizedKey.contains("passwd")
                || normalizedKey.equals("pwd")
                || normalizedKey.contains("cookie")
                || normalizedKey.contains("sessionid")
                || normalizedKey.equals("otp")
                || normalizedKey.equals("pin")
                || normalizedKey.contains("credential")
                || normalizedKey.equals("ssn")
                || normalizedKey.equals("cvv")
                || normalizedKey.equals("cvc")) {
            return "[REDACTED]";
        }
        return sanitizeObject(value);
    }
}
