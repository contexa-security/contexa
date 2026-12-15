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
package io.contexa.contexacore.utils;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.util.Locale;

/**
 * Classifies predictable external infrastructure or provider-configuration failures (unreachable Ollama/LLM host,
 * missing model HTTP 404, invalid provider API key HTTP 401/403) so operators see a concise, actionable single-line
 * error diagnostic rather than hundreds of repeated stack-trace frames on every request, while keeping full traces
 * available at DEBUG level and preserving stack traces for unexpected code faults.
 */
public final class InfrastructureErrorDiagnostics {

    private static final int MAX_DEPTH = 12;

    private InfrastructureErrorDiagnostics() {
    }

    /**
     * Returns {@code true} when the throwable chain represents an expected external connectivity or provider
     * configuration failure rather than an internal bug.
     */
    public static boolean isPredictableInfrastructureFailure(Throwable throwable) {
        Throwable cursor = throwable;
        int depth = 0;
        while (cursor != null && depth++ < MAX_DEPTH) {
            if (cursor instanceof ConnectException
                    || cursor instanceof UnknownHostException
                    || cursor instanceof NoRouteToHostException
                    || cursor instanceof SocketTimeoutException) {
                return true;
            }
            String className = cursor.getClass().getName();
            if ("org.springframework.web.client.ResourceAccessException".equals(className)
                    || className.endsWith(".NotFoundException")
                    || className.endsWith(".UnauthorizedException")
                    || className.endsWith(".PermissionDeniedException")) {
                return true;
            }
            String message = cursor.getMessage();
            if (message != null && !message.isBlank()) {
                String lower = message.toLowerCase(Locale.ROOT);
                if (lower.contains("connection refused")
                        || lower.contains("failed to connect")
                        || lower.contains("unknown host")
                        || lower.contains("http 401")
                        || lower.contains("http 403")
                        || lower.contains("http 404")
                        || lower.startsWith("401 -")
                        || lower.startsWith("403 -")
                        || lower.startsWith("404 -")
                        || lower.contains("invalid x-api-key")
                        || lower.contains("incorrect api key")
                        || (lower.contains("model '") && lower.contains("not found"))
                        || ((lower.contains("the model `") || lower.contains("the model '")) && lower.contains("deprecated"))) {
                    return true;
                }
            }
            Throwable next = cursor.getCause();
            if (next == cursor) {
                break;
            }
            cursor = next;
        }
        return false;
    }

    /**
     * Produces a sanitized, single-line summary of the most specific cause for operator diagnostics.
     */
    public static String summarize(Throwable throwable) {
        if (throwable == null) {
            return "unknown error";
        }
        Throwable best = throwable;
        Throwable cursor = throwable;
        int depth = 0;
        while (cursor != null && depth++ < MAX_DEPTH) {
            String message = cursor.getMessage();
            if (message != null && !message.isBlank()) {
                String lower = message.toLowerCase(Locale.ROOT);
                if (cursor instanceof ConnectException
                        || cursor instanceof UnknownHostException
                        || cursor instanceof NoRouteToHostException
                        || cursor instanceof SocketTimeoutException) {
                    best = cursor;
                    break;
                }
                if ("org.springframework.ai.retry.NonTransientAiException".equals(cursor.getClass().getName())
                        || lower.contains("http 401")
                        || lower.contains("http 403")
                        || lower.contains("http 404")
                        || lower.startsWith("401 -")
                        || lower.startsWith("403 -")
                        || lower.startsWith("404 -")
                        || lower.contains("connection refused")
                        || lower.contains("not found")) {
                    best = cursor;
                    break;
                }
                best = cursor;
            }
            Throwable next = cursor.getCause();
            if (next == cursor) {
                break;
            }
            cursor = next;
        }
        String rawMessage = best.getMessage() != null ? best.getMessage() : best.getClass().getSimpleName();
        String singleLine = SensitiveValueSanitizer.sanitizeText(rawMessage)
                .replace('\r', ' ')
                .replace('\n', ' ')
                .trim();
        String lower = singleLine.toLowerCase(Locale.ROOT);
        String hint = "";
        if (lower.contains("connection refused") || best instanceof ConnectException) {
            hint = " [hint: verify the LLM/embedding server is running and its base-url is reachable]";
        } else if (lower.contains("not found") || lower.contains("http 404") || lower.startsWith("404 -")) {
            hint = " [hint: verify the configured model name exists or pull it before starting]";
        } else if (lower.contains("http 401") || lower.contains("http 403")
                || lower.startsWith("401 -") || lower.startsWith("403 -")
                || lower.contains("invalid x-api-key") || lower.contains("incorrect api key")) {
            hint = " [hint: verify the provider API key environment variable or credentials file]";
        }
        return best.getClass().getSimpleName() + ": " + singleLine + hint;
    }
}
