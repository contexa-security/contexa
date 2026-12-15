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
package io.contexa.contexacore.util;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.ConnectException;

import io.contexa.contexacore.utils.InfrastructureErrorDiagnostics;
import org.junit.jupiter.api.Test;
import org.springframework.ai.retry.NonTransientAiException;
import org.springframework.web.client.ResourceAccessException;

class InfrastructureErrorDiagnosticsTest {

    @Test
    void detectsConnectivityAndMissingModelFailuresAsPredictable() {
        ResourceAccessException refused = new ResourceAccessException(
                "I/O error on POST request for \"http://127.0.0.1:19999/api/chat\": Connection refused",
                new ConnectException("Connection refused"));
        NonTransientAiException missingModel = new NonTransientAiException(
                "HTTP 404 - {\"error\":\"model 'nonexistent-model-xyz:99b' not found\"}");
        IllegalStateException unexpectedBug = new IllegalStateException("Unexpected null pipeline step");

        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(refused)).isTrue();
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(missingModel)).isTrue();
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(unexpectedBug)).isFalse();

        assertThat(InfrastructureErrorDiagnostics.summarize(refused))
                .contains("Connection refused")
                .contains("verify the LLM/embedding server is running")
                .doesNotContain("\n");
        assertThat(InfrastructureErrorDiagnostics.summarize(missingModel))
                .contains("HTTP 404")
                .contains("verify the configured model name exists")
                .doesNotContain("\n");
    }

    @Test
    void masksSensitiveTokensInDiagnosticSummary() {
        NonTransientAiException authFail = new NonTransientAiException(
                "HTTP 401 - invalid x-api-key: Bearer sk-secret-1234567890abcdef");

        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(authFail)).isTrue();
        assertThat(InfrastructureErrorDiagnostics.summarize(authFail))
                .contains("HTTP 401")
                .contains("verify the provider API key")
                .doesNotContain("sk-secret-1234567890abcdef");
    }

    @Test
    void doesNotSuppressGenericBadRequestBugAndDetectsSingleQuotedDeprecatedModel() {
        RuntimeException genericBadRequest = new BadRequestException("Malformed request payload bug");
        NonTransientAiException springAi400Bug = new NonTransientAiException(
                "400 - {\"error\":{\"message\":\"Unsupported parameter: 'verbosity'\"}}");
        NonTransientAiException springAi404Missing = new NonTransientAiException(
                "404 - {\"error\":\"model 'missing:1b' not found\"}");
        RuntimeException deprecatedSingleQuoted = new RuntimeException("The model 'o4-mini' has been deprecated");
        RuntimeException deprecatedBacktick = new RuntimeException("The model `o4-mini` has been deprecated");

        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(genericBadRequest)).isFalse();
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(springAi400Bug)).isFalse();
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(springAi404Missing)).isTrue();
        assertThat(InfrastructureErrorDiagnostics.summarize(springAi404Missing))
                .contains("verify the configured model name exists");
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(deprecatedSingleQuoted)).isTrue();
        assertThat(InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(deprecatedBacktick)).isTrue();
    }

    private static final class BadRequestException extends RuntimeException {
        BadRequestException(String message) {
            super(message);
        }
    }
}
