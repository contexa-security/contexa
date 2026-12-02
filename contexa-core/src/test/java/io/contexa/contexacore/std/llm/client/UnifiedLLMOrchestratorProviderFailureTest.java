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
package io.contexa.contexacore.std.llm.client;

import com.anthropic.core.JsonValue;
import com.anthropic.core.http.Headers;
import com.anthropic.errors.BadRequestException;
import com.anthropic.errors.InternalServerException;
import com.anthropic.errors.RateLimitException;
import com.anthropic.errors.UnauthorizedException;
import com.anthropic.errors.UnexpectedStatusCodeException;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.retry.NonTransientAiException;
import org.springframework.ai.retry.TransientAiException;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.ResourceAccessException;

import java.io.IOException;
import java.net.ConnectException;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Which provider failures are sent again. Spring AI turns an HTTP 4xx into a NonTransientAiException and a 5xx into a
 * TransientAiException; a request the provider refused (a 400 for a setting the model does not take, a 401, a 404)
 * gets the same answer when it is sent again, while a timeout, a conflict, a rate limit and an overload may pass.
 */
class UnifiedLLMOrchestratorProviderFailureTest {

    private final UnifiedLLMOrchestrator orchestrator = new UnifiedLLMOrchestrator(null, null,
            new TieredLLMProperties(), new AdvisorRegistry(), new SecurityPlaneProperties());

    @Test
    void aRequestTheProviderRefusedIsNotSentAgain() {
        NonTransientAiException refused = new NonTransientAiException(
                "HTTP 400 - {\"type\":\"error\",\"error\":{\"type\":\"invalid_request_error\","
                        + "\"message\":\"`temperature` is deprecated for this model.\"}}");

        assertThat(retryable(refused)).isFalse();
        assertThat(retryable(new RuntimeException(refused))).isFalse();
        assertThat(retryable(new NonTransientAiException("HTTP 401 - invalid x-api-key"))).isFalse();
    }

    @Test
    void aTimeoutAConflictARateLimitAndAnOverloadAreSentAgain() {
        assertThat(retryable(new NonTransientAiException("HTTP 429 - rate_limit_error"))).isTrue();
        assertThat(retryable(new NonTransientAiException("HTTP 408 - request timeout"))).isTrue();
        assertThat(retryable(new NonTransientAiException("HTTP 409 - conflict"))).isTrue();
        assertThat(retryable(new TransientAiException("HTTP 529 - {\"type\":\"overloaded_error\"}"))).isTrue();
        assertThat(retryable(new TransientAiException("HTTP 500 - internal error"))).isTrue();
        assertThat(retryable(new IOException("connection reset"))).isTrue();
    }

    /**
     * An AnthropicApi built without the Boot retry configuration's error handler (RetryUtils' default) words the
     * failure "429 - ..." instead of "HTTP 429 - ...", and the rate limit must be sent again all the same.
     */
    @Test
    void theStatusIsReadInSpringAisDefaultWordingAsWell() {
        assertThat(retryable(new NonTransientAiException("429 - {\"type\":\"rate_limit_error\"}"))).isTrue();
        assertThat(retryable(new NonTransientAiException("408 - request timeout"))).isTrue();
        assertThat(retryable(new NonTransientAiException("409 - conflict"))).isTrue();
        assertThat(retryable(new NonTransientAiException("400 - {\"type\":\"invalid_request_error\"}"))).isFalse();
        assertThat(retryable(new NonTransientAiException("401 - invalid x-api-key"))).isFalse();
        // the Boot wording without a body is still read, and a message that only starts with digits is no status
        assertThat(retryable(new NonTransientAiException("HTTP 429"))).isTrue();
        assertThat(retryable(new NonTransientAiException("429 requests were refused"))).isFalse();
    }

    /** A server that cannot be reached is not sent the call again; a failure after it was reached still is. */
    @Test
    void anUnreachableModelServerIsNotSentAgain() {
        assertThat(retryable(new ResourceAccessException("I/O error on POST", new ConnectException("Connection refused"))))
                .isFalse();
        assertThat(retryable(new RuntimeException(new UnknownHostException("ollama")))).isFalse();
        assertThat(retryable(new ResourceAccessException("I/O error on POST", new SocketException("Connection reset"))))
                .isTrue();
    }

    /**
     * Spring AI 2's Anthropic and OpenAI models raise their SDK's errors as they are, not as Spring AI's transient and
     * non-transient errors: the status is read from the SDK error and decides the same way.
     */
    @Test
    @DisplayName("The status of a provider SDK error decides whether the call is sent again")
    void theStatusOfAProviderSdkErrorDecidesWhetherTheCallIsSentAgain() {
        Headers headers = Headers.builder().build();
        JsonValue body = JsonValue.from(Map.of("type", "error"));

        assertThat(retryable(RateLimitException.builder().headers(headers).body(body).build())).isTrue();
        assertThat(retryable(UnexpectedStatusCodeException.builder().statusCode(408).headers(headers).body(body).build()))
                .isTrue();
        assertThat(retryable(UnexpectedStatusCodeException.builder().statusCode(409).headers(headers).body(body).build()))
                .isTrue();
        assertThat(retryable(InternalServerException.builder().statusCode(529).headers(headers).body(body).build()))
                .isTrue();
        assertThat(retryable(BadRequestException.builder().headers(headers).body(body).build())).isFalse();
        assertThat(retryable(new RuntimeException(BadRequestException.builder().headers(headers).body(body).build())))
                .isFalse();
        assertThat(retryable(UnauthorizedException.builder().headers(headers).body(body).build())).isFalse();
    }

    private boolean retryable(Throwable failure) {
        Boolean retryable = ReflectionTestUtils.invokeMethod(orchestrator, "isRetryableProviderFailure", failure);
        return Boolean.TRUE.equals(retryable);
    }
}
