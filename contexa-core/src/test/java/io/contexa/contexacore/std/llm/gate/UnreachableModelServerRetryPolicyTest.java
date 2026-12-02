package io.contexa.contexacore.std.llm.gate;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.retry.RetryException;
import org.springframework.core.retry.RetryPolicy;
import org.springframework.core.retry.RetryTemplate;
import org.springframework.web.client.ResourceAccessException;

import java.net.ConnectException;
import java.net.SocketException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * On Spring Framework 7's retry: a model call of Contexa whose server cannot be reached
 * is tried once by the model client's retry; the application's own calls, and a failure after the server was reached,
 * keep the retry the template was configured with.
 */
class UnreachableModelServerRetryPolicyTest {

    private final RetryTemplate retry = new RetryTemplate(UnreachableModelServerRetryPolicy.wrap(RetryPolicy.builder()
            .maxRetries(3)
            .delay(Duration.ofMillis(1))
            .includes(ResourceAccessException.class)
            .build()));

    @Test
    @DisplayName("A Contexa call to an unreachable server is tried once")
    void aContexaCallToAnUnreachableServerIsTriedOnce() {
        AtomicInteger attempts = new AtomicInteger();

        assertThatThrownBy(() -> ModelCallScope.call(() -> retry.execute(() -> {
            attempts.incrementAndGet();
            throw new ResourceAccessException("I/O error on POST", new ConnectException("Connection refused"));
        }))).isInstanceOf(RetryException.class).hasRootCauseInstanceOf(ConnectException.class);

        assertThat(attempts).hasValue(1);
        assertThat(ModelCallScope.active()).isFalse();
    }

    @Test
    @DisplayName("The application's own call keeps its retry")
    void theApplicationsOwnCallKeepsItsRetry() {
        AtomicInteger attempts = new AtomicInteger();

        assertThatThrownBy(() -> retry.execute(() -> {
            attempts.incrementAndGet();
            throw new ResourceAccessException("I/O error on POST", new ConnectException("Connection refused"));
        })).isInstanceOf(RetryException.class);

        assertThat(attempts).hasValue(4);
    }

    @Test
    @DisplayName("A failure after the server was reached keeps its retry")
    void aFailureAfterTheServerWasReachedKeepsItsRetry() {
        AtomicInteger attempts = new AtomicInteger();

        assertThatThrownBy(() -> ModelCallScope.call(() -> retry.execute(() -> {
            attempts.incrementAndGet();
            throw new ResourceAccessException("I/O error on POST", new SocketException("Connection reset"));
        }))).isInstanceOf(RetryException.class);

        assertThat(attempts).hasValue(4);
    }

    @Test
    @DisplayName("Wrapping keeps the back-off and time limit of the wrapped policy and does not wrap twice")
    void wrappingKeepsTheWrappedPolicysBackOffAndTimeLimit() {
        RetryPolicy configured = RetryPolicy.builder().maxRetries(2).delay(Duration.ofMillis(7))
                .timeout(Duration.ofSeconds(9)).build();

        RetryPolicy wrapped = UnreachableModelServerRetryPolicy.wrap(configured);

        assertThat(wrapped.getTimeout()).isEqualTo(configured.getTimeout());
        assertThat(wrapped.getBackOff()).isSameAs(configured.getBackOff());
        assertThat(UnreachableModelServerRetryPolicy.wrap(wrapped)).isSameAs(wrapped);
    }
}
