package io.contexa.autoconfigure.core.llm;

import io.contexa.contexacore.std.llm.gate.ModelCallScope;
import io.contexa.contexacore.std.llm.gate.UnreachableModelServerRetryPolicy;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.retry.RetryUtils;
import org.springframework.core.retry.RetryException;
import org.springframework.core.retry.RetryPolicy;
import org.springframework.core.retry.RetryTemplate;
import org.springframework.web.client.ResourceAccessException;

import java.net.ConnectException;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * On Spring Framework 7's retry: the RetryTemplate beans the model clients take (Spring
 * AI's retry auto-configuration) and Spring AI's default one get the policy that ends the retry of a Contexa model call
 * to an unreachable server; their settings are not changed.
 */
class ModelCallRetryListenerRegistrarTest {

    @Test
    @DisplayName("A RetryTemplate bean stops a Contexa call to an unreachable server at once")
    void aRetryTemplateBeanStopsAContexaCallToAnUnreachableServerAtOnce() {
        RetryPolicy configured = RetryPolicy.builder().maxRetries(4).delay(Duration.ofMillis(1))
                .includes(ResourceAccessException.class).build();
        RetryTemplate template = new RetryTemplate(configured);
        Object processed = new ModelCallRetryListenerRegistrar().postProcessAfterInitialization(template, "retryTemplate");
        AtomicInteger attempts = new AtomicInteger();

        assertThat(processed).isSameAs(template);
        assertThat(template.getRetryPolicy()).isInstanceOf(UnreachableModelServerRetryPolicy.class);
        assertThat(((UnreachableModelServerRetryPolicy) template.getRetryPolicy()).delegate()).isSameAs(configured);
        assertThatThrownBy(() -> ModelCallScope.call(() -> template.execute(() -> {
            attempts.incrementAndGet();
            throw new ResourceAccessException("I/O error on POST", new ConnectException("Connection refused"));
        }))).isInstanceOf(RetryException.class);
        assertThat(attempts).hasValue(1);
    }

    @Test
    @DisplayName("Spring AI's default retry template gets the policy once")
    void springAisDefaultRetryTemplateGetsThePolicyOnce() {
        new ModelCallRetryListenerRegistrar();
        new ModelCallRetryListenerRegistrar();

        RetryPolicy policy = RetryUtils.DEFAULT_RETRY_TEMPLATE.getRetryPolicy();

        assertThat(policy).isInstanceOf(UnreachableModelServerRetryPolicy.class);
        assertThat(((UnreachableModelServerRetryPolicy) policy).delegate())
                .isNotInstanceOf(UnreachableModelServerRetryPolicy.class);
    }

    @Test
    @DisplayName("Any other bean is left as it is")
    void anyOtherBeanIsLeftAsItIs() {
        Object bean = new Object();

        assertThat(new ModelCallRetryListenerRegistrar().postProcessAfterInitialization(bean, "other")).isSameAs(bean);
    }
}
