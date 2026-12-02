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
package io.contexa.contexacore.std.llm.gate;

import java.time.Duration;
import org.springframework.core.retry.RetryPolicy;
import org.springframework.util.backoff.BackOff;

/**
 * Ends the model client's own retry (a Spring Framework RetryTemplate, which Spring AI's Ollama model and its default
 * retry template use) at once for a model call of Contexa whose server cannot be reached: the connection was refused,
 * the host is unknown or unroutable. Without it a stopped model server held a Contexa request through every back-off
 * of the retry, then Contexa's own time limit and fallback.
 * <p>
 * It wraps the retry policy the template had: any other failure is retried as that policy says, with its back-off and
 * time limit, and so is every call the application makes itself, since it acts only on the thread of a Contexa model
 * call ({@link ModelCallScope}).
 */
public final class UnreachableModelServerRetryPolicy implements RetryPolicy {

    private final RetryPolicy delegate;

    private UnreachableModelServerRetryPolicy(RetryPolicy delegate) {
        this.delegate = delegate;
    }

    /** The policy wrapped so that Contexa's calls to an unreachable server are not retried; a wrapped one as it is. */
    public static RetryPolicy wrap(RetryPolicy delegate) {
        RetryPolicy policy = delegate != null ? delegate : RetryPolicy.withDefaults();
        return policy instanceof UnreachableModelServerRetryPolicy ? policy : new UnreachableModelServerRetryPolicy(policy);
    }

    @Override
    public boolean shouldRetry(Throwable throwable) {
        if (ModelCallScope.active() && ModelServerSignals.isUnreachable(throwable)) {
            return false;
        }
        return delegate.shouldRetry(throwable);
    }

    @Override
    public Duration getTimeout() {
        return delegate.getTimeout();
    }

    @Override
    public BackOff getBackOff() {
        return delegate.getBackOff();
    }

    /** The policy it wraps. */
    public RetryPolicy delegate() {
        return delegate;
    }
}
