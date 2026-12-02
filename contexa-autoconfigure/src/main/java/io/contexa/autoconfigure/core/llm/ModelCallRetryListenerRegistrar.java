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
package io.contexa.autoconfigure.core.llm;

import io.contexa.contexacore.std.llm.gate.UnreachableModelServerRetryPolicy;
import org.springframework.ai.retry.RetryUtils;
import org.springframework.beans.factory.config.BeanPostProcessor;
import org.springframework.core.retry.RetryTemplate;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Wraps the retry policy of the Spring Framework RetryTemplates the model clients use in
 * {@link UnreachableModelServerRetryPolicy}: each RetryTemplate bean (Spring AI's retry auto-configuration, which Boot's
 * Ollama model takes) and Spring AI's default one (models built without their own). The retry settings stay as they
 * are; the policy ends the retry only for a model call of Contexa whose server cannot be reached, so the application's
 * own model calls are not changed. The Anthropic and OpenAI models retry inside their SDKs, where Contexa's OkHttp
 * interceptor does the same ({@code ModelCallInterceptor}).
 */
final class ModelCallRetryListenerRegistrar implements BeanPostProcessor {

    private static final AtomicBoolean DEFAULT_TEMPLATE_WRAPPED = new AtomicBoolean();

    ModelCallRetryListenerRegistrar() {
        if (DEFAULT_TEMPLATE_WRAPPED.compareAndSet(false, true)) {
            wrap(RetryUtils.DEFAULT_RETRY_TEMPLATE);
        }
    }

    @Override
    public Object postProcessAfterInitialization(Object bean, String beanName) {
        if (bean instanceof RetryTemplate template) {
            wrap(template);
        }
        return bean;
    }

    private static void wrap(RetryTemplate template) {
        template.setRetryPolicy(UnreachableModelServerRetryPolicy.wrap(template.getRetryPolicy()));
    }
}
