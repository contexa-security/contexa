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
package io.contexa.autoconfigure.core.infra;

import io.contexa.contexacommon.store.ApplicationNamespace;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.EnvironmentPostProcessor;
import org.springframework.core.Ordered;
import org.springframework.core.env.ConfigurableEnvironment;

/**
 * Binds Contexa's namespace for Redis keys, Kafka topics and the Kafka consumer group before any bean exists, so that
 * no key is made without it. {@code contexa.namespace} takes precedence when set so multiple microservices with
 * distinct {@code spring.application.name} values can share one Contexa security plane; when blank or unset it falls
 * back to {@code spring.application.name}. Also binds {@code contexa.security.query-reference-key} when explicitly
 * configured so multi-node query redaction HMAC keys align before any request is processed.
 */
public class ApplicationNamespacePostProcessor implements EnvironmentPostProcessor, Ordered {

    static final String NAMESPACE_PROPERTY = "contexa.namespace";
    static final String APPLICATION_NAME_PROPERTY = "spring.application.name";
    static final String QUERY_REFERENCE_KEY_PROPERTY = "contexa.security.query-reference-key";

    @Override
    public void postProcessEnvironment(ConfigurableEnvironment environment, SpringApplication application) {
        String namespace = environment.getProperty(NAMESPACE_PROPERTY);
        if (namespace == null || namespace.isBlank()) {
            namespace = environment.getProperty(APPLICATION_NAME_PROPERTY);
        }
        ApplicationNamespace.configure(namespace);
        String queryReferenceSecret = environment.getProperty(QUERY_REFERENCE_KEY_PROPERTY);
        if (queryReferenceSecret != null && !queryReferenceSecret.isBlank()) {
            RequestFactRedaction.configureQueryReferenceKeyFromSecret(queryReferenceSecret);
        }
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE;
    }
}
