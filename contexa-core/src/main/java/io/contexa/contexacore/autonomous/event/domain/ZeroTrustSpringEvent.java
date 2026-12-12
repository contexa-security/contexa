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
package io.contexa.contexacore.autonomous.event.domain;

import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import tools.jackson.databind.annotation.JsonDeserialize;
import tools.jackson.databind.annotation.JsonPOJOBuilder;
import lombok.Getter;
import org.springframework.context.ApplicationEvent;

import java.io.Serial;
import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

@Getter
@JsonIgnoreProperties({"source"})
@JsonDeserialize(builder = ZeroTrustSpringEvent.Builder.class)
public class ZeroTrustSpringEvent extends ApplicationEvent {

    @Serial
    private static final long serialVersionUID = 1L;

    public static final String TYPE_AUTHENTICATION_SUCCESS = "SUCCESS";
    public static final String TYPE_AUTHENTICATION_MFA = "MFA";
    public static final String TYPE_AUTHORIZATION_METHOD = "METHOD";

    private final ZeroTrustEventCategory category;

    private final String eventType;

    private final String userId;

    private final String sessionId;

    private final String clientIp;

    private final String userAgent;

    private final String resource;

    private final Instant eventTimestamp;

    private final Map<String, Object> payload;

    @JsonIgnore
    private final transient Map<String, Object> mutablePayload;

    @JsonIgnore
    private final transient AtomicReference<Consumer<Map<String, Object>>> storedSecurityContextHydrator =
            new AtomicReference<>();

    private ZeroTrustSpringEvent(
            Object source,
            ZeroTrustEventCategory category,
            String eventType,
            String userId,
            String sessionId,
            String clientIp,
            String userAgent,
            String resource,
            Instant eventTimestamp,
            Map<String, Object> payload) {
        super(source);
        this.category = category;
        this.eventType = eventType;
        this.userId = userId;
        this.sessionId = sessionId;
        this.clientIp = clientIp;
        this.userAgent = userAgent;
        this.resource = resource;
        this.eventTimestamp = eventTimestamp != null ? eventTimestamp : Instant.now();
        this.mutablePayload = payload != null ? new HashMap<>(payload) : new HashMap<>();
        this.payload = Collections.unmodifiableMap(this.mutablePayload);
    }

    /**
     * Registers a one-shot hydrator that populates stored authentication context fields (step-up MFA, recent MFA
     * elsewhere, and recent login failures) lazily only if this event actually enters analysis.
     */
    public void attachStoredSecurityContextHydrator(Consumer<Map<String, Object>> hydrator) {
        storedSecurityContextHydrator.set(hydrator);
    }

    /** Returns the pending hydrator without running it so derived events can inherit deferred hydration. */
    @JsonIgnore
    public Consumer<Map<String, Object>> pendingStoredSecurityContextHydrator() {
        return storedSecurityContextHydrator.get();
    }

    /** Runs any deferred stored-security-context hydrator at most once before analysis reads this event's payload. */
    public void ensureStoredSecurityContext() {
        Consumer<Map<String, Object>> hydrator = storedSecurityContextHydrator.getAndSet(null);
        if (hydrator != null) {
            hydrator.accept(mutablePayload);
        }
    }

    public String getFullEventType() {
        return category.name() + "_" + eventType;
    }

    public boolean isCategory(ZeroTrustEventCategory target) {
        return category == target;
    }

    public boolean isEventType(String target) {
        return eventType != null && eventType.equals(target);
    }

    @SuppressWarnings("unchecked")
    public <T> T getPayloadValue(String key) {
        return (T) payload.get(key);
    }

    @SuppressWarnings("unchecked")
    public <T> T getPayloadValue(String key, T defaultValue) {
        Object value = payload.get(key);
        return value != null ? (T) value : defaultValue;
    }

    public static Builder builder(Object source) {
        return new Builder(source);
    }

    public static Builder builder() {
        return new Builder("kafka-deserialization");
    }

    @JsonPOJOBuilder(withPrefix = "")
    public static class Builder {
        private Object source = "kafka-deserialization";
        private ZeroTrustEventCategory category;
        private String eventType;
        private String userId;
        private String sessionId;
        private String clientIp;
        private String userAgent;
        private String resource;
        private Instant eventTimestamp;
        private Map<String, Object> payload;

        public Builder() {
        }

        private Builder(Object source) {
            this.source = source;
        }

        public Builder category(ZeroTrustEventCategory category) {
            this.category = category;
            return this;
        }

        public Builder eventType(String eventType) {
            this.eventType = eventType;
            return this;
        }

        public Builder userId(String userId) {
            this.userId = userId;
            return this;
        }

        public Builder sessionId(String sessionId) {
            this.sessionId = sessionId;
            return this;
        }

        public Builder clientIp(String clientIp) {
            this.clientIp = clientIp;
            return this;
        }

        public Builder userAgent(String userAgent) {
            this.userAgent = userAgent;
            return this;
        }

        public Builder resource(String resource) {
            this.resource = resource;
            return this;
        }

        public Builder eventTimestamp(Instant eventTimestamp) {
            this.eventTimestamp = eventTimestamp;
            return this;
        }

        public Builder payload(Map<String, Object> payload) {
            this.payload = payload;
            return this;
        }

        public Builder addPayload(String key, Object value) {
            if (this.payload == null) {
                this.payload = new HashMap<>();
            }
            this.payload.put(key, value);
            return this;
        }

        public ZeroTrustSpringEvent build() {
            if (category == null) {
                throw new IllegalStateException("category is required");
            }
            if (eventType == null || eventType.isBlank()) {
                throw new IllegalStateException("eventType is required");
            }
            return new ZeroTrustSpringEvent(
                    source, category, eventType, userId, sessionId,
                    clientIp, userAgent, resource, eventTimestamp, payload
            );
        }
    }

    @Override
    public String toString() {
        return "ZeroTrustSpringEvent{" +
                "category=" + category +
                ", eventType='" + eventType + '\'' +
                ", userId='" + userId + '\'' +
                ", resource='" + resource + '\'' +
                ", eventTimestamp=" + eventTimestamp +
                '}';
    }
}


