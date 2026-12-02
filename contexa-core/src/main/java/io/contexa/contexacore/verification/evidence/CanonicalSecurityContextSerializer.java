package io.contexa.contexacore.verification.evidence;

import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import lombok.extern.slf4j.Slf4j;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.ObjectMapper;

import java.util.Objects;

/**
 * Serializes and deserializes CanonicalSecurityContext to/from JSON
 * for sealed evidence package persistence and replay.
 *
 * <p>The JSON is hashed into the seal, so it keeps the bytes Jackson 2 wrote: the given mapper (Contexa's, which
 * starts from the Jackson 2 defaults) is rebuilt with what {@code findAndRegisterModules()} added on Contexa's class
 * path. Of the jdk8, jsr310 and parameter-names modules it found, Jackson 3 has the first two built in and the third
 * is parameter-name detection.</p>
 */
@Slf4j
public class CanonicalSecurityContextSerializer {

    private final ObjectMapper objectMapper;

    public CanonicalSecurityContextSerializer(ObjectMapper objectMapper) {
        this.objectMapper = Objects.requireNonNull(objectMapper, "objectMapper")
                .rebuild()
                .enable(MapperFeature.DETECT_PARAMETER_NAMES)
                .build();
    }

    public String serialize(CanonicalSecurityContext context) {
        if (context == null) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(context);
        } catch (JacksonException e) {
            log.error("[SealedEvidence] Failed to serialize CanonicalSecurityContext", e);
            return null;
        }
    }

    public CanonicalSecurityContext deserialize(String json) {
        if (json == null || json.isBlank()) {
            return null;
        }
        try {
            return objectMapper.readValue(json, CanonicalSecurityContext.class);
        } catch (JacksonException e) {
            log.error("[SealedEvidence] Failed to deserialize CanonicalSecurityContext", e);
            return null;
        }
    }
}