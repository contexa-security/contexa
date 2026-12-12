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
package io.contexa.contexaidentity.security.statemachine.config.kyro;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.serializers.FieldSerializer;
import io.contexa.contexaidentity.security.core.mfa.context.FactorContext;
import io.contexa.contexaidentity.security.statemachine.enums.MfaEvent;
import io.contexa.contexaidentity.security.statemachine.enums.MfaState;
import org.springframework.security.core.Authentication;
import org.springframework.statemachine.kryo.KryoStateMachineSerialisationService;

import java.util.Map;

/**
 * What a distributed deployment keeps of an MFA flow. The fields of the flow are Contexa's own and are stored by value.
 * Its two open fields hold what belongs to the application, and neither decides whether a flow can be restored:
 * of the sign-in only the facts the flow reads are kept ({@link MinimalAuthenticationSerializer}), and each attribute is
 * kept on its own ({@link FactorContextAttributesSerializer}). A user who cannot restore the flow cannot answer a
 * CHALLENGE, so no object of the application may be able to stop it.
 * <p>
 * Stored bytes are read only as the classes of an allowlist: both Kryo instances of a flow require registration
 * and write a number for each class instead of its name ({@link MfaKryoRegistrations}). The flow holds Contexa's own
 * classes. An attribute holds a JDK value, a JDK collection of such values, or one of the enums {@code AuthType},
 * {@code MfaEvent} and {@code ZeroTrustAction}; any other value, an object of the application included, is left out of
 * the stored flow on the node that writes it, with an error in the log, and the flow stays. Bytes that name a class
 * outside the allowlist make no object: an attribute is left out, and a flow is not restored.
 */
public class MfaKryoStateMachineSerialisationService extends KryoStateMachineSerialisationService<MfaState, MfaEvent> {

    /**
     * Called by Spring Statemachine for each new Kryo of its pool, after it registered its own types and required
     * registration. The requirement is set again here so that it holds whatever the library does before.
     */
    @Override
    protected void configureKryoInstance(Kryo kryo) {
        MfaKryoRegistrations.ensureSpringStatemachineDefaults(kryo);
        kryo.setRegistrationRequired(true);
        kryo.addDefaultSerializer(Authentication.class, new MinimalAuthenticationSerializer());
        MfaKryoRegistrations.applyValueTypes(kryo);
        Kryo attributeValues = MfaKryoRegistrations.attributeValues(kryo.getClassLoader());
        MfaKryoRegistrations.registerFlow(kryo, factorContextSerializer(kryo, attributeValues));
    }

    /**
     * The value class of the sign-in is fixed, so the class of the application's authentication is not written either:
     * a reader that cannot load it would fail before any serializer is asked.
     */
    static FieldSerializer<FactorContext> factorContextSerializer(Kryo kryo, Kryo attributeValues) {
        FieldSerializer<FactorContext> serializer = new FieldSerializer<>(kryo, FactorContext.class);
        MfaKryoCompat.setFieldValueClass(
                serializer.getField("primaryAuthentication"),
                Authentication.class,
                new MinimalAuthenticationSerializer());
        MfaKryoCompat.setFieldValueClass(
                serializer.getField("attributes"),
                Map.class,
                new FactorContextAttributesSerializer(attributeValues));
        return serializer;
    }
}
