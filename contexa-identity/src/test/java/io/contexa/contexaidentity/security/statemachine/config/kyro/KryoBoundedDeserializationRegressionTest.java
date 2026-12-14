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
import com.esotericsoftware.kryo.io.Input;
import com.esotericsoftware.kryo.io.Output;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.Authentication;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Regression test for A-12: unbounded allocation OOM DoS in Kryo custom deserializers.
 */
class KryoBoundedDeserializationRegressionTest {

    @Test
    @DisplayName("A-12: MinimalAuthenticationSerializer rejects forged huge authorityCount without allocating")
    void minimalAuthenticationRejectsUnboundedAuthorityCount() {
        Kryo kryo = new Kryo();
        Output output = new Output(64);
        output.writeBoolean(true);
        output.writeString("alice");
        output.writeInt(Integer.MAX_VALUE);

        MinimalAuthenticationSerializer serializer = new MinimalAuthenticationSerializer();
        try (Input input = new Input(output.toBytes())) {
            assertThatThrownBy(() -> serializer.read(kryo, input, Authentication.class))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("out of bounds");
        }
    }

    @Test
    @DisplayName("A-12: FactorContextAttributesSerializer rejects forged huge entry count and byte length without allocating")
    @SuppressWarnings({"unchecked", "rawtypes"})
    void factorContextAttributesRejectsUnboundedLengths() {
        Kryo kryo = new Kryo();
        FactorContextAttributesSerializer serializer = new FactorContextAttributesSerializer(new Kryo());

        // 1. Huge entry count
        Output countOut = new Output(64);
        countOut.writeInt(Integer.MAX_VALUE, true);
        try (Input input = new Input(countOut.toBytes())) {
            assertThatThrownBy(() -> serializer.read(kryo, input, (Class) Map.class))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("out of bounds");
        }

        // 2. Huge single attribute byte length
        Output bytesOut = new Output(64);
        bytesOut.writeInt(1, true);
        bytesOut.writeString("attr");
        bytesOut.writeInt(MfaKryoCompat.MAX_ATTRIBUTE_BYTES + 1, true);
        try (Input input = new Input(bytesOut.toBytes())) {
            assertThatThrownBy(() -> serializer.read(kryo, input, (Class) Map.class))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessageContaining("out of bounds");
        }
    }
}
