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
package io.contexa.contexaiam.aiam.interpretation;

import io.contexa.contexaiam.security.xacml.pdp.evaluation.PolicyExpressionValidator;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Requests with the words a small model really copied from them, and the right policy of each written down before the
 * model was asked. A policy that is not the right one must never come out without a question.
 */
@DisplayName("The policy of a request, from the words a real model copied")
class PolicyInterpreterModelReadingTest {

    /** The right policy is known, and yet the words leave something open that is asked. */
    private static final Set<String> ASKED = Set.of("c05", "c14", "e3", "y15", "z1", "z5", "z23", "w8", "v2", "v12");
    private static final JsonMapper JSON = JsonMapper.builder().build();

    record Case(String id, String ask, String target, String want, Map<String, String> answers, PolicyReading reading) {

        @Override
        public String toString() {
            return id + " " + ask;
        }
    }

    static Stream<Case> cases() throws IOException {
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(PolicyInterpreterModelReadingTest.class
                .getResourceAsStream("/policy-interpretation/readings.jsonl"), StandardCharsets.UTF_8))) {
            return reader.lines().filter(line -> !line.isBlank()).map(line -> {
                JsonNode one = JSON.readTree(line);
                return new Case(one.get("id").asString(), one.get("ask").asString(), one.get("target").asString(), one.get("want").asString(),
                        JSON.convertValue(one.get("answers"), new TypeReference<Map<String, String>>() { }), JSON.treeToValue(one.get("reading"), PolicyReading.class));
            }).toList().stream();
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("cases")
    @DisplayName("the draft is the right policy, or something is asked")
    void rightOrAsked(Case one) {
        PolicyInterpretation read = InterpretationFixture.interpreter(one.target()).interpret(one.ask(), one.reading(), one.answers());

        String said = InterpretationFixture.said(read);
        String open = read.questions() + " " + read.impossible();
        assertThat(said).as(open).isEqualTo(ASKED.contains(one.id()) ? "?" : one.want());
        if (read.draft() != null) {
            read.draft().conditions().forEach(condition -> PolicyExpressionValidator.validate(condition.expression()));
        }
    }

    @Test
    @DisplayName("every open point can be answered or says what to write instead")
    void openPointsLeadOn() throws IOException {
        List<Case> cases = cases().toList();

        for (Case one : cases) {
            PolicyInterpretation read = InterpretationFixture.interpreter(one.target()).interpret(one.ask(), one.reading(), Map.of());
            Stream.concat(read.questions().stream(), read.impossible().stream()).forEach(open -> {
                assertThat(open.text()).as(one.id()).isNotBlank();
                assertThat(open.options().isEmpty() && open.hint() == null).as(one.id() + " " + open).isFalse();
            });
        }
    }
}
