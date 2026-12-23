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
package io.contexa.contexaiam.aiam.web;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import io.contexa.contexaiam.aiam.interpretation.PolicyTargetChoice;

import java.util.Map;

/**
 * A policy request in words, with what is already known about it.
 *
 * @param reading what the model copied, sent back with the answers; null to have the request read
 * @param answers the answers given so far, by the key of the question
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record PolicyInterpretCommand(String requirement, PolicyTargetChoice target, PolicyReading reading, Map<String, String> answers) {
}
