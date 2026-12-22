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
package io.contexa.contexaiam.security.xacml.pep;

import io.contexa.contexaiam.security.xacml.pep.UrlPolicyTargetMatcher.Violation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** What keeps a URL target from being enforced is found before it is saved. */
class UrlPolicyTargetMatcherViolationTest {

    @Test
    @DisplayName("an address without a leading slash, one that is no pattern and an unknown method are each named")
    void eachViolationIsNamed() {
        assertThat(UrlPolicyTargetMatcher.findViolation("URL", "api/users", "GET")).contains(Violation.NO_LEADING_SLASH);
        assertThat(UrlPolicyTargetMatcher.findViolation("URL", null, "GET")).contains(Violation.NO_LEADING_SLASH);
        assertThat(UrlPolicyTargetMatcher.findViolation("URL", "/api/{id", "GET")).contains(Violation.UNREADABLE_PATTERN);
        assertThat(UrlPolicyTargetMatcher.findViolation("URL", "/api/**/x/**/{*rest}/y", "GET"))
                .contains(Violation.UNREADABLE_PATTERN);
        assertThat(UrlPolicyTargetMatcher.findViolation("URL", "/api/users", "FETCH")).contains(Violation.UNKNOWN_METHOD);
    }

    @Test
    @DisplayName("what the enforcement point compiles has no violation, and a method target is not compiled")
    void whatCompilesHasNone() {
        for (String method : new String[] {null, "ANY", "ALL", "GET", "PATCH", "DELETE"}) {
            assertThat(UrlPolicyTargetMatcher.findViolation("URL", "/api/users/{id}/**", method)).isEmpty();
        }
        assertThat(UrlPolicyTargetMatcher.findViolation("METHOD", "com.example.Service.method(Long)", null)).isEmpty();
    }
}
