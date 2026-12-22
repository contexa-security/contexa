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

import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** Which requests a target limited to an HTTP method names, asked of enforcement and of what the console shows. */
class UrlPolicyTargetMatcherMethodTest {

    private static final List<String> METHODS =
            List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE");

    @Test
    @DisplayName("a target names its own method, one of GET names HEAD too, and enforcement and the console agree on each pair")
    void everyPairOfMethods() {
        for (String limit : METHODS) {
            for (String request : METHODS) {
                boolean named = limit.equals(request) || "GET".equals(limit) && "HEAD".equals(request);
                assertAnswers(limit, request, named);
            }
        }
    }

    @Test
    @DisplayName("a target of any method names every request")
    void anyMethodNamesEveryRequest() {
        for (String any : new String[] {null, "ANY", "ALL"}) {
            for (String request : METHODS) {
                assertAnswers(any, request, true);
            }
        }
    }

    @Test
    @DisplayName("the path variables of a HEAD request reach the condition as those of a GET request do")
    void theVariablesOfAHeadRequestAreKept() {
        for (String request : List.of("GET", "HEAD")) {
            assertThat(UrlPolicyTargetMatcher.requestMatcher(target("GET"))
                    .matcher(new MockHttpServletRequest(request, "/api/orders/42")).getVariables())
                    .as(request).containsEntry("id", "42");
        }
    }

    private static void assertAnswers(String limit, String request, boolean named) {
        String pair = limit + " asked about " + request;
        assertThat(UrlPolicyTargetMatcher.coversMethod(limit, request)).as(pair).isEqualTo(named);
        assertThat(UrlPolicyTargetMatcher.matches(target(limit), "/api/orders/42", request)).as(pair).isEqualTo(named);
        assertThat(UrlPolicyTargetMatcher.matches(target(limit), "/api/users/42", request)).as(pair).isFalse();
        assertThat(UrlPolicyTargetMatcher.requestMatcher(target(limit))
                .matches(new MockHttpServletRequest(request, "/api/orders/42"))).as(pair).isEqualTo(named);
        assertThat(UrlPolicyTargetMatcher.requestMatcher(target(limit))
                .matches(new MockHttpServletRequest(request, "/api/users/42"))).as(pair).isFalse();
    }

    private static PolicyTarget target(String httpMethod) {
        return PolicyTarget.builder().targetType("URL").targetIdentifier("/api/orders/{id}").httpMethod(httpMethod).build();
    }
}
