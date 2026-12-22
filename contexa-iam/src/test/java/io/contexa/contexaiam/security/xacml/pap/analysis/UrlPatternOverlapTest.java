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
package io.contexa.contexaiam.security.xacml.pap.analysis;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.http.server.PathContainer;
import org.springframework.web.util.pattern.PathPatternParser;

import static org.assertj.core.api.Assertions.assertThat;

/** Two patterns overlap when a request is named by both, as the enforcement point matches it. */
class UrlPatternOverlapTest {

    @ParameterizedTest
    @CsvSource({
            "/cf/a/*, /cf/*/b",
            "/api/**, /api/v1/orders",
            "/api/**, /api/*/orders/{id}",
            "/api/**, /api",
            "/api/users/{id}, /api/users/me",
            "/api/users/{id}, /api/users/*",
            "/files/*.pdf, /files/report-*",
            "/a?c, /ab?",
            "/{*rest}, /any/thing",
            "/**, /"})
    @DisplayName("patterns with a request in common overlap, and the path given is one both name")
    void patternsWithARequestInCommon(String first, String second) {
        String common = UrlPatternOverlap.commonPath(first, second).orElseThrow();

        assertThat(matches(first, common)).as(first + " names " + common).isTrue();
        assertThat(matches(second, common)).as(second + " names " + common).isTrue();
        assertThat(UrlPatternOverlap.commonPath(second, first)).isPresent();
    }

    @ParameterizedTest
    @CsvSource({
            "/api/v1/orders/**, /api/v1/users/**",
            "/api/users/*, /api/users/1/roles",
            "/files/*.pdf, /files/*.txt",
            "/api/users, /api/users/",
            "/api/users, /api/groups",
            "/api/users/*, /api/users"})
    @DisplayName("patterns without a request in common do not overlap")
    void patternsWithoutARequestInCommon(String first, String second) {
        assertThat(UrlPatternOverlap.commonPath(first, second)).isEmpty();
        assertThat(UrlPatternOverlap.commonPath(second, first)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "/api/**, /api/v1/{id}",
            "/api/**, /api",
            "/api/**, /api/v1/**",
            "/{*rest}, /api/**",
            "/**, /api/",
            "/api/users/{id}, /api/users/me",
            "/api/users/{id}, /api/users/{userId}",
            "/api/users/*, /api/users/{id}",
            "/api/users/{id:[0-9]+}, /api/users/{userId:[0-9]+}",
            "/files/*.pdf, /files/a.pdf"})
    @DisplayName("a pattern covers another when it names every request the other does")
    void aPatternThatNamesEveryRequestOfAnother(String wide, String narrow) {
        assertThat(UrlPatternOverlap.covers(wide, narrow)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({
            "/api/v1/{id}, /api/**",
            "/api/*, /api/**",
            "/api/users/me, /api/users/{id}",
            "/api/users/{id:[0-9]{2}}, /api/users/{id:[0-9]{3}}",
            "/api/users/{id:[0-9]+}, /api/users/{id}",
            "/api/users, /api/users/",
            "/api/users/*, /api/users",
            "/files/*.pdf, /files/*"})
    @DisplayName("a pattern that leaves out some requests of another does not cover it")
    void aPatternThatLeavesSomeRequestsOut(String wide, String narrow) {
        assertThat(UrlPatternOverlap.covers(wide, narrow)).isFalse();
    }

    private static boolean matches(String pattern, String path) {
        return PathPatternParser.defaultInstance.parse(pattern).matches(PathContainer.parsePath(path));
    }
}
