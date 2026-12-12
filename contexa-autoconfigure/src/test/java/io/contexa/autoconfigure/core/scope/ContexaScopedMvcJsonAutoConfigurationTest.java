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
package io.contexa.autoconfigure.core.scope;

import com.example.host.SnakeCaseHostFixtureController;
import io.contexa.autoconfigure.capability.CapabilityDiagnosticsEndpoint;
import io.contexa.contexacommon.autoconfigure.capability.CapabilityCheckResult;
import io.contexa.contexacommon.autoconfigure.capability.CapabilityStatus;
import io.contexa.contexacommon.autoconfigure.capability.ContexaCapability;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JsonMapperBuilderCustomizer;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.PropertyNamingStrategies;

import java.time.LocalDateTime;
import java.util.List;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DisplayName("ContexaScopedMvcJsonAutoConfiguration isolates Contexa MVC JSON from host JsonMapper customizations")
class ContexaScopedMvcJsonAutoConfigurationTest {

    private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(
                    JacksonAutoConfiguration.class,
                    HttpMessageConvertersAutoConfiguration.class,
                    WebMvcAutoConfiguration.class,
                    ContexaScopedMvcJsonAutoConfiguration.class))
            .withUserConfiguration(
                    HostSnakeCaseConfig.class,
                    SnakeCaseHostFixtureController.class,
                    SnakeCaseHostFixtureController.HostAdvice.class,
                    ContexaSampleApiController.class);

    @Test
    @DisplayName("Host controllers and host @RestControllerAdvice keep their global SNAKE_CASE JsonMapper untouched")
    void hostControllersKeepSnakeCaseJsonMapper() {
        contextRunner.run(context -> {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

            mockMvc.perform(post("/host/orders")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"order_code\":\"ORD-100\",\"item_count\":3}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.order_code").value("ORD-100"))
                    .andExpect(jsonPath("$.item_count").value(3))
                    .andExpect(jsonPath("$.orderCode").doesNotExist());

            mockMvc.perform(get("/host/error"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error_code").value("HOST_400"))
                    .andExpect(jsonPath("$.error_message").value("Invalid host order"))
                    .andExpect(jsonPath("$.errorCode").doesNotExist());
        });
    }

    @Test
    @DisplayName("Contexa controllers keep camelCase request/response binding and tolerate unknown fields despite host SNAKE_CASE + strict mode")
    void contexaControllersStayCamelCaseDespiteHostSnakeCaseAndStrictDeserialization() {
        contextRunner.run(context -> {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

            mockMvc.perform(post("/contexa/admin/api/test-resolve")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("{\"resolvedAction\":\"ALLOW\",\"reason\":\"QA check\",\"extraIgnoredField\":true}"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.resolvedAction").value("ALLOW"))
                    .andExpect(jsonPath("$.userId").value("carol"))
                    .andExpect(jsonPath("$.riskScore").value(0.95))
                    .andExpect(jsonPath("$.resolvedAt").value("2026-12-12T10:30:00"))
                    .andExpect(jsonPath("$.resolved_action").doesNotExist())
                    .andExpect(jsonPath("$.user_id").doesNotExist());
        });
    }

    @Test
    @DisplayName("Contexa controllers returning raw JSON Strings are not double-encoded")
    void contexaRawJsonStringResponsesAreNotDoubleEncoded() {
        contextRunner.run(context -> {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

            mockMvc.perform(get("/contexa/step-up/raw-json"))
                    .andExpect(status().isOk())
                    .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                    .andExpect(content().string("{\"challenge\":\"raw-ok\"}"));
        });
    }

    @Test
    @DisplayName("Contexa capability diagnostics payloads serialize with camelCase field names even under non-Contexa handler and host SNAKE_CASE")
    void capabilityDiagnosticsStayCamelCaseUnderHostSnakeCase() {
        contextRunner.run(context -> {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

            mockMvc.perform(get("/host/actuator-like-capabilities"))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.mode").value("WARN"))
                    .andExpect(jsonPath("$.capabilities[0].presentBeans[0]").value("beanA"))
                    .andExpect(jsonPath("$.capabilities[0].missingBeans").isArray())
                    .andExpect(jsonPath("$.capabilities[0].present_beans").doesNotExist());
        });
    }

    @Test
    @DisplayName("Contexa ProblemDetail responses serialize custom properties at the top level (RFC 9457) via ProblemDetailJacksonMixin")
    void contexaProblemDetailSerializesTopLevelProperties() {
        contextRunner.run(context -> {
            MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(context).build();

            mockMvc.perform(get("/contexa/admin/api/test-problem"))
                    .andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.status").value(400))
                    .andExpect(jsonPath("$.detail").value("Invalid evaluation payload"))
                    .andExpect(jsonPath("$.code").value("INVALID_EVALUATION"))
                    .andExpect(jsonPath("$.properties").doesNotExist());
        });
    }

    @Configuration(proxyBeanMethods = false)
    static class HostSnakeCaseConfig {

        @Bean
        JsonMapperBuilderCustomizer hostStrictSnakeCaseCustomizer() {
            return builder -> builder
                    .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
                    .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        }
    }

    @RestController
    static class ContexaSampleApiController {

        record ResolveReq(String resolvedAction, String reason) {
        }

        record ResolveResp(String userId, String resolvedAction, double riskScore, LocalDateTime resolvedAt) {
        }

        @PostMapping("/contexa/admin/api/test-resolve")
        ResponseEntity<ResolveResp> resolve(@RequestBody ResolveReq req) {
            return ResponseEntity.ok(new ResolveResp(
                    "carol",
                    req.resolvedAction(),
                    0.95,
                    LocalDateTime.of(2026, 12, 12, 10, 30, 0)));
        }

        @GetMapping(value = "/contexa/step-up/raw-json", produces = MediaType.APPLICATION_JSON_VALUE)
        ResponseEntity<String> rawJson() {
            return ResponseEntity.ok().contentType(MediaType.APPLICATION_JSON).body("{\"challenge\":\"raw-ok\"}");
        }

        @GetMapping("/contexa/admin/api/test-problem")
        ResponseEntity<ProblemDetail> problem() {
            ProblemDetail detail = ProblemDetail.forStatusAndDetail(HttpStatus.BAD_REQUEST, "Invalid evaluation payload");
            detail.setProperty("code", "INVALID_EVALUATION");
            return ResponseEntity.badRequest().body(detail);
        }

        @GetMapping("/contexa/test-capabilities")
        CapabilityDiagnosticsEndpoint.CapabilityDiagnostics capabilities() {
            CapabilityCheckResult item = new CapabilityCheckResult(
                    ContexaCapability.AUTONOMOUS_DECISION,
                    CapabilityStatus.ACTIVE,
                    true,
                    "active",
                    List.of("beanA"),
                    List.of(),
                    List.of());
            return new CapabilityDiagnosticsEndpoint.CapabilityDiagnostics("WARN", List.of(item));
        }
    }
}
