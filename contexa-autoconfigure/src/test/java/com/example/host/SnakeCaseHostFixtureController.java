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
package com.example.host;

import io.contexa.autoconfigure.capability.CapabilityDiagnosticsEndpoint;
import io.contexa.contexacommon.autoconfigure.capability.CapabilityCheckResult;
import io.contexa.contexacommon.autoconfigure.capability.CapabilityStatus;
import io.contexa.contexacommon.autoconfigure.capability.ContexaCapability;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.util.List;

/**
 * Host-package MVC controller fixture outside {@code io.contexa.*} used to prove that
 * {@code ContexaScopedMvcJsonAutoConfiguration} never interferes with host JSON conventions.
 */
@RestController
public class SnakeCaseHostFixtureController {

    public record HostOrderPayload(String orderCode, int itemCount) {
    }

    public record HostErrorBody(String errorCode, String errorMessage) {
    }

    public static class HostDomainException extends RuntimeException {
        public HostDomainException(String message) {
            super(message);
        }
    }

    @PostMapping("/host/orders")
    public HostOrderPayload echoOrder(@RequestBody HostOrderPayload payload) {
        return payload;
    }

    @GetMapping("/host/error")
    public HostOrderPayload failOrder() {
        throw new HostDomainException("Invalid host order");
    }

    /**
     * Simulates an actuator/non-Contexa handler returning a Contexa capability payload,
     * verifying the {@code isContexaCapabilityValue} branch independently of {@code isContexaHandlerRequest}.
     */
    @GetMapping("/host/actuator-like-capabilities")
    public CapabilityDiagnosticsEndpoint.CapabilityDiagnostics actuatorLikeCapabilities() {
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

    @RestControllerAdvice(assignableTypes = SnakeCaseHostFixtureController.class)
    public static class HostAdvice {

        @ExceptionHandler(HostDomainException.class)
        public ResponseEntity<HostErrorBody> handle(HostDomainException ex) {
            return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                    .body(new HostErrorBody("HOST_400", ex.getMessage()));
        }
    }
}
