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

import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexaiam.aiam.web.dto.ZeroTrustDtos.ZeroTrustSseStatusResponse;
import io.contexa.contexaiam.aiam.event.ZeroTrustSsePublisher;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.security.Principal;

/**
 * SSE subscription endpoint for Zero Trust analysis notifications.
 */
@Slf4j
@RestController
@RequestMapping("/contexa/admin/api/aiam/sse/zero-trust")
@RequiredArgsConstructor
public class ZeroTrustSseController {

    private final ZeroTrustSsePublisher ssePublisher;

    @GetMapping(value = "/subscribe", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public SseEmitter subscribe(Principal principal, HttpServletRequest request) {
        String userId = subscriber(principal, request);
        return ssePublisher.addEmitter(userId);
    }

    /**
     * A client that left the page (tab closed, navigated away) breaks its stream, and the next write to it fails. The
     * container hands that failure back to this endpoint on the async dispatch. It is the normal end of a subscription,
     * not a server error: the publisher has already dropped the emitter, and nothing more is written.
     */
    @ExceptionHandler(IOException.class)
    public void clientDisconnected(IOException exception) {
        log.debug("[ZeroTrustSse] Subscriber stream closed by the client: {}", exception.getMessage());
    }

    @GetMapping("/status")
    public ResponseEntity<ZeroTrustSseStatusResponse> status(Principal principal, HttpServletRequest request) {
        String userId = subscriber(principal, request);
        return ResponseEntity.ok(new ZeroTrustSseStatusResponse(
                userId,
                ssePublisher.getSubscriberCount(userId)));
    }

    /**
     * The user a stream is for, by the rule Contexa names the user of a request with: the decisions are sent under that
     * user ({@code ContexaIdentity#userId}), so a user the application's mapper or resolver named gets them.
     */
    private static String subscriber(Principal principal, HttpServletRequest request) {
        String userId = ContexaIdentity.userId(request, principal);
        if (userId == null || userId.isBlank()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Authentication required");
        }
        return userId;
    }
}
