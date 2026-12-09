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
package io.contexa.contexacore.autonomous;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.ArgumentOrigins;
import io.contexa.contexacore.autonomous.agent.AgentAllowReuse;
import io.contexa.contexacore.autonomous.blocking.BlockableResponseWrapper;
import io.contexa.contexacore.autonomous.blocking.InMemoryBlockingSignalBroadcaster;
import io.contexa.contexacore.autonomous.blocking.ResponseBlockedException;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.context.support.ArgumentOriginLines;
import io.contexa.contexacore.autonomous.event.support.InvocationArguments;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.autonomous.utils.RequestFactRedaction;
import io.contexa.contexacore.util.SensitiveValueSanitizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.PrintWriter;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@DisplayName("OSS release QA cross-module regression contracts")
class OssReleaseQaRegressionTest {

    @Test
    @DisplayName("BlockablePrintWriter does not autoFlush on println and ResponseCut clears stale framing headers")
    void blockablePrintWriterDoesNotAutoFlushAndResponseCutClearsStaleHeaders() throws Exception {
        InMemoryBlockingSignalBroadcaster broadcaster = new InMemoryBlockingSignalBroadcaster();
        MockHttpServletResponse raw = new MockHttpServletResponse();
        raw.setContentType("application/pdf");
        raw.setHeader("Content-Encoding", "gzip");
        raw.setHeader("Content-Disposition", "attachment; filename=\"report.pdf\"");
        raw.setContentLength(9_999_999);

        BlockableResponseWrapper wrapper = new BlockableResponseWrapper(raw, broadcaster, "alice", null);
        PrintWriter writer = wrapper.getWriter();
        writer.println("buffered-line-1");
        assertThat(raw.isCommitted()).as("println must not auto-commit the host response").isFalse();

        broadcaster.registerBlock("alice", "BLOCK");
        assertThatThrownBy(() -> writer.println("second-line"))
                .isInstanceOf(ResponseBlockedException.class);

        assertThat(raw.getStatus()).isEqualTo(403);
        assertThat(raw.getHeader("Content-Encoding")).isNull();
        assertThat(raw.getHeader("Content-Disposition")).isNull();
        assertThat(raw.getContentType()).startsWith("text/plain");
        assertThat(raw.getContentAsString()).contains("__CONTEXA_RESPONSE_BLOCKED__:BLOCK");
    }

    @Test
    @DisplayName("ResponseCut writes SSE event frame for text/event-stream responses")
    void responseCutFormatsSseFrameForEventStream() throws Exception {
        InMemoryBlockingSignalBroadcaster broadcaster = new InMemoryBlockingSignalBroadcaster();
        MockHttpServletResponse raw = new MockHttpServletResponse();
        raw.setContentType("text/event-stream");
        BlockableResponseWrapper wrapper = new BlockableResponseWrapper(raw, broadcaster, "alice", null);
        PrintWriter writer = wrapper.getWriter();
        broadcaster.registerBlock("alice", "BLOCK");

        assertThatThrownBy(() -> writer.write("data: hello\n\n"))
                .isInstanceOf(ResponseBlockedException.class);

        String body = raw.getContentAsString();
        assertThat(body).contains("event: contexa-blocked");
        assertThat(body).contains("data: __CONTEXA_RESPONSE_BLOCKED__:BLOCK");
    }

    @Test
    @DisplayName("AgentAllowReuse InMemoryStore expires stale anchors on read")
    void agentAllowReuseInMemoryStoreExpiresOnRead() {
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-12-09T00:00:00Z"));
        Clock mutableClock = new Clock() {
            @Override
            public ZoneOffset getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
        AgentAllowReuse reuse = new AgentAllowReuse(5, 3, 1, mutableClock);
        reuse.decided("alice::agent", "ctx-1", ActionFamily.READ, "/crm/bid/view", false);
        assertThat(reuse.answers("alice::agent", "ctx-1", ActionFamily.READ, "/crm/bid/view", false)).isTrue();

        now.set(now.get().plus(Duration.ofHours(2)));
        assertThat(reuse.answers("alice::agent", "ctx-1", ActionFamily.READ, "/crm/bid/view", false)).isFalse();
    }

    @Test
    @DisplayName("InvocationArguments, ArgumentOriginLines, RequestFactRedaction, and SensitiveValueSanitizer mask credentials")
    void secretRedactionAcrossInvocationOriginPathAndSanitizer() {
        String fakeJwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJlMTIzNDU2";
        String fakeKey = "sk-test1234567890abcdef1234";

        String summarizedMap = InvocationArguments.summarize(Map.of(
                "authorization", "value-1",
                "cookie", "JSESSIONID=raw-sid-123",
                "arg0", "Bearer " + fakeJwt,
                "arg1", fakeKey));
        assertThat(summarizedMap).contains("authorization=<hidden>");
        assertThat(summarizedMap).contains("cookie=<hidden>");
        assertThat(summarizedMap).doesNotContain(fakeJwt);
        assertThat(summarizedMap).doesNotContain(fakeKey);

        String summarizedText = InvocationArguments.summarize("token=" + fakeJwt + " key=" + fakeKey);
        assertThat(summarizedText).doesNotContain(fakeJwt).doesNotContain(fakeKey);

        String sanitizedPath = RequestFactRedaction.sanitizeRequestPath(
                "/api/orders;jsessionid=RAW_SESSION_999/" + fakeJwt);
        assertThat(sanitizedPath).doesNotContain("RAW_SESSION_999").doesNotContain(fakeJwt);
        assertThat(sanitizedPath).startsWith("/api/orders;jsessionid=[MASKED]/");

        ArgumentOrigins origins = ArgumentOrigins.of(
                new ArgumentOrigins.Origin("apiToken", fakeKey, ArgumentOrigins.Source.TOOL_OUTPUT,
                        "fetch", "Bearer " + fakeJwt));
        CanonicalSecurityContext ctx = CanonicalSecurityContext.builder()
                .attributes(Map.of(ArgumentOrigins.KEY, origins.toPayload(true, 300)))
                .build();
        String originLine = ArgumentOriginLines.line(ctx);
        assertThat(originLine).isNotNull().doesNotContain(fakeKey).doesNotContain(fakeJwt);

        String sanitizedLog = SensitiveValueSanitizer.sanitizeText(
                "failed jwt=" + fakeJwt + " password=supersecret JSESSIONID=RAW123456");
        assertThat(sanitizedLog).doesNotContain(fakeJwt).doesNotContain("supersecret").doesNotContain("RAW123456");
    }

    @Test
    @DisplayName("InMemoryZeroTrustActionRepository enforces hard ceiling on active ALLOW while keeping BLOCK")
    void inMemoryActionRepositoryEnforcesHardCeilingWhilePreservingBlocks() {
        InMemoryZeroTrustActionRepository repo = new InMemoryZeroTrustActionRepository(
                Duration.ofHours(1), Clock.systemUTC(), 10);
        repo.setBlockedFlag("blocked-user");
        repo.writeFinalAction("blocked-user", ZeroTrustAction.BLOCK, Map.of("contextBindingHash", "ctx-b"));

        // Hard ceiling is max(maxUsers * 4, maxUsers + 10_000) = 10_010; verify BLOCK survives high-volume writes.
        for (int i = 0; i < 10_200; i++) {
            repo.writeFinalAction("allow-user-" + i, ZeroTrustAction.ALLOW, Map.of("contextBindingHash", "ctx-" + i));
        }

        assertThat(repo.getCurrentAction("blocked-user", "ctx-b")).isEqualTo(ZeroTrustAction.BLOCK);
        assertThat(repo.getCurrentAction("allow-user-0", "ctx-0")).isEqualTo(ZeroTrustAction.PENDING_ANALYSIS);
    }
}
