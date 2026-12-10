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
package io.contexa.contexacore.autonomous.blocking;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.http.HttpServletResponse;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The cut of one response, shared by its byte stream, its writer and its wrapper so that every way of writing it ends
 * the same: before the commit the buffered output is dropped and the status is 403; the in-band marker is written on the
 * channel the response opened (detected by the client fetch/XHR interceptors) and flushed; nothing is written after.
 * After the commit, output the application wrote before the decision may still be in the container's buffer and goes
 * out with the marker: it was written before the BLOCK, which a cut cannot take back.
 */
final class ResponseCut {

    static final String SIGNAL_PREFIX = "\n__CONTEXA_RESPONSE_BLOCKED__:";

    private final HttpServletResponse response;
    private final BlockingSignalBroadcaster registry;
    private final String userId;
    private final long responseStartNanos;
    private volatile boolean cut;
    /** The engine's own deny response of a decision made before the response; it carries no protected data. */
    private volatile boolean ownDenyResponse;
    private volatile ServletOutputStream stream;
    private volatile PrintWriter writer;
    /** Serializes the cut, which writes to the client; a reentrant lock does not pin a virtual thread. */
    private final ReentrantLock cutLock = new ReentrantLock();

    ResponseCut(HttpServletResponse response, BlockingSignalBroadcaster registry, String userId,
                long responseStartNanos) {
        this.response = response;
        this.registry = registry;
        this.userId = userId;
        this.responseStartNanos = responseStartNanos;
    }

    long responseStartNanos() {
        return responseStartNanos;
    }

    boolean isCut() {
        return cut;
    }

    String userId() {
        return userId;
    }

    void useStream(ServletOutputStream stream) {
        this.stream = stream;
    }

    void useWriter(PrintWriter writer) {
        this.writer = writer;
    }

    /** Marks the response as the engine's own deny response, which is not cut. */
    void permitOwnDenyResponse() {
        ownDenyResponse = true;
    }

    /** Cuts the response when a BLOCK applies to it; whether it is cut, now or before. */
    boolean cutIfBlocked() {
        if (cut) {
            return true;
        }
        if (ownDenyResponse || registry == null || !registry.shouldCut(userId, responseStartNanos)) {
            return false;
        }
        cutLock.lock();
        try {
            if (!cut) {
                cut = true;
                terminate();
            }
        } finally {
            cutLock.unlock();
        }
        return true;
    }

    private static final List<String> PRESERVED_HEADERS_ON_CUT = List.of(
            "X-Contexa-Monitored",
            "X-Contexa-Blocked-Redirect",
            "Access-Control-Allow-Origin",
            "Access-Control-Allow-Credentials",
            "Access-Control-Expose-Headers",
            "Vary"
    );

    private void terminate() {
        String action = registry.getBlockAction(userId);
        String resolvedAction = action != null ? action : "BLOCK";
        String signal = SIGNAL_PREFIX + resolvedAction + "\n";
        boolean committedBeforeCut = response != null && response.isCommitted();
        String contentType = response != null ? response.getContentType() : null;
        String contentEncoding = response != null ? response.getHeader("Content-Encoding") : null;
        boolean sse = contentType != null && contentType.toLowerCase(Locale.ROOT).contains("text/event-stream");
        boolean compressed = contentEncoding != null
                && !contentEncoding.isBlank()
                && !"identity".equalsIgnoreCase(contentEncoding.trim());
        if (sse) {
            signal = "\nevent: contexa-blocked\ndata: " + SIGNAL_PREFIX.trim() + resolvedAction + "\n\n";
        }
        byte[] signalBytes = signal.getBytes(StandardCharsets.UTF_8);
        if (response != null) {
            try {
                if (!committedBeforeCut) {
                    // Nothing written before the decision has left yet: full response.reset() clears buffered bytes
                    // AND all container headers (including Content-Encoding, Content-Disposition, Transfer-Encoding
                    // where Tomcat treats setHeader(name, null) as a no-op), while preserving monitoring/CORS headers.
                    Map<String, List<String>> preserved = capturePreservedHeaders(response);
                    response.reset();
                    restorePreservedHeaders(response, preserved);
                    stream = null;
                    writer = null;
                    compressed = false;
                    response.setContentType(sse ? "text/event-stream; charset=UTF-8" : "text/plain; charset=UTF-8");
                    response.setContentLength(signalBytes.length);
                    response.setStatus(HttpServletResponse.SC_FORBIDDEN);
                }
            } catch (IllegalStateException committedMeanwhile) {
                // The container committed the response between the check and the reset; the marker still follows.
                committedBeforeCut = true;
            }
        }
        if (committedBeforeCut && compressed) {
            // Do not inject uncompressed plaintext into an already-committed compressed stream (e.g. gzip).
            return;
        }
        try {
            PrintWriter openWriter = writer;
            if (openWriter != null) {
                openWriter.write(signal);
                openWriter.flush();
                return;
            }
            ServletOutputStream out = stream != null ? stream : (response != null ? response.getOutputStream() : null);
            if (out != null) {
                out.write(signalBytes);
                out.flush();
            }
        } catch (IOException | IllegalStateException clientGone) {
            // The client left or the channel cannot take the marker: the response is cut all the same.
        }
    }

    private static Map<String, List<String>> capturePreservedHeaders(HttpServletResponse response) {
        Map<String, List<String>> preserved = new LinkedHashMap<>();
        for (String name : PRESERVED_HEADERS_ON_CUT) {
            Collection<String> values = response.getHeaders(name);
            if (values != null && !values.isEmpty()) {
                preserved.put(name, new ArrayList<>(values));
            }
        }
        return preserved;
    }

    private static void restorePreservedHeaders(HttpServletResponse response, Map<String, List<String>> preserved) {
        for (Map.Entry<String, List<String>> entry : preserved.entrySet()) {
            boolean first = true;
            for (String value : entry.getValue()) {
                if (value == null) {
                    continue;
                }
                if (first) {
                    response.setHeader(entry.getKey(), value);
                    first = false;
                } else {
                    response.addHeader(entry.getKey(), value);
                }
            }
        }
    }
}
