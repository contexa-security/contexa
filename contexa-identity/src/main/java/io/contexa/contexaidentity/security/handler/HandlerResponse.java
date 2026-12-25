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
package io.contexa.contexaidentity.security.handler;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

import java.io.IOException;
import java.io.PrintWriter;

/**
 * The response an application's handler is given, which knows whether the handler answered: it set the status or took the
 * body, or the response has left. A body the handler did not flush waits in the buffer and the response is not committed
 * yet; told by that alone, Contexa's JSON was written behind the handler's.
 */
final class HandlerResponse extends HttpServletResponseWrapper {

    private boolean answered;

    HandlerResponse(HttpServletResponse response) {
        super(response);
    }

    /** Whether the answer is the handler's. A handler that only recorded something, or added a header, left it open. */
    boolean answered() {
        return answered || isCommitted();
    }

    /** Takes back what a handler wrote before it failed, so the answer that follows stands alone. */
    static void discard(HttpServletResponse response) {
        if (response.isCommitted()) {
            return;
        }
        response.resetBuffer();
        if (response instanceof HandlerResponse handlers) {
            handlers.answered = false;
        }
    }

    @Override
    public void setStatus(int status) {
        answered = true;
        super.setStatus(status);
    }

    @Override
    public PrintWriter getWriter() throws IOException {
        answered = true;
        return super.getWriter();
    }

    @Override
    public ServletOutputStream getOutputStream() throws IOException {
        answered = true;
        return super.getOutputStream();
    }
}
