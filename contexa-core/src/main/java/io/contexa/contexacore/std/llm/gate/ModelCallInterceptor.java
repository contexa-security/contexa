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
package io.contexa.contexacore.std.llm.gate;

import java.io.IOException;
import okhttp3.Interceptor;
import okhttp3.Response;

/**
 * The OkHttp interceptor of the HTTP clients Spring AI's Anthropic and OpenAI models send over (their SDKs
 * retry on their own and no RestClient carries their calls). For a model call of Contexa ({@link ModelCallScope}) it
 * registers the OkHttp call on the model call, so a call cut at its time limit cancels it and its socket is closed; a
 * call already cut sends nothing more. A failure of such a call that must not be retried by the SDK, the cut itself or a
 * server that cannot be reached, is thrown as an unchecked exception that keeps the IO failure as its cause: the SDKs
 * retry only IO failures, and Contexa decides on retrying its calls. A request the application makes itself passes
 * through unchanged.
 */
public final class ModelCallInterceptor implements Interceptor {

    public static final ModelCallInterceptor INSTANCE = new ModelCallInterceptor();

    private ModelCallInterceptor() {
    }

    @Override
    public Response intercept(Chain chain) throws IOException {
        ModelCall modelCall = ModelCallScope.current();
        if (modelCall == null) {
            return chain.proceed(chain.request());
        }
        if (modelCall.isCut()) {
            throw new ModelCallCutException(null);
        }
        try (ModelCall.Registration ignored = modelCall.register(chain.call()::cancel)) {
            return chain.proceed(chain.request());
        } catch (IOException failure) {
            if (modelCall.isCut()) {
                throw new ModelCallCutException(failure);
            }
            if (ModelServerSignals.isUnreachable(failure)) {
                throw new ModelServerUnreachableException(failure);
            }
            throw failure;
        }
    }

    /** A model call of Contexa cut at its time limit; the SDK does not send it again. */
    public static final class ModelCallCutException extends RuntimeException {

        ModelCallCutException(IOException cause) {
            super("Model call cut at its time limit", cause);
        }
    }

    /** A model call of Contexa whose server cannot be reached; the SDK does not send it again. */
    public static final class ModelServerUnreachableException extends RuntimeException {

        ModelServerUnreachableException(IOException cause) {
            super("Model server unreachable: " + cause.getMessage(), cause);
        }
    }
}
