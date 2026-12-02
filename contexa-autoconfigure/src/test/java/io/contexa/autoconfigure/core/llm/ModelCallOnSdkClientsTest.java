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
package io.contexa.autoconfigure.core.llm;

import com.sun.net.httpserver.HttpServer;
import io.contexa.contexacore.std.llm.gate.ModelCall;
import io.contexa.contexacore.std.llm.gate.ModelCallInterceptor;
import io.contexa.contexacore.std.llm.gate.ModelCallScope;
import okhttp3.Interceptor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.ai.anthropic.AnthropicChatModel;
import org.springframework.ai.anthropic.AnthropicChatOptions;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.openai.OpenAiChatModel;
import org.springframework.ai.openai.OpenAiChatOptions;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The Anthropic and OpenAI SDK clients Spring AI 2 builds, with
 * Contexa's customizer beans on them as Spring AI applies the application's customizers, and a counter after Contexa's
 * interceptor that sees every attempt that goes to the network.
 *
 * <p>A model server that cannot be reached is tried once in a Contexa model call and as often as the client retries
 * outside one; a server error after the server was reached is retried in a Contexa call as before; the interceptor's
 * error comes up as it is. A cut closes the one connection and the SDK opens no other, a cut during the SDK's wait
 * between attempts sends no further attempt, an application's own call (no model call handle) stays open, and an
 * interrupt alone does not end an OkHttp read (the reason the cut cancels the call).
 */
class ModelCallOnSdkClientsTest {

    private static final int MAX_RETRIES = 2;
    private static final long ANSWER_AFTER_MS = 6_000;
    private static final long LIMIT_MS = 2_000;
    private static final String SERVER_ERROR = "{\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"boom\"}}";

    @Test
    @DisplayName("An Anthropic model server that cannot be reached is tried once in a Contexa call and with every retry outside one")
    void anUnreachableAnthropicServerIsTriedOnceInAContexaCall() throws Exception {
        String closed = "http://127.0.0.1:" + closedPort();
        AtomicInteger attempts = new AtomicInteger();
        ChatModel chat = anthropic(closed, attempts, MAX_RETRIES);

        assertThatThrownBy(() -> ModelCallScope.call(new ModelCall(), () -> chat.call(new Prompt("hello"))))
                .isInstanceOf(ModelCallInterceptor.ModelServerUnreachableException.class)
                .hasRootCauseInstanceOf(ConnectException.class);
        assertThat(attempts).as("attempts in a Contexa call").hasValue(1);

        attempts.set(0);
        assertThatThrownBy(() -> chat.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(attempts).as("attempts of the application's own call").hasValue(1 + MAX_RETRIES);
    }

    @Test
    @DisplayName("An OpenAI model server that cannot be reached is tried once in a Contexa call and with every retry outside one")
    void anUnreachableOpenAiServerIsTriedOnceInAContexaCall() throws Exception {
        String closed = "http://127.0.0.1:" + closedPort();
        AtomicInteger attempts = new AtomicInteger();
        ChatModel chat = openAi(closed, attempts, MAX_RETRIES);

        assertThatThrownBy(() -> ModelCallScope.call(new ModelCall(), () -> chat.call(new Prompt("hello"))))
                .isInstanceOf(ModelCallInterceptor.ModelServerUnreachableException.class)
                .hasRootCauseInstanceOf(ConnectException.class);
        assertThat(attempts).as("attempts in a Contexa call").hasValue(1);

        attempts.set(0);
        assertThatThrownBy(() -> chat.call(new Prompt("hello"))).isInstanceOf(RuntimeException.class);
        assertThat(attempts).as("attempts of the application's own call").hasValue(1 + MAX_RETRIES);
    }

    @Test
    @DisplayName("A server error after the server was reached is retried in a Contexa call")
    void aServerErrorAfterTheServerWasReachedIsRetried() throws Exception {
        AtomicInteger received = new AtomicInteger();
        HttpServer server = errorServer(received, null);
        try {
            ChatModel chat = anthropic("http://127.0.0.1:" + server.getAddress().getPort(), new AtomicInteger(),
                    MAX_RETRIES);

            assertThatThrownBy(() -> ModelCallScope.call(new ModelCall(), () -> chat.call(new Prompt("hello"))))
                    .isInstanceOf(RuntimeException.class);
            assertThat(received).hasValue(1 + MAX_RETRIES);
        } finally {
            server.stop(0);
        }
    }

    @Test
    @DisplayName("A cut closes the one connection, the server writes nothing and the SDK opens no other connection")
    void aCutClosesTheOneConnectionAndNoOtherIsOpened() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            ExecutorService serverThread = Executors.newSingleThreadExecutor();
            ExecutorService providerCall = Executors.newCachedThreadPool();
            AtomicInteger connections = new AtomicInteger();
            ChatModel chat = anthropic("http://127.0.0.1:" + server.getLocalPort(), new AtomicInteger(), MAX_RETRIES);
            long start = System.currentTimeMillis();
            Future<Seen> seen = serverThread.submit(() -> serveCounting(server, start, connections));
            ModelCall modelCall = new ModelCall();
            Future<Object> call = providerCall.submit(
                    () -> ModelCallScope.call(modelCall, () -> chat.call(new Prompt("hello"))));

            assertThatThrownBy(() -> call.get(LIMIT_MS, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            modelCall.cut();
            call.cancel(true);
            long gaveUp = System.currentTimeMillis() - start;
            Seen result = seen.get(20, TimeUnit.SECONDS);

            assertThat(result.closedAt()).as("closed after the cut, before the answer").isBetween(1L, gaveUp + 1_000);
            assertThat(result.written()).isZero();
            assertThat(connections).as("connections the server took").hasValue(1);
            serverThread.shutdownNow();
            providerCall.shutdownNow();
        }
    }

    @Test
    @DisplayName("A cut during the SDK's wait between attempts sends no further attempt")
    void aCutDuringTheWaitBetweenAttemptsSendsNoFurtherAttempt() throws Exception {
        AtomicInteger received = new AtomicInteger();
        CountDownLatch refused = new CountDownLatch(1);
        HttpServer server = errorServer(received, refused);
        ExecutorService providerCall = Executors.newCachedThreadPool();
        try {
            AtomicInteger attempts = new AtomicInteger();
            ChatModel chat = anthropic("http://127.0.0.1:" + server.getAddress().getPort(), attempts, MAX_RETRIES);
            ModelCall modelCall = new ModelCall();
            Future<Object> call = providerCall.submit(
                    () -> ModelCallScope.call(modelCall, () -> chat.call(new Prompt("hello"))));

            assertThat(refused.await(10, TimeUnit.SECONDS)).isTrue();
            Thread.sleep(100);
            modelCall.cut();

            assertThatThrownBy(() -> call.get(20, TimeUnit.SECONDS)).hasRootCauseInstanceOf(
                    ModelCallInterceptor.ModelCallCutException.class);
            assertThat(received).as("requests the server received").hasValue(1);
            assertThat(attempts).as("attempts that went to the network").hasValue(1);
        } finally {
            server.stop(0);
            providerCall.shutdownNow();
        }
    }

    @Test
    @DisplayName("The application's own call on the same client stays open past Contexa's limit")
    void theApplicationsOwnCallStaysOpen() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            ExecutorService serverThread = Executors.newSingleThreadExecutor();
            ExecutorService applicationCall = Executors.newCachedThreadPool();
            ChatModel chat = anthropic("http://127.0.0.1:" + server.getLocalPort(), new AtomicInteger(), 0);
            long start = System.currentTimeMillis();
            Future<Seen> seen = serverThread.submit(() -> serveCounting(server, start, new AtomicInteger()));
            Future<Object> call = applicationCall.submit(() -> chat.call(new Prompt("hello")));

            assertThatThrownBy(() -> call.get(LIMIT_MS + 500, TimeUnit.MILLISECONDS))
                    .isInstanceOf(TimeoutException.class);
            assertThat(call.isDone()).as("the application's call is still waiting for its answer").isFalse();
            Seen result = seen.get(20, TimeUnit.SECONDS);
            assertThat(result.closedAt()).as("the connection was open until the server answered").isEqualTo(-1L);
            serverThread.shutdownNow();
            applicationCall.shutdownNow();
        }
    }

    /** The reason the cut cancels the OkHttp call: an interrupt of the calling thread alone leaves the read waiting. */
    @Test
    @DisplayName("An interrupt alone does not end the SDK client's read")
    void anInterruptAloneDoesNotEndTheRead() throws Exception {
        try (ServerSocket server = new ServerSocket(0)) {
            ExecutorService serverThread = Executors.newSingleThreadExecutor();
            ExecutorService providerCall = Executors.newCachedThreadPool();
            ChatModel chat = anthropic("http://127.0.0.1:" + server.getLocalPort(), new AtomicInteger(), 0);
            long start = System.currentTimeMillis();
            Future<Seen> seen = serverThread.submit(() -> serveCounting(server, start, new AtomicInteger()));
            Future<Object> call = providerCall.submit(
                    () -> ModelCallScope.call(new ModelCall(), () -> chat.call(new Prompt("hello"))));

            assertThatThrownBy(() -> call.get(LIMIT_MS, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
            call.cancel(true);
            Seen result = seen.get(20, TimeUnit.SECONDS);

            assertThat(result.closedAt()).as("no close before the answer time after the interrupt").isEqualTo(-1L);
            serverThread.shutdownNow();
            providerCall.shutdownNow();
        }
    }

    record Seen(long closedAt, int written) {
    }

    private static ChatModel anthropic(String baseUrl, AtomicInteger attempts, int maxRetries) {
        return AnthropicChatModel.builder()
                .options(AnthropicChatOptions.builder().baseUrl(baseUrl).apiKey("k").model("m").maxTokens(10)
                        .maxRetries(maxRetries).build())
                .httpClientBuilderCustomizers(List.of(
                        new CoreLLMTieredAutoConfiguration.AnthropicModelCallConfiguration()
                                .contexaAnthropicModelCallCustomizer(),
                        builder -> builder.interceptor(counting(attempts))))
                .build();
    }

    private static ChatModel openAi(String baseUrl, AtomicInteger attempts, int maxRetries) {
        return OpenAiChatModel.builder()
                .options(OpenAiChatOptions.builder().baseUrl(baseUrl).apiKey("k").model("m").maxRetries(maxRetries)
                        .build())
                .httpClientBuilderCustomizers(List.of(
                        new CoreLLMTieredAutoConfiguration.OpenAiModelCallConfiguration().contexaOpenAiModelCallCustomizer(),
                        builder -> builder.interceptor(counting(attempts))))
                .build();
    }

    /** Counts the attempts that pass Contexa's interceptor, which comes before it, on their way to the network. */
    private static Interceptor counting(AtomicInteger attempts) {
        return chain -> {
            attempts.incrementAndGet();
            return chain.proceed(chain.request());
        };
    }

    private static int closedPort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** A server that answers every request with a 500, counting them; the latch is released after the first one. */
    private static HttpServer errorServer(AtomicInteger received, CountDownLatch first) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            received.incrementAndGet();
            byte[] answer = SERVER_ERROR.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(500, answer.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(answer);
            }
            if (first != null) {
                first.countDown();
            }
        });
        server.start();
        return server;
    }

    /**
     * A server that answers its first connection after ANSWER_AFTER_MS, noting when the client closed it before, and
     * counts the connections it takes until then.
     */
    private static Seen serveCounting(ServerSocket server, long start, AtomicInteger connections) throws Exception {
        server.setSoTimeout(15_000);
        try (Socket socket = server.accept()) {
            connections.incrementAndGet();
            long accepted = System.currentTimeMillis();
            ExecutorService others = Executors.newSingleThreadExecutor();
            others.submit(() -> acceptOthers(server, accepted + ANSWER_AFTER_MS, connections));
            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();
            byte[] buffer = new byte[16384];
            socket.setSoTimeout(300);
            try {
                while (in.read(buffer) > 0) {
                }
            } catch (SocketTimeoutException done) {
            }
            socket.setSoTimeout(50);
            try {
                while (System.currentTimeMillis() < accepted + ANSWER_AFTER_MS) {
                    try {
                        if (in.read() < 0) {
                            long closed = System.currentTimeMillis() - start;
                            waitUntil(accepted + ANSWER_AFTER_MS);
                            return new Seen(closed, 0);
                        }
                    } catch (SocketTimeoutException waiting) {
                    } catch (IOException reset) {
                        long closed = System.currentTimeMillis() - start;
                        waitUntil(accepted + ANSWER_AFTER_MS);
                        return new Seen(closed, 0);
                    }
                }
                int written = 0;
                try {
                    out.write("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: "
                            .concat(String.valueOf(SERVER_ERROR.length())).concat("\r\n\r\n").concat(SERVER_ERROR)
                            .getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    written = SERVER_ERROR.length();
                } catch (IOException gone) {
                    written = 0;
                }
                return new Seen(-1, written);
            } finally {
                others.shutdownNow();
            }
        }
    }

    /** Takes and counts the connections that come after the first one, until the given time. */
    private static Void acceptOthers(ServerSocket server, long until, AtomicInteger connections) {
        while (System.currentTimeMillis() < until) {
            try {
                server.setSoTimeout(100);
                try (Socket other = server.accept()) {
                    connections.incrementAndGet();
                }
            } catch (SocketTimeoutException waiting) {
            } catch (IOException closed) {
                return null;
            }
        }
        return null;
    }

    private static void waitUntil(long time) throws InterruptedException {
        long left = time - System.currentTimeMillis();
        if (left > 0) {
            Thread.sleep(left);
        }
    }
}
