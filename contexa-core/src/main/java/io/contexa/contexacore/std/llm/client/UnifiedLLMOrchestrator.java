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
package io.contexa.contexacore.std.llm.client;

import io.contexa.contexacore.infra.ContexaBackgroundExecution;
import io.contexa.contexacore.infra.ContexaVirtualThreads;
import io.contexa.contexacore.utils.InfrastructureErrorDiagnostics;
import io.contexa.contexacore.utils.SensitiveValueSanitizer;
import io.contexa.contexacore.autonomous.agent.LlmBudgetGuard;
import io.contexa.contexacore.autonomous.tiered.prompt.SecurityDecisionResponseLite;
import io.contexa.contexacore.config.TieredLLMProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties;
import io.contexa.contexacore.properties.SecurityPlaneProperties.LlmProviderThrottleSettings;
import io.contexa.contexacore.std.advisor.core.AdvisorRegistry;
import io.contexa.contexacore.std.llm.config.ToolCapableLLMClient;
import io.contexa.contexacore.std.llm.gate.CallKind;
import io.contexa.contexacore.std.llm.gate.ModelCall;
import io.contexa.contexacore.std.llm.gate.ModelCallScope;
import io.contexa.contexacore.std.llm.gate.ModelCallTimer;
import io.contexa.contexacore.std.llm.gate.ModelServerBusyException;
import io.contexa.contexacore.std.llm.gate.ModelServerGate;
import io.contexa.contexacore.std.llm.gate.ModelServerGates;
import io.contexa.contexacore.std.llm.gate.ModelServerSignals;
import io.contexa.contexacore.std.llm.handler.StreamingHandler;
import io.contexa.contexacore.std.llm.observation.LlmObservationContext;
import io.contexa.contexacore.std.llm.strategy.ModelSelectionStrategy;
import io.contexa.contexacore.std.pipeline.PipelineExecutionContext;
import io.contexa.contexacore.std.pipeline.processor.SecurityDecisionOutputParser;
import java.io.IOException;
import java.time.Duration;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Function;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import lombok.RequiredArgsConstructor;
import io.micrometer.observation.ObservationRegistry;
import org.springframework.ai.chat.client.advisor.api.Advisor;
import org.springframework.ai.chat.client.AdvisorParams;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.client.ResponseEntity;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.metadata.ChatResponseMetadata;
import org.springframework.ai.chat.metadata.Usage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.tool.ToolCallback;
import reactor.core.publisher.Flux;
import reactor.core.Exceptions;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;


@Slf4j
@RequiredArgsConstructor
public class UnifiedLLMOrchestrator implements LLMOperations, ToolCapableLLMClient {

    /**
     * Spring AI's exceptions for a provider's HTTP error: a 4xx is non-transient, a 5xx transient (the retry module is
     * not a dependency of the core, so they are told by name).
     */
    private static final String NON_TRANSIENT_AI_EXCEPTION = "org.springframework.ai.retry.NonTransientAiException";
    private static final String TRANSIENT_AI_EXCEPTION = "org.springframework.ai.retry.TransientAiException";
    /**
     * Spring AI's message of a provider's HTTP error on a model on Spring's HTTP client (Ollama): "HTTP 400 - {body}"
     * from the Boot retry configuration's error handler, "400 - {body}" from RetryUtils' default one. The
     * Anthropic and OpenAI SDKs report their own errors with the status ({@link ProviderChatModelSupports#providerStatus}).
     */
    private static final Pattern HTTP_STATUS = Pattern.compile("^(?:HTTP (\\d{3})\\b|(\\d{3}) - )");
    /** The 4xx statuses that may pass when the same request is sent again: a timeout, a conflict, a rate limit. */
    private static final Set<Integer> RETRYABLE_CLIENT_STATUSES = Set.of(408, 409, 429);
    private static final int PROVIDER_OVERLOADED_STATUS = 529;
    /** A provider's rate limit; retried, and when the retries run out it is the limit, not an outage. */
    private static final int PROVIDER_RATE_LIMITED_STATUS = 429;
    /** The failure message of an answer without text; LLMExecutionStep reads it to tell a cut answer. */
    public static final String EMPTY_RESPONSE_MESSAGE = "LLM response is null or empty";
    /** Anthropic's finish reason of a generation that reached the model's context window (Claude 4.5 and later). */
    public static final String CONTEXT_WINDOW_EXCEEDED_FINISH_REASON = "model_context_window_exceeded";
    /** The failure category of a call ended at the context window; a cut answer is OUTPUT_TRUNCATED. */
    public static final String MODEL_CONTEXT_WINDOW_EXCEEDED = "MODEL_CONTEXT_WINDOW_EXCEEDED";
    /**
     * The status of a provider's HTTP error in Spring AI's messages: "HTTP 400 - {body}" from its retry
     * auto-configuration, "400 - {body}" from its default error handler.
     */
    private static final Pattern PROVIDER_STATUS = Pattern.compile("^(?:HTTP )?(\\d{3}) - ");
    /** Set on a call once its request was sent again without the fields the provider refused. */
    private static final String REFUSAL_RESENT = "providerRefusalResent";
    private static final int PROVIDER_RETRY_ATTEMPTS = 4;
    private static final Duration PROVIDER_RETRY_FIRST_BACKOFF = Duration.ofSeconds(2);
    private static final Duration PROVIDER_RETRY_MAX_BACKOFF = Duration.ofSeconds(12);
    /** The model server the call went to, and how long it waited at its gate over all attempts. */
    public static final String MODEL_SERVER = "modelServer";
    public static final String MODEL_SERVER_WAIT_MS = "modelServerWaitMs";

    private final ModelSelectionStrategy modelSelectionStrategy;
    private final StreamingHandler streamingHandler;
    private final TieredLLMProperties tieredLLMProperties;
    private final AdvisorRegistry advisorRegistry;
    private final SecurityPlaneProperties securityPlaneProperties;

    private final ConcurrentHashMap<ChatModel, ChatClient> chatClientCache = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<ChatModel, ChatClient> chatClientNoAdvisorCache = new ConcurrentHashMap<>();
    private final SecurityDecisionOutputParser securityDecisionOutputParser = new SecurityDecisionOutputParser();
    private volatile List<Advisor> cachedAdvisorSnapshot = List.of();
    private volatile ObservationRegistry observationRegistry = ObservationRegistry.NOOP;
    private volatile ModelServerGates modelServerGates;
    private volatile LlmBudgetGuard llmBudgetGuard;
    private volatile long llmBudgetEstimatedTokens = 2_000L;
    private volatile long llmBudgetEstimatedMicroDollars = 500L;
    private final ProviderThrottle providerThrottle = new ProviderThrottle();
    private static final int MAX_PROVIDER_CALL_THREADS = 128;
    private static final int PROVIDER_CALL_QUEUE_CAPACITY = 512;
    private static final AtomicInteger PROVIDER_CALL_THREAD_SEQUENCE = new AtomicInteger();

    /** Lazy holder so {@link ContexaVirtualThreads#bind} has run before the executor is built, and bounded on platform threads. */
    private static final class ProviderCallPool {

        private static final ExecutorService EXECUTOR = create();

        private static ExecutorService create() {
            ThreadFactory factory = ContexaVirtualThreads.applicationFactory("contexa-llm-provider-call-", runnable -> {
                Thread thread = new Thread(runnable,
                        "contexa-llm-provider-call-" + PROVIDER_CALL_THREAD_SEQUENCE.incrementAndGet());
                thread.setDaemon(true);
                return thread;
            });
            ThreadPoolExecutor pool = new ThreadPoolExecutor(
                    MAX_PROVIDER_CALL_THREADS,
                    MAX_PROVIDER_CALL_THREADS,
                    60L,
                    TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(PROVIDER_CALL_QUEUE_CAPACITY),
                    factory);
            pool.allowCoreThreadTimeOut(true);
            return pool;
        }
    }

    private static final List<String> SECURITY_DECISION_PARSER_METADATA_KEYS = List.of(
            "securityDecisionParsingMode",
            "securityDecisionRawOutputHash",
            "securityDecisionRawOutputLength",
            "securityDecisionCoreFieldsPresent",
            "securityDecisionParsingFallbackApplied",
            "syntheticSecurityDecisionApplied",
            "llmDecisionPresent",
            "securityDecisionFallbackApplied",
            "securityDecisionOutputRepairApplied",
            "securityDecisionOutputRepairFields",
            "securityDecisionParseFailureCategory",
            "securityDecisionFallbackAction",
            "structuredOutputFailureCategory"
    );

    @Override
    public Mono<String> execute(ExecutionContext context) {

        if (context == null) {
            return Mono.error(new IllegalArgumentException("ExecutionContext cannot be null"));
        }
        if (context.getPrompt() == null) {
            return Mono.error(new IllegalArgumentException("Prompt cannot be null"));
        }
        rememberCallTimer(context);

        Mono<String> execution = blockingCall(context, () -> {
                    ChatResponse chatResponse = executeForChatResponse(context);
                    long responseExtractStart = System.currentTimeMillis();
                    String response = extractResponseText(chatResponse);
                    long responseExtractMs = System.currentTimeMillis() - responseExtractStart;
                    context.addMetadata("responseExtractMs", responseExtractMs);
                    if (response == null || response.isBlank()) {
                        String requestId = context.getRequestId();
                        log.error("LLM response is null or empty - RequestId: {}", requestId);
                        throw new IllegalStateException(EMPTY_RESPONSE_MESSAGE
                                + (requestId != null && !requestId.isBlank() ? " - RequestId: " + requestId : ""));
                    }
                    return response;
                })
                .doOnError(error -> logCallFailure("LLM execution", context, error));

        if (isRetryDisabled(context)) {
            return execution;
        }

        return execution.retryWhen(llmProviderRetry("LLM", context));
    }

    @Override
    public Flux<String> stream(ExecutionContext context) {

        return Flux.defer(() -> {
            try {

                ChatModel selectedModel = modelSelectionStrategy.selectModel(context);

                if (selectedModel == null) {
                    return Flux.error(new IllegalStateException(
                            "LLM model not configured. " +
                                    "Add at least one Spring AI chat provider starter to the application dependencies, configure the matching provider under spring.ai.*, and ensure a ChatModel bean is available to CONTEXA."));
                }
                ProviderAwareChatOptionsFactory.checkModelDefaultOptions(selectedModel);

                ChatClient chatClient = buildChatClient(selectedModel, context.getAdvisorEnabled());

                // A stream asked with tools (streamTools, streamToolCallbacks) goes where the tools are attached.
                Flux<String> stream = Boolean.TRUE.equals(context.getToolExecutionEnabled())
                        ? streamingHandler.handleStreamingWithTools(chatClient, context, selectedModel)
                        : streamingHandler.handleStreaming(chatClient, context, selectedModel);
                return throughModelServerGate(context, selectedModel, stream);
            } catch (Exception e) {
                log.error("LLM Streaming failed - RequestId: {}", context.getRequestId(), e);
                return Flux.error(e);
            }
        });
    }

    /**
     * A stream holds a slot of its model server's gate from its start to its end. Both the provider throttle wait and
     * the wait for the gate slot run on a thread that may block (never the caller or Netty event loop); the stream's
     * own time limit starts when it is in.
     */
    private Flux<String> throughModelServerGate(ExecutionContext context, ChatModel selectedModel, Flux<String> stream) {
        ModelServerGates gates = modelServerGates;
        ModelServerGate gate = gates != null ? gates.gateFor(selectedModel, CallKind.CHAT) : null;
        if (gate == null) {
            if (!isProviderThrottleActive(context, selectedModel)) {
                throttleProviderCall(context, selectedModel);
                return stream;
            }
            return Flux.defer(() -> {
                        throttleProviderCall(context, selectedModel);
                        return stream;
                    })
                    .subscribeOn(ContexaBackgroundExecution.scheduler());
        }
        rememberCallTimer(context);
        ModelCallTimer timer = context.getModelCallTimer();
        String model = chatModelName(context, selectedModel);
        context.addMetadata(MODEL_SERVER, gate.server().key());
        return Flux.using(
                        () -> {
                            throttleProviderCall(context, selectedModel);
                            return gate.enter(CallKind.CHAT, model, gates.maxWaitMs(timer), timer);
                        },
                        permit -> {
                            context.addMetadata(MODEL_SERVER_WAIT_MS, permit.waitedMillis());
                            return stream.doOnError(error -> signalServerLoad(permit, error));
                        },
                        ModelServerGate.Permit::close)
                .subscribeOn(ContexaBackgroundExecution.scheduler());
    }

    private boolean isProviderThrottleActive(ExecutionContext context, ChatModel selectedModel) {
        LlmProviderThrottleSettings settings = securityPlaneProperties != null
                ? securityPlaneProperties.getLlmProviderThrottle()
                : null;
        if (settings == null || !settings.isEnabled()) {
            return false;
        }
        if (settings.isOpenAiOnly() && !isOpenAiModel(context, selectedModel)) {
            return false;
        }
        return settings.getRequestsPerMinute() > 0 || settings.getTokensPerMinute() > 0;
    }

    @Override
    public <T> Mono<T> executeEntity(ExecutionContext context, Class<T> targetType) {

        if (context == null || context.getPrompt() == null) {
            return Mono.error(new IllegalArgumentException("ExecutionContext and Prompt cannot be null"));
        }
        if (targetType == null) {
            return Mono.error(new IllegalArgumentException("Target type cannot be null"));
        }
        rememberCallTimer(context);
        if (SecurityDecisionResponseLite.class.equals(targetType)) {
            return executeSecurityDecisionRawGuarded(context, targetType);
        }

        return blockingCall(context, () -> {
                    ResponseEntity<ChatResponse, T> responseEntity = executeForResponseEntity(context, targetType);
                    T entity = responseEntity.getEntity();
                    if (entity == null) {
                        throw new IllegalStateException("Structured output entity is null");
                    }
                    return entity;
                })
                .doOnError(error -> logCallFailure("LLM Entity execution", context, error))
                .transform(entityExecution -> isRetryDisabled(context)
                        ? entityExecution
                        : entityExecution.retryWhen(llmProviderRetry("LLM Entity", context)));
    }

    private <T> Mono<T> executeSecurityDecisionRawGuarded(ExecutionContext context, Class<T> targetType) {
        context.addMetadata("entityExecutionAttempted", false);
        context.addMetadata("entityExecutionSucceeded", false);
        context.addMetadata("rawExecutionAttempted", true);
        context.addMetadata("structuredOutputMode", "SECURITY_DECISION_RAW_GUARDED");
        context.addMetadata("securityDecisionParsingMode", "RAW_GUARDED");
        return execute(context)
                .flatMap(rawResponse -> {
                    context.addMetadata("rawExecutionSucceeded", true);
                    context.addMetadata("structuredOutputComplete", true);
                    T parsed = targetType.cast(parseSecurityDecisionRawResponse(rawResponse, context));
                    if (!securityDecisionParsingFallbackApplied(context) || isRetryDisabled(context)) {
                        return Mono.just(parsed);
                    }
                    preserveInitialSecurityDecisionParseFailure(context);
                    resetSecurityDecisionParseFailure(context);
                    context.addMetadata("securityDecisionOutputRetryAttempted", true);
                    return execute(context).map(retryRawResponse -> {
                        T retryParsed = targetType.cast(parseSecurityDecisionRawResponse(retryRawResponse, context));
                        context.addMetadata(
                                "securityDecisionOutputRetrySucceeded",
                                !securityDecisionParsingFallbackApplied(context));
                        return retryParsed;
                    });
                })
                .onErrorResume(error -> {
                    if (isModelServerBusy(error)) {
                        log.warn("LLM security decision got no turn at the model server - RequestId: {}: {}",
                                context.getRequestId(), error.getMessage());
                    } else if (InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(error)) {
                        log.error("LLM security decision execution failed - RequestId: {} | {}",
                                context.getRequestId(), InfrastructureErrorDiagnostics.summarize(error));
                        log.debug("LLM security decision execution failure trace - RequestId: {}",
                                context.getRequestId(), error);
                    } else {
                        log.error("LLM security decision raw guarded execution failed - RequestId: {}",
                                context.getRequestId(), error);
                    }
                    context.addMetadata("rawExecutionSucceeded", false);
                    String failureCategory = isTimeoutFailure(error)
                            ? providerTimeoutFailureCategory(context) : providerFailureCategory(context, error);
                    context.addMetadata("structuredOutputFailureCategory", failureCategory);
                    context.addMetadata("securityDecisionParseFailureCategory", failureCategory);
                    context.addMetadata("securityDecisionFallbackReason", "LLM_EXECUTION_FAILED");
                    context.addMetadata("securityDecisionRawExecutionFailureClass", error.getClass().getName());
                    context.addMetadata("securityDecisionRawExecutionFailureMessage", SensitiveValueSanitizer.sanitizeText(error.getMessage()));
                    context.addMetadata("structuredOutputComplete", true);
                    return Mono.just(targetType.cast(parseSecurityDecisionRawResponse("", context)));
                });
    }

    /**
     * Why a call that did not time out gave no decision: the provider stopped at the output limit (its reasoning or
     * thinking may use it up), refused, sent an empty answer, was overloaded, limited the rate or refused the
     * request itself; otherwise the model was unavailable.
     */
    private String providerFailureCategory(ExecutionContext context, Throwable error) {
        Object finish = context != null ? context.getMetadata().get("providerFinishReason") : null;
        String reason = finish != null ? finish.toString().trim().toLowerCase(Locale.ROOT) : "";
        if ("length".equals(reason) || "max_tokens".equals(reason)) {
            return "OUTPUT_TRUNCATED";
        }
        if (CONTEXT_WINDOW_EXCEEDED_FINISH_REASON.equals(reason)) {
            return MODEL_CONTEXT_WINDOW_EXCEEDED;
        }
        if ("refusal".equals(reason) || "content_filter".equals(reason)) {
            return "PROVIDER_REFUSAL";
        }
        Throwable current = error;
        while (current != null) {
            if (current instanceof ModelServerBusyException) {
                return ModelServerBusyException.FAILURE_CATEGORY;
            }
            String message = current.getMessage() != null ? current.getMessage() : "";
            if (message.startsWith(EMPTY_RESPONSE_MESSAGE)) {
                return "EMPTY_RESPONSE";
            }
            Integer status = providerHttpStatus(current);
            if ((status != null && status == PROVIDER_OVERLOADED_STATUS) || message.contains("overloaded_error")) {
                return "PROVIDER_OVERLOADED";
            }
            if (status != null && status == PROVIDER_RATE_LIMITED_STATUS) {
                return "PROVIDER_RATE_LIMITED";
            }
            if ((isA(current, NON_TRANSIENT_AI_EXCEPTION) || providerClientError(current))
                    && (status == null || !RETRYABLE_CLIENT_STATUSES.contains(status))) {
                return "PROVIDER_REQUEST_REJECTED";
            }
            current = current.getCause();
        }
        return "MODEL_UNAVAILABLE";
    }

    private static boolean isModelServerBusy(Throwable error) {
        for (Throwable current = error; current != null; current = current.getCause() != current ? current.getCause() : null) {
            if (current instanceof ModelServerBusyException) {
                return true;
            }
        }
        return false;
    }

    /**
     * A blocking provider call as a Mono, run on the subscribing thread as Mono.fromCallable runs it. When the
     * subscriber has gone before the call ends (its time limit cut it), a failure of the call is no longer anyone's to
     * handle: it is left out instead of being reported as a dropped error.
     */
    private static <T> Mono<T> blockingCall(ExecutionContext context, Callable<T> call) {
        return Mono.create(sink -> {
            AtomicBoolean gone = new AtomicBoolean();
            sink.onCancel(() -> gone.set(true));
            try {
                T value = call.call();
                if (value == null) {
                    sink.success();
                } else {
                    sink.success(value);
                }
            } catch (Throwable failure) {
                if (gone.get()) {
                    log.debug("LLM call ended after its caller stopped waiting - RequestId: {}: {}",
                            context != null ? context.getRequestId() : "unknown", failure.toString());
                } else {
                    sink.error(failure);
                }
            }
        });
    }

    /** The timer of the work the call belongs to, taken from the calling thread when the context has none. */
    private static void rememberCallTimer(ExecutionContext context) {
        if (context != null && context.getModelCallTimer() == null) {
            context.setModelCallTimer(ModelCallTimer.current());
        }
    }

    /**
     * A failed attempt: one that gets no turn at the model server or may pass when sent again is a warning (the call
     * waits in line again or ends as a defined outcome); any other failure is an error.
     */
    private void logCallFailure(String operation, ExecutionContext context, Throwable error) {
        String requestId = context != null ? context.getRequestId() : "unknown";
        if (isModelServerBusy(error)) {
            log.warn("{} got no turn at the model server - RequestId: {}: {}", operation, requestId, error.getMessage());
        } else if (ModelServerSignals.isTimeLimit(error)) {
            log.warn("{} ended at a time limit - RequestId: {}: {}", operation, requestId, error.getMessage());
        } else if (isRetryableProviderFailure(error)) {
            log.warn("{} failed and may pass when sent again - RequestId: {}: {}", operation, requestId,
                    error.getMessage());
        } else if (InfrastructureErrorDiagnostics.isPredictableInfrastructureFailure(error)) {
            log.error("{} failed - RequestId: {} | {}", operation, requestId,
                    InfrastructureErrorDiagnostics.summarize(error));
            log.debug("{} failure trace - RequestId: {}", operation, requestId, error);
        } else {
            log.error("{} failed - RequestId: {}", operation, requestId, error);
        }
    }

    /**
     * Whether a failure is the provider's rate limit, the 429 of the provider's own message anywhere in the
     * chain (a retries-exhausted failure keeps the last attempt as its cause), so that a step that names the failure
     * itself names the limit as this orchestrator does instead of an unavailable model.
     */
    public static boolean providerRateLimited(Throwable error) {
        for (Throwable current = error; current != null; current = current.getCause() != current ? current.getCause() : null) {
            Integer status = providerHttpStatus(current);
            if (status != null && status == PROVIDER_RATE_LIMITED_STATUS) {
                return true;
            }
        }
        return false;
    }

    private static Integer httpStatus(String message) {
        Matcher matcher = HTTP_STATUS.matcher(message != null ? message.trim() : "");
        if (!matcher.find()) {
            return null;
        }
        return Integer.valueOf(matcher.group(1) != null ? matcher.group(1) : matcher.group(2));
    }

    /** Whether the throwable is of the named class or one of its subclasses. */
    private static boolean isA(Throwable throwable, String className) {
        for (Class<?> type = throwable.getClass(); type != null; type = type.getSuperclass()) {
            if (type.getName().equals(className)) {
                return true;
            }
        }
        return false;
    }

    private boolean securityDecisionParsingFallbackApplied(ExecutionContext context) {
        return context != null
                && Boolean.TRUE.equals(context.getMetadata().get("securityDecisionParsingFallbackApplied"));
    }

    private void preserveInitialSecurityDecisionParseFailure(ExecutionContext context) {
        context.addMetadata(
                "securityDecisionInitialRawOutputHash",
                context.getMetadata().get("securityDecisionRawOutputHash"));
        context.addMetadata(
                "securityDecisionInitialRawOutputLength",
                context.getMetadata().get("securityDecisionRawOutputLength"));
        context.addMetadata(
                "securityDecisionInitialParseFailureCategory",
                context.getMetadata().get("securityDecisionParseFailureCategory"));
        context.addMetadata(
                "securityDecisionInitialFallbackAction",
                context.getMetadata().get("securityDecisionFallbackAction"));
        context.addMetadata(
                "securityDecisionInitialFallbackReason",
                context.getMetadata().get("securityDecisionFallbackReason"));
    }

    private void resetSecurityDecisionParseFailure(ExecutionContext context) {
        context.addMetadata("securityDecisionParseFailureCategory", "NONE");
        context.addMetadata("structuredOutputFailureCategory", "NONE");
        context.addMetadata("securityDecisionFallbackAction", null);
        context.addMetadata("securityDecisionFallbackReason", null);
    }

    private SecurityDecisionResponseLite parseSecurityDecisionRawResponse(String rawResponse, ExecutionContext context) {
        PipelineExecutionContext parserContext = new PipelineExecutionContext(
                context != null && context.getRequestId() != null ? context.getRequestId() : "security-decision-raw-guarded");
        if (context != null && context.getMetadata() != null) {
            Object existingFailureCategory = context.getMetadata().get("securityDecisionParseFailureCategory");
            if (existingFailureCategory != null) {
                parserContext.addMetadata("securityDecisionParseFailureCategory", existingFailureCategory);
            }
        }
        SecurityDecisionResponseLite response = securityDecisionOutputParser.parse(rawResponse, parserContext);
        copySecurityDecisionParserMetadata(parserContext, context);
        return response;
    }

    private void copySecurityDecisionParserMetadata(PipelineExecutionContext parserContext, ExecutionContext context) {
        if (parserContext == null || context == null) {
            return;
        }
        for (String key : SECURITY_DECISION_PARSER_METADATA_KEYS) {
            Object value = parserContext.getMetadata(key, Object.class);
            if (value != null) {
                context.addMetadata(key, value);
            }
        }
    }

    /**
     * The call's options: Spring AI's ChatClient merges them over the model's default options, and what Contexa leaves
     * out of its own instance's defaults for the call is taken out of the merged options (ContexaRequestOptionsAdvisor).
     * A call without options of its own carries the prompt's options, else the defaults, with the same fields left out.
     */
    private ChatClient.ChatClientRequestSpec applyExecutionOptions(ChatClient.ChatClientRequestSpec promptSpec,
                                                                   ExecutionContext context,
                                                                   ChatModel selectedModel,
                                                                   Prompt prompt) {

        if (context.getChatOptions() != null) {
            return ProviderAwareChatOptionsFactory.applyOptions(promptSpec,
                    ProviderAwareChatOptionsFactory.normalizeExplicitOptions(context.getChatOptions(), context, selectedModel),
                    selectedModel);
        }

        if (ProviderAwareChatOptionsFactory.requiresProviderSpecificOptions(context, selectedModel)) {
            return ProviderAwareChatOptionsFactory.applyOptions(promptSpec,
                    ProviderAwareChatOptionsFactory.buildRuntimeOptions(context, selectedModel, tieredLLMProperties),
                    selectedModel);
        }

        if (!hasRuntimeOptions(context)) {
            return ProviderAwareChatOptionsFactory.leaveOutOfDefaults(promptSpec,
                    prompt != null ? prompt.getOptions() : null, selectedModel);
        }

        return ProviderAwareChatOptionsFactory.applyOptions(promptSpec,
                ProviderAwareChatOptionsFactory.buildRuntimeOptions(context, selectedModel, tieredLLMProperties),
                selectedModel);
    }

    private ChatResponse executeForChatResponse(ExecutionContext context) {
        long modelSelectionStart = System.currentTimeMillis();
        ChatModel selectedModel = requireSelectedModel(context);
        long modelSelectionMs = System.currentTimeMillis() - modelSelectionStart;
        recordProviderTiming(context, "providerModelSelectionMs", modelSelectionMs);
        recordChatModelClass(context, selectedModel);

        long clientBuildStart = System.currentTimeMillis();
        ChatClient chatClient = buildChatClient(selectedModel, context.getAdvisorEnabled());
        long clientBuildMs = System.currentTimeMillis() - clientBuildStart;
        recordProviderTiming(context, "providerChatClientBuildMs", clientBuildMs);

        long promptSpecStart = System.currentTimeMillis();
        ChatClient.ChatClientRequestSpec promptSpec = preparePromptSpec(chatClient, context, selectedModel);
        long promptSpecPrepareMs = System.currentTimeMillis() - promptSpecStart;
        recordProviderTiming(context, "providerPromptSpecPrepareMs", promptSpecPrepareMs);

        long providerThrottleWaitMs = throttleProviderCall(context, selectedModel);
        ChatResponse chatResponse;
        long providerCallMs;
        // The call waits for its turn at the model server's gate; the provider call limit counts from here on.
        try (ModelServerGate.Permit permit = enterModelServer(context, selectedModel)) {
            long providerCallStart = System.currentTimeMillis();
            try {
                chatResponse = executeProviderCallWithinTimeout(context, selectedModel,
                        inSlot(permit, () -> promptSpec.call().chatResponse()));
            } catch (RuntimeException ex) {
                signalServerLoad(permit, ex);
                chatResponse = resendWithoutRefusedFields(context, selectedModel, chatClient, permit,
                        providerCallStart, ex, spec -> spec.call().chatResponse());
            }
            providerCallMs = System.currentTimeMillis() - providerCallStart;
        }
        recordProviderTiming(context, "providerCallMs", providerCallMs);
        enforceProviderCallTimeout(context, selectedModel, providerCallMs);

        long responseMetadataStart = System.currentTimeMillis();
        captureResponseMetadata(context, selectedModel, chatResponse);
        long responseMetadataMs = System.currentTimeMillis() - responseMetadataStart;
        recordProviderTiming(context, "providerResponseMetadataMs", responseMetadataMs);
        log.info("[UnifiedLLMOrchestrator.timing] requestId={} modelClass={} modelSelectionMs={} chatClientBuildMs={} promptSpecPrepareMs={} providerThrottleWaitMs={} providerCallMs={} responseMetadataMs={}",
                context.getRequestId(),
                selectedModel.getClass().getName(),
                modelSelectionMs,
                clientBuildMs,
                promptSpecPrepareMs,
                providerThrottleWaitMs,
                providerCallMs,
                responseMetadataMs);
        return chatResponse;
    }

    private <T> ResponseEntity<ChatResponse, T> executeForResponseEntity(ExecutionContext context, Class<T> targetType) {
        long modelSelectionStart = System.currentTimeMillis();
        ChatModel selectedModel = requireSelectedModel(context);
        long modelSelectionMs = System.currentTimeMillis() - modelSelectionStart;
        recordProviderTiming(context, "providerModelSelectionMs", modelSelectionMs);
        recordChatModelClass(context, selectedModel);

        long clientBuildStart = System.currentTimeMillis();
        ChatClient chatClient = buildChatClient(selectedModel, context.getAdvisorEnabled());
        long clientBuildMs = System.currentTimeMillis() - clientBuildStart;
        recordProviderTiming(context, "providerChatClientBuildMs", clientBuildMs);

        long promptSpecStart = System.currentTimeMillis();
        ChatClient.ChatClientRequestSpec promptSpec = preparePromptSpec(chatClient, context, selectedModel);
        long promptSpecPrepareMs = System.currentTimeMillis() - promptSpecStart;
        recordProviderTiming(context, "providerPromptSpecPrepareMs", promptSpecPrepareMs);

        long providerThrottleWaitMs = throttleProviderCall(context, selectedModel);
        ResponseEntity<ChatResponse, T> responseEntity;
        long providerCallMs;
        // The call waits for its turn at the model server's gate; the provider call limit counts from here on.
        try (ModelServerGate.Permit permit = enterModelServer(context, selectedModel)) {
            long providerCallStart = System.currentTimeMillis();
            try {
                responseEntity = executeProviderCallWithinTimeout(context, selectedModel,
                        inSlot(permit, () -> promptSpec.call().responseEntity(targetType)));
            } catch (RuntimeException ex) {
                signalServerLoad(permit, ex);
                responseEntity = resendWithoutRefusedFields(context, selectedModel, chatClient, permit,
                        providerCallStart, ex, spec -> spec.call().responseEntity(targetType));
            }
            providerCallMs = System.currentTimeMillis() - providerCallStart;
        }
        recordProviderTiming(context, "providerCallMs", providerCallMs);
        enforceProviderCallTimeout(context, selectedModel, providerCallMs);

        long responseMetadataStart = System.currentTimeMillis();
        captureResponseMetadata(context, selectedModel, responseEntity.getResponse());
        long responseMetadataMs = System.currentTimeMillis() - responseMetadataStart;
        recordProviderTiming(context, "providerResponseMetadataMs", responseMetadataMs);
        log.info("[UnifiedLLMOrchestrator.timing] requestId={} targetType={} modelClass={} modelSelectionMs={} chatClientBuildMs={} promptSpecPrepareMs={} providerThrottleWaitMs={} providerCallMs={} responseMetadataMs={}",
                context.getRequestId(),
                targetType != null ? targetType.getName() : "unknown",
                selectedModel.getClass().getName(),
                modelSelectionMs,
                clientBuildMs,
                promptSpecPrepareMs,
                providerThrottleWaitMs,
                providerCallMs,
                responseMetadataMs);
        return responseEntity;
    }

    /**
     * A request the provider refused (an HTTP 4xx other than a timeout, a conflict or a rate limit) for a
     * thinking or sampling field it carried is sent once more without that field, within what is left of the call's
     * time limit, and the field is left out of the model's later requests. A refusal of anything else, a second refusal
     * on the same call or no time left fails as before; a resend that fails keeps nothing.
     */
    private <T> T resendWithoutRefusedFields(
            ExecutionContext context,
            ChatModel selectedModel,
            ChatClient chatClient,
            ModelServerGate.Permit permit,
            long providerCallStart,
            RuntimeException failure,
            Function<ChatClient.ChatClientRequestSpec, T> call) {
        Set<String> groups = context != null && refusedRequest(failure)
                && !Boolean.TRUE.equals(context.getMetadata().get(REFUSAL_RESENT))
                ? AnthropicThinkingOptions.refusedFieldGroups(context, providerMessages(failure))
                : Set.of();
        long timeoutMs = providerCallTimeoutMs(context);
        long remainingMs = timeoutMs > 0L ? timeoutMs - (System.currentTimeMillis() - providerCallStart) : 0L;
        if (groups.isEmpty() || (timeoutMs > 0L && remainingMs <= 0L)) {
            recordProviderFailure(context, selectedModel, System.currentTimeMillis() - providerCallStart, failure);
            throw failure;
        }
        context.addMetadata(REFUSAL_RESENT, true);
        log.warn("[UnifiedLLMOrchestrator] The provider refused the {} field(s) of the request; sending it once more"
                + " without them - RequestId: {}", groups, context.getRequestId());
        AnthropicThinkingOptions.Resend resend = AnthropicThinkingOptions.beginResend(context, groups);
        try {
            ChatClient.ChatClientRequestSpec promptSpec = preparePromptSpec(chatClient, context, selectedModel);
            T result = callProviderWithin(selectedModel, inSlot(permit, () -> call.apply(promptSpec)), remainingMs);
            AnthropicThinkingOptions.confirmResend(resend, SensitiveValueSanitizer.sanitizeText(failure.getMessage()));
            return result;
        } catch (RuntimeException resendFailure) {
            AnthropicThinkingOptions.abandonResend(resend);
            recordProviderFailure(context, selectedModel, System.currentTimeMillis() - providerCallStart, resendFailure);
            throw resendFailure;
        }
    }

    /**
     * Whether the provider refused the request itself: a non-transient HTTP 4xx other than 408, 409 or 429, as Spring AI
     * reports it for a model on its own HTTP client (Ollama) or as the provider's SDK does (Anthropic, OpenAI).
     */
    private static boolean refusedRequest(Throwable error) {
        Throwable current = error;
        while (current != null) {
            if (isA(current, NON_TRANSIENT_AI_EXCEPTION)) {
                Matcher matcher = PROVIDER_STATUS.matcher(current.getMessage() != null ? current.getMessage().trim() : "");
                Integer status = matcher.find() ? Integer.valueOf(matcher.group(1)) : null;
                return status == null || (status >= 400 && status < 500 && !RETRYABLE_CLIENT_STATUSES.contains(status));
            }
            Integer providerStatus = ProviderChatModelSupports.providerStatus(current);
            if (providerStatus != null) {
                return providerStatus >= 400 && providerStatus < 500 && !RETRYABLE_CLIENT_STATUSES.contains(providerStatus);
            }
            current = current.getCause() != current ? current.getCause() : null;
        }
        return false;
    }

    /** Whether the failure is the provider SDK's own error for a refused request (an HTTP 4xx). */
    private static boolean providerClientError(Throwable error) {
        Integer status = ProviderChatModelSupports.providerStatus(error);
        return status != null && status >= 400 && status < 500;
    }

    /** The HTTP status of a provider failure: the provider SDK's own error's, else the one its message names. */
    private static Integer providerHttpStatus(Throwable error) {
        Integer status = ProviderChatModelSupports.providerStatus(error);
        return status != null ? status : httpStatus(error.getMessage());
    }

    private static String providerMessages(Throwable error) {
        StringBuilder messages = new StringBuilder();
        Throwable current = error;
        while (current != null) {
            if (current.getMessage() != null) {
                messages.append(current.getMessage()).append('\n');
            }
            current = current.getCause() != current ? current.getCause() : null;
        }
        return messages.toString();
    }

    private <T> T executeProviderCallWithinTimeout(
            ExecutionContext context,
            ChatModel selectedModel,
            Callable<T> providerCall) {
        long timeoutMs = providerCallTimeoutMs(context);
        if (context != null && timeoutMs > 0L) {
            context.addMetadata("providerCallTimeoutMs", timeoutMs);
        }
        return callProviderWithin(selectedModel, providerCall, timeoutMs);
    }

    /**
     * The provider call, on its own executor and bounded by the time limit when there is one. At the limit the call is
     * cut: its thread is interrupted, which closes a Reactor Netty connection, and its HTTP calls are cancelled, which
     * closes the OkHttp connection an SDK (Anthropic's, OpenAI's) sends over, so the provider stops writing an
     * answer nobody waits for.
     */
    private <T> T callProviderWithin(ChatModel selectedModel, Callable<T> providerCall, long timeoutMs) {
        if (timeoutMs <= 0L) {
            return callProviderDirectly(providerCall);
        }
        // The call runs as a model call of Contexa: a model client's own retry stops at once for an unreachable server.
        ModelCall modelCall = new ModelCall();
        Future<T> future = ProviderCallPool.EXECUTOR.submit(() -> ModelCallScope.call(modelCall, providerCall));
        try {
            return future.get(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (TimeoutException ex) {
            modelCall.cut();
            future.cancel(true);
            throw new ProviderCallTimeoutException(providerTimeoutMessage(selectedModel, timeoutMs), ex);
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            modelCall.cut();
            future.cancel(true);
            throw new ProviderCallTimeoutException("LLM provider call interrupted: model=" + providerModelName(selectedModel), ex);
        } catch (ExecutionException ex) {
            throw unwrapProviderExecutionException(ex);
        }
    }

    private <T> T callProviderDirectly(Callable<T> providerCall) {
        try {
            return ModelCallScope.call(providerCall);
        } catch (RuntimeException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new IllegalStateException("LLM provider call failed", ex);
        }
    }

    private RuntimeException unwrapProviderExecutionException(ExecutionException ex) {
        Throwable cause = ex.getCause();
        if (cause instanceof RuntimeException runtimeException) {
            return runtimeException;
        }
        if (cause instanceof Error error) {
            throw error;
        }
        return new IllegalStateException("LLM provider call failed", cause);
    }

    private String providerTimeoutMessage(ChatModel selectedModel, long timeoutMs) {
        return "LLM provider call exceeded timeout before completion: " + timeoutMs + "ms, model=" + providerModelName(selectedModel);
    }

    private String providerModelName(ChatModel selectedModel) {
        return selectedModel != null ? selectedModel.getClass().getName() : "unknown";
    }

    private void recordProviderTiming(ExecutionContext context, String key, long elapsedMs) {
        if (context != null && key != null) {
            context.addMetadata(key, elapsedMs);
        }
    }

    private void recordChatModelClass(ExecutionContext context, ChatModel selectedModel) {
        if (context != null && selectedModel != null) {
            context.addMetadata("chatModelClass", selectedModel.getClass().getName());
        }
    }

    /**
     * Waits for the call's turn at the gate of the model's server, without counting the wait against the limits
     * of the work's timer and at most until its deadline; null when the call passes no gate.
     */
    private ModelServerGate.Permit enterModelServer(ExecutionContext context, ChatModel selectedModel) {
        ModelServerGates gates = modelServerGates;
        ModelServerGate gate = gates != null ? gates.gateFor(selectedModel, CallKind.CHAT) : null;
        if (gate == null) {
            return null;
        }
        ModelCallTimer timer = context != null ? context.getModelCallTimer() : null;
        if (context != null) {
            context.addMetadata(MODEL_SERVER, gate.server().key());
        }
        try {
            ModelServerGate.Permit permit = gate.enter(CallKind.CHAT, chatModelName(context, selectedModel),
                    gates.maxWaitMs(timer), timer);
            if (context != null) {
                Long waitedBefore = metadataLong(context.getMetadata().get(MODEL_SERVER_WAIT_MS));
                context.addMetadata(MODEL_SERVER_WAIT_MS,
                        (waitedBefore != null ? waitedBefore : 0L) + permit.waitedMillis());
            }
            return permit;
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new ProviderCallTimeoutException("LLM provider call interrupted while waiting for model server "
                    + gate.server().key(), ex);
        }
    }

    /**
     * The provider call with the call's slot held on the thread that runs it, so that a tool or an advisor calling
     * the same server inside it goes in under that slot instead of waiting for one.
     */
    private static <T> Callable<T> inSlot(ModelServerGate.Permit permit, Callable<T> providerCall) {
        return permit != null ? permit.scope(providerCall) : providerCall;
    }

    /** A failure that may pass when sent again closes the server for a while: the retry waits in line. */
    private void signalServerLoad(ModelServerGate.Permit permit, Throwable failure) {
        if (permit != null && isRetryableProviderFailure(failure)) {
            permit.overloaded();
        }
    }

    /** The model the call asks the server for: the one the selection chose, else the model's default. */
    private static String chatModelName(ExecutionContext context, ChatModel selectedModel) {
        String selected = ProviderAwareChatOptionsFactory.resolveSelectedModelId(context);
        if (selected != null && !selected.isBlank()) {
            return selected;
        }
        ChatOptions defaults = selectedModel != null ? selectedModel.getOptions() : null;
        if (defaults != null && defaults.getModel() != null && !defaults.getModel().isBlank()) {
            return defaults.getModel();
        }
        return selectedModel != null ? selectedModel.getClass().getName() : null;
    }

    private void enforceProviderCallTimeout(ExecutionContext context, ChatModel selectedModel, long providerCallMs) {
        long timeoutMs = providerCallTimeoutMs(context);
        if (timeoutMs <= 0L) {
            return;
        }
        if (context != null) {
            context.addMetadata("providerCallTimeoutMs", timeoutMs);
        }
        if (providerCallMs <= timeoutMs) {
            return;
        }
        if (context != null) {
            context.addMetadata("providerCallExceededTimeout", true);
            context.addMetadata("providerCallFailureCategory", "PROVIDER_CALL_TIMEOUT");
            context.addMetadata("decisionFailureCategory", "PROVIDER_CALL_TIMEOUT");
            context.addMetadata("structuredOutputFailureCategory", "PROVIDER_CALL_TIMEOUT");
            context.addMetadata("securityDecisionParseFailureCategory", "PROVIDER_CALL_TIMEOUT");
        }
        String modelName = selectedModel != null ? selectedModel.getClass().getName() : "unknown";
        throw new ProviderCallTimeoutException("LLM provider call exceeded timeout: "
                + providerCallMs + "ms > " + timeoutMs + "ms, model=" + modelName);
    }

    private void recordProviderFailure(
            ExecutionContext context,
            ChatModel selectedModel,
            long providerCallMs,
            RuntimeException error) {
        recordProviderTiming(context, "providerCallMs", providerCallMs);
        if (context == null) {
            return;
        }
        String failureCategory = isTimeoutFailure(error) ? "PROVIDER_CALL_TIMEOUT" : "PROVIDER_CALL_FAILED";
        context.addMetadata("providerCallFailed", true);
        context.addMetadata("providerCallFailureCategory", failureCategory);
        context.addMetadata("providerCallFailureClass", error.getClass().getName());
        context.addMetadata("providerCallFailureMessage", SensitiveValueSanitizer.sanitizeText(error.getMessage()));
        context.addMetadata("providerCallTimeoutMs", providerCallTimeoutMs(context));
        if ("PROVIDER_CALL_TIMEOUT".equals(failureCategory)) {
            context.addMetadata("providerCallExceededTimeout", true);
            context.addMetadata("decisionFailureCategory", "PROVIDER_CALL_TIMEOUT");
            context.addMetadata("structuredOutputFailureCategory", "PROVIDER_CALL_TIMEOUT");
            context.addMetadata("securityDecisionParseFailureCategory", "PROVIDER_CALL_TIMEOUT");
        }
    }

    /** The platform's provider call limit, lowered to the calling layer's model call limit when it sets one. */
    private long providerCallTimeoutMs(ExecutionContext context) {
        long platformMs = providerCallTimeoutMs();
        long layerMs = context != null && context.getMetadata() != null
                && context.getMetadata().get(ExecutionContext.CALL_TIMEOUT_MS) instanceof Number number
                ? number.longValue()
                : 0L;
        if (layerMs <= 0L) {
            return platformMs;
        }
        return platformMs <= 0L ? layerMs : Math.min(platformMs, layerMs);
    }

    private long providerCallTimeoutMs() {
        return securityPlaneProperties != null && securityPlaneProperties.getLlmTimeout() != null
                ? Math.max(0L, securityPlaneProperties.getLlmTimeout().getProviderCallTimeoutMs())
                : 0L;
    }

    private boolean isTimeoutFailure(Throwable error) {
        Throwable current = error;
        while (current != null) {
            if (current instanceof TimeoutException || current instanceof ProviderCallTimeoutException) {
                return true;
            }
            String name = current.getClass().getName();
            String message = current.getMessage();
            if ((name != null && name.toLowerCase(Locale.ROOT).contains("timeout"))
                    || (message != null && message.toLowerCase(Locale.ROOT).contains("timeout"))
                    || (message != null && message.toLowerCase(Locale.ROOT).contains("timed out"))) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private String providerTimeoutFailureCategory(ExecutionContext context) {
        if (context != null && context.getMetadata() != null) {
            Object category = context.getMetadata().get("providerCallFailureCategory");
            if (category != null && !category.toString().isBlank()) {
                return category.toString();
            }
        }
        return "PROVIDER_CALL_TIMEOUT";
    }
    private boolean isOpenAiModel(ExecutionContext context, ChatModel selectedModel) {
        if (selectedModel != null) {
            String modelClassName = selectedModel.getClass().getName().toLowerCase(Locale.ROOT);
            if (modelClassName.contains("openai")) {
                return true;
            }
        }
        if (context != null && context.getMetadata() != null) {
            Object provider = context.getMetadata().get("selectedModelProvider");
            if (provider != null && provider.toString().toLowerCase(Locale.ROOT).contains("openai")) {
                return true;
            }
            Object modelId = context.getMetadata().get("selectedModelId");
            String normalizedModelId = modelId != null ? modelId.toString().toLowerCase(Locale.ROOT) : null;
            return normalizedModelId != null
                    && (normalizedModelId.startsWith("gpt-")
                    || normalizedModelId.startsWith("o1")
                    || normalizedModelId.startsWith("o3")
                    || normalizedModelId.startsWith("o4"));
        }
        return false;
    }

    /** Attaches an optional {@link LlmBudgetGuard} enforced before every provider chat invocation. */
    public void setLlmBudgetGuard(LlmBudgetGuard llmBudgetGuard) {
        this.llmBudgetGuard = llmBudgetGuard;
    }

    /** Configures default estimated tokens and micro-dollars reserved per call when the budget guard is active. */
    public void setLlmBudgetDefaults(long estimatedTokens, long estimatedMicroDollars) {
        this.llmBudgetEstimatedTokens = Math.max(0L, estimatedTokens);
        this.llmBudgetEstimatedMicroDollars = Math.max(0L, estimatedMicroDollars);
    }

    private void checkLlmBudget(ExecutionContext context) {
        LlmBudgetGuard guard = this.llmBudgetGuard;
        if (guard == null || !guard.isEnabled()) {
            return;
        }
        String scope = "global";
        if (context != null && context.getMetadata() != null) {
            Object tenant = context.getMetadata().get("tenantId");
            if (tenant != null && !tenant.toString().isBlank()) {
                scope = tenant.toString().trim();
            }
        }
        LlmBudgetGuard.Permit permit = guard.tryAcquire(scope, llmBudgetEstimatedTokens, llmBudgetEstimatedMicroDollars);
        if (!permit.admitted()) {
            if (context != null) {
                context.addMetadata("llmBudgetExceeded", true);
                context.addMetadata("llmBudgetWindow", permit.exceededWindow());
            }
            throw new ModelServerBusyException("llm-budget",
                    "LLM budget exceeded (" + permit.exceededWindow() + ": " + permit.currentUsage() + "/" + permit.limit() + ")");
        }
    }

    private long throttleProviderCall(ExecutionContext context, ChatModel selectedModel) {
        checkLlmBudget(context);
        LlmProviderThrottleSettings settings = securityPlaneProperties != null
                ? securityPlaneProperties.getLlmProviderThrottle()
                : null;
        if (settings == null || !settings.isEnabled()) {
            if (context != null) {
                context.addMetadata("providerThrottleEnabled", false);
            }
            return 0L;
        }
        if (settings.isOpenAiOnly() && !isOpenAiModel(context, selectedModel)) {
            if (context != null) {
                context.addMetadata("providerThrottleEnabled", false);
                context.addMetadata("providerThrottleSkippedReason", "NON_OPENAI_MODEL");
            }
            return 0L;
        }
        int requestsPerMinute = Math.max(0, settings.getRequestsPerMinute());
        int tokensPerMinute = Math.max(0, settings.getTokensPerMinute());
        if (requestsPerMinute <= 0 && tokensPerMinute <= 0) {
            if (context != null) {
                context.addMetadata("providerThrottleEnabled", false);
                context.addMetadata("providerThrottleSkippedReason", "NO_LIMIT_CONFIGURED");
            }
            return 0L;
        }

        int estimatedTokens = estimateProviderThrottleTokens(context, settings);
        long start = System.currentTimeMillis();
        try {
            providerThrottle.acquire(
                    requestsPerMinute,
                    tokensPerMinute,
                    Math.max(0, settings.getMaxBurstRequests()),
                    Math.max(0, settings.getMaxBurstTokens()),
                    estimatedTokens,
                    Math.max(0L, settings.getMaxWaitMs()));
        } catch (InterruptedException ex) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for LLM provider throttle", ex);
        }
        long waitMs = System.currentTimeMillis() - start;
        if (context != null) {
            context.addMetadata("providerThrottleEnabled", true);
            context.addMetadata("providerThrottleWaitMs", waitMs);
            context.addMetadata("providerThrottleEstimatedTokens", estimatedTokens);
            context.addMetadata("providerThrottleRequestsPerMinute", requestsPerMinute);
            context.addMetadata("providerThrottleTokensPerMinute", tokensPerMinute);
            context.addMetadata("providerThrottleMaxWaitMs", settings.getMaxWaitMs());
        }
        return waitMs;
    }

    private int estimateProviderThrottleTokens(ExecutionContext context, LlmProviderThrottleSettings settings) {
        long promptTokens = firstMetadataLong(context,
                "estimatedTotalTokens",
                "actualPromptTokens",
                "layer1ActualPromptTokens",
                "budgetEstimatedTotalTokens",
                "totalPromptEstimatedTokens",
                "userPromptEstimatedTokens");
        if (promptTokens <= 0L) {
            promptTokens = estimatePromptTextTokens(context);
        }
        long outputTokens = settings != null ? Math.max(0, settings.getEstimatedOutputTokens()) : 0L;
        long total = Math.max(1L, promptTokens + outputTokens);
        return total > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) total;
    }

    private long estimatePromptTextTokens(ExecutionContext context) {
        if (context == null || context.getPrompt() == null || context.getPrompt().getContents() == null) {
            return 1L;
        }
        return Math.max(1L, (context.getPrompt().getContents().length() + 3L) / 4L);
    }

    private long firstMetadataLong(ExecutionContext context, String... keys) {
        if (context == null || context.getMetadata() == null || keys == null) {
            return 0L;
        }
        for (String key : keys) {
            Object value = context.getMetadata().get(key);
            Long parsed = metadataLong(value);
            if (parsed != null && parsed > 0L) {
                return parsed;
            }
        }
        return 0L;
    }

    private Long metadataLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        if (value == null) {
            return null;
        }
        try {
            return Math.round(Double.parseDouble(value.toString()));
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static final class ProviderThrottle {

        private double availableRequests;
        private double availableTokens;
        private long lastRefillNanos;
        private boolean initialized;
        /** Guards the bucket state above; a reentrant lock so a waiting virtual thread unmounts instead of pinning. */
        private final ReentrantLock lock = new ReentrantLock();
        private final Condition refilled = lock.newCondition();

        void acquire(
                int requestsPerMinute,
                int tokensPerMinute,
                int maxBurstRequests,
                int maxBurstTokens,
                int estimatedTokens,
                long maxWaitMs) throws InterruptedException {
            lock.lock();
            try {
                int requiredTokens = Math.max(1, estimatedTokens);
                int requestCapacity = requestsPerMinute > 0
                        ? Math.max(1, maxBurstRequests > 0 ? maxBurstRequests : requestsPerMinute)
                        : 0;
                int tokenCapacity = tokensPerMinute > 0
                        ? Math.max(requiredTokens, maxBurstTokens > 0 ? maxBurstTokens : tokensPerMinute)
                        : 0;
                long deadlineNanos = maxWaitMs > 0L
                        ? System.nanoTime() + maxWaitMs * 1_000_000L
                        : Long.MAX_VALUE;

                while (true) {
                    refill(requestsPerMinute, tokensPerMinute, requestCapacity, tokenCapacity);
                    boolean requestReady = requestsPerMinute <= 0 || availableRequests >= 1.0d;
                    boolean tokenReady = tokensPerMinute <= 0 || availableTokens >= requiredTokens;
                    if (requestReady && tokenReady) {
                        if (requestsPerMinute > 0) {
                            availableRequests -= 1.0d;
                        }
                        if (tokensPerMinute > 0) {
                            availableTokens -= requiredTokens;
                        }
                        return;
                    }

                    long waitNanos = waitNanos(
                            requestsPerMinute,
                            tokensPerMinute,
                            requiredTokens,
                            requestReady,
                            tokenReady);
                    long now = System.nanoTime();
                    if (now + waitNanos > deadlineNanos) {
                        throw new IllegalStateException("LLM provider throttle wait exceeded");
                    }
                    long waitMs = Math.max(1L, Math.min(250L, waitNanos / 1_000_000L));
                    refilled.await(waitMs, TimeUnit.MILLISECONDS);
                }
            } finally {
                lock.unlock();
            }
        }

        private void refill(int requestsPerMinute, int tokensPerMinute, int requestCapacity, int tokenCapacity) {
            long now = System.nanoTime();
            if (!initialized) {
                initialized = true;
                lastRefillNanos = now;
                availableRequests = requestCapacity;
                availableTokens = tokenCapacity;
                return;
            }
            double elapsedMinutes = (now - lastRefillNanos) / 60_000_000_000.0d;
            if (elapsedMinutes <= 0.0d) {
                return;
            }
            lastRefillNanos = now;
            if (requestsPerMinute > 0) {
                availableRequests = Math.min(requestCapacity, availableRequests + elapsedMinutes * requestsPerMinute);
            }
            if (tokensPerMinute > 0) {
                availableTokens = Math.min(tokenCapacity, availableTokens + elapsedMinutes * tokensPerMinute);
            }
        }

        private long waitNanos(
                int requestsPerMinute,
                int tokensPerMinute,
                int requiredTokens,
                boolean requestReady,
                boolean tokenReady) {
            double waitMinutes = 0.0d;
            if (!requestReady && requestsPerMinute > 0) {
                waitMinutes = Math.max(waitMinutes, (1.0d - availableRequests) / requestsPerMinute);
            }
            if (!tokenReady && tokensPerMinute > 0) {
                waitMinutes = Math.max(waitMinutes, (requiredTokens - availableTokens) / tokensPerMinute);
            }
            return Math.max(1_000_000L, Math.round(waitMinutes * 60_000_000_000.0d));
        }
    }
    private static final class ProviderCallTimeoutException extends RuntimeException {
        private ProviderCallTimeoutException(String message) {
            super(message);
        }

        private ProviderCallTimeoutException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    private ChatModel requireSelectedModel(ExecutionContext context) {
        ChatModel selectedModel = modelSelectionStrategy.selectModel(context);
        if (selectedModel == null) {
            throw new IllegalStateException(
                    "No LLM model configured. " +
                            "Add at least one Spring AI chat provider starter to the application dependencies, configure the matching provider under spring.ai.*, and ensure a ChatModel bean is available to CONTEXA.");
        }
        ProviderAwareChatOptionsFactory.checkModelDefaultOptions(selectedModel);
        return selectedModel;
    }

    private ChatClient.ChatClientRequestSpec preparePromptSpec(ChatClient chatClient,
                                                               ExecutionContext context,
                                                               ChatModel selectedModel) {
        ProviderAwareChatOptionsFactory.checkModelDefaultOptions(selectedModel);
        Prompt prompt = ProviderAwareChatOptionsFactory.normalizePromptOptions(context.getPrompt(), context, selectedModel);
        ChatClient.ChatClientRequestSpec promptSpec = chatClient.prompt(prompt);
        promptSpec = applyAdvisorConfiguration(promptSpec, context);
        promptSpec = applyExecutionOptions(promptSpec, context, selectedModel, prompt);

        if (Boolean.TRUE.equals(context.getToolExecutionEnabled())) {
            if (context.getToolCallbacks() != null && !context.getToolCallbacks().isEmpty()) {
                promptSpec = promptSpec.tools(context.getToolCallbacks());
            } else if (context.getToolProviders() != null && !context.getToolProviders().isEmpty()) {
                promptSpec = promptSpec.tools(context.getToolProviders().toArray());
            }
        }
        return promptSpec;
    }

    private ChatClient.ChatClientRequestSpec applyAdvisorConfiguration(ChatClient.ChatClientRequestSpec promptSpec,
                                                                      ExecutionContext context) {
        if (context == null) {
            return promptSpec;
        }
        if (Boolean.TRUE.equals(context.getToolCallsLeftToCaller())) {
            promptSpec = promptSpec.advisors(AdvisorParams.toolCallingAdvisorAutoRegister(false));
        }

        boolean advisorEnabled = isAdvisorEnabled(context);
        if (advisorEnabled && context.getMetadata() != null
                && context.getMetadata().get(LlmObservationContext.CONTEXT_KEY)
                        instanceof LlmObservationContext observation) {
            promptSpec = promptSpec.advisors(spec -> spec.param(LlmObservationContext.CONTEXT_KEY, observation));
        }
        boolean nativeStructuredOutput = resolveStructuredOutputMode(context) == StructuredOutputMode.NATIVE_STRUCTURED;
        String eventUserId = context.getUserId();
        String eventSessionId = context.getSessionId();
        boolean shouldApplyRuntimeAdvisorParams = nativeStructuredOutput
                || (advisorEnabled && ((eventUserId != null && !eventUserId.isEmpty())
                || (eventSessionId != null && !eventSessionId.isEmpty())));
        if (shouldApplyRuntimeAdvisorParams) {
            promptSpec = promptSpec.advisors(spec -> {
                if (advisorEnabled && eventUserId != null && !eventUserId.isEmpty()) {
                    spec.param("event.userId", eventUserId);
                }
                if (advisorEnabled && eventSessionId != null && !eventSessionId.isEmpty()) {
                    spec.param("event.sessionId", eventSessionId);
                }
                if (nativeStructuredOutput) {
                    AdvisorParams.ENABLE_NATIVE_STRUCTURED_OUTPUT.accept(spec);
                }
            });
        }

        if (context.getAdvisors() != null && !context.getAdvisors().isEmpty()) {
            promptSpec = promptSpec.advisors(context.getAdvisors());
        }
        return promptSpec;
    }

    private StructuredOutputMode resolveStructuredOutputMode(ExecutionContext context) {
        if (context == null || context.getMetadata() == null) {
            return StructuredOutputMode.LEGACY_RAW;
        }
        return StructuredOutputMode.fromValue(
                context.getMetadata().get("structuredOutputMode"),
                StructuredOutputMode.LEGACY_RAW);
    }

    /**
     * The answer text. A provider that returns its thinking as generations before the answer (Anthropic's thinking
     * blocks, which carry their signature, and redacted ones, which carry their data) has its answer in the other
     * generations, and with thinking alone (the output limit stopped it before the answer) no answer came back.
     */
    private String extractResponseText(ChatResponse chatResponse) {
        if (chatResponse == null || chatResponse.getResult() == null || chatResponse.getResult().getOutput() == null) {
            return null;
        }
        StringBuilder answer = new StringBuilder();
        boolean answered = false;
        boolean thought = false;
        for (Generation generation : chatResponse.getResults()) {
            AssistantMessage output = generation != null ? generation.getOutput() : null;
            if (output == null) {
                continue;
            }
            if (isThinking(output)) {
                thought = true;
                continue;
            }
            answered = true;
            if (output.getText() != null) {
                answer.append(output.getText());
            }
        }
        if (!thought) {
            return chatResponse.getResult().getOutput().getText();
        }
        return answered ? answer.toString() : null;
    }

    private static boolean isThinking(AssistantMessage output) {
        return ThinkingGenerationAdvisor.isThinking(output);
    }

    private void captureResponseMetadata(ExecutionContext context, ChatModel selectedModel, ChatResponse chatResponse) {
        if (context == null) {
            return;
        }
        if (chatResponse == null) {
            context.addMetadata("actualTokenUsageAvailable", false);
            return;
        }

        // The finish reason of the answer: a cut at the output limit or a refusal is told apart when no decision came.
        String finishReason = answerFinishReason(chatResponse);
        if (finishReason != null) {
            context.addMetadata("providerFinishReason", finishReason);
        }
        ChatResponseMetadata metadata = chatResponse.getMetadata();
        if (metadata == null) {
            context.addMetadata("actualTokenUsageAvailable", false);
            return;
        }

        if (metadata.getId() != null && !metadata.getId().isBlank()) {
            context.addMetadata("providerResponseId", metadata.getId());
        }
        String providerModel = metadata.getModel();
        if (providerModel == null || providerModel.isBlank()) {
            providerModel = ProviderAwareChatOptionsFactory.resolveSelectedModelId(context);
        }
        if ((providerModel == null || providerModel.isBlank()) && selectedModel != null) {
            providerModel = selectedModel.getClass().getSimpleName();
        }
        if (providerModel != null && !providerModel.isBlank()) {
            context.addMetadata("providerResponseModel", providerModel);
        }

        Usage usage = metadata.getUsage();
        // Every input token, as OpenAI counts them (Anthropic counts its prompt cache reads and writes apart).
        Integer promptTokens = ProviderUsage.promptTokens(usage);
        Integer completionTokens = usage != null ? usage.getCompletionTokens() : null;
        Integer totalTokens = ProviderUsage.totalTokens(usage);
        Integer cacheWrites = ProviderUsage.cacheWriteTokens(usage);
        if (cacheWrites != null) {
            context.addMetadata("cacheWritePromptTokens", cacheWrites);
        }
        Integer reasoningTokens = ProviderUsage.reasoningTokens(usage);
        if (reasoningTokens != null) {
            context.addMetadata("reasoningTokens", reasoningTokens);
        }
        boolean usageAvailable = promptTokens != null || completionTokens != null || totalTokens != null;
        context.addMetadata("actualTokenUsageAvailable", usageAvailable);
        if (promptTokens != null) {
            context.addMetadata("actualPromptTokens", promptTokens);
            recordProviderTruncation(context, promptTokens);
        }
        if (completionTokens != null) {
            context.addMetadata("actualCompletionTokens", completionTokens);
        }
        if (totalTokens != null) {
            context.addMetadata("actualTotalTokens", totalTokens);
        }

        // A provider that reports no cached token count leaves the hit unknown, so no hit value is recorded.
        Integer cachedPromptTokens = extractCachedPromptTokens(metadata, usage);
        if (cachedPromptTokens != null) {
            context.addMetadata("cachedPromptTokens", cachedPromptTokens);
            context.addMetadata("promptCacheHit", cachedPromptTokens > 0);
        }
    }

    /**
     * A model server that read its whole context as input cut the prompt to fit it (Ollama keeps the last tokens
     * and drops the front, the system text first): the answer was given on part of the prompt. It is recorded on the
     * call so the decision's record shows it.
     */
    static void recordProviderTruncation(ExecutionContext context, int promptTokens) {
        Object asked = context.getMetadata().get(ExecutionContext.PROVIDER_CONTEXT_LENGTH);
        if (asked instanceof Number contextLength && promptTokens >= contextLength.intValue()) {
            context.addMetadata(ExecutionContext.PROMPT_TRUNCATED_BY_PROVIDER, true);
            log.error("[UnifiedLLMOrchestrator] The model server read {} input tokens, its whole context of {}: the prompt"
                    + " was cut and the answer covers part of it", promptTokens, contextLength);
        }
    }

    private Integer extractCachedPromptTokens(ChatResponseMetadata metadata, Usage usage) {
        Integer fromUsage = ProviderUsage.cachedPromptTokens(usage);
        if (fromUsage != null) {
            return fromUsage;
        }
        if (metadata == null) {
            return null;
        }
        for (Map.Entry<String, Object> entry : metadata.entrySet()) {
            String key = entry.getKey() != null ? entry.getKey().toLowerCase(Locale.ROOT) : "";
            if (entry.getValue() instanceof Number number) {
                // A number under another name (a creation time, an evaluation count) is no cached token count.
                if (key.contains("cached")) {
                    return number.intValue();
                }
                continue;
            }
            Integer extracted = extractCachedPromptTokensFromUnknown(entry.getValue());
            if (extracted != null) {
                return extracted;
            }
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    private Integer extractCachedPromptTokensFromUnknown(Object source) {
        if (source == null) {
            return null;
        }
        if (source instanceof Number number) {
            return number.intValue();
        }
        if (source instanceof Map<?, ?> map) {
            for (String key : List.of("cached_tokens", "cachedTokens")) {
                Object value = map.get(key);
                if (value instanceof Number number) {
                    return number.intValue();
                }
            }
            Object nested = map.get("prompt_tokens_details");
            Integer nestedCached = extractCachedPromptTokensFromUnknown(nested);
            if (nestedCached != null) {
                return nestedCached;
            }
            nested = map.get("promptTokensDetails");
            return extractCachedPromptTokensFromUnknown(nested);
        }
        try {
            Object promptTokensDetails = source.getClass().getMethod("promptTokensDetails").invoke(source);
            Integer cached = extractCachedPromptTokensFromUnknown(promptTokensDetails);
            if (cached != null) {
                return cached;
            }
        } catch (Exception ignored) {
        }
        try {
            Object promptTokensDetails = source.getClass().getMethod("getPromptTokensDetails").invoke(source);
            Integer cached = extractCachedPromptTokensFromUnknown(promptTokensDetails);
            if (cached != null) {
                return cached;
            }
        } catch (Exception ignored) {
        }
        for (String methodName : List.of("cachedTokens", "getCachedTokens", "cacheReadInputTokens")) {
            try {
                Object value = source.getClass().getMethod(methodName).invoke(source);
                if (value instanceof Number number) {
                    return number.intValue();
                }
            } catch (Exception ignored) {
            }
        }
        return null;
    }

    /** The finish reason of the answer generation (a thinking generation comes first), else of the first one. */
    private static String answerFinishReason(ChatResponse chatResponse) {
        String first = null;
        for (Generation generation : chatResponse.getResults()) {
            if (generation == null || generation.getMetadata() == null) {
                continue;
            }
            String reason = generation.getMetadata().getFinishReason();
            if (reason == null || reason.isBlank()) {
                continue;
            }
            if (first == null) {
                first = reason;
            }
            if (generation.getOutput() != null && !isThinking(generation.getOutput())) {
                return reason;
            }
        }
        return first;
    }

    private boolean hasRuntimeOptions(ExecutionContext context) {
        return context.getTemperature() != null
                || context.getTopP() != null
                || context.getMaxTokens() != null
                || context.getPreferredModel() != null
                || context.getTier() != null
                || context.getAnalysisLevel() != null
                || context.getSecurityTaskType() != null;
    }

    @Override
    public Mono<String> call(Prompt prompt) {

        ExecutionContext context = ExecutionContext.from(prompt);
        return execute(context);
    }

    @Override
    public <T> Mono<T> entity(Prompt prompt, Class<T> targetType) {

        ExecutionContext context = ExecutionContext.from(prompt);
        return executeEntity(context, targetType);
    }

    @Override
    public Flux<String> stream(Prompt prompt) {

        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .streamingMode(true)
                .build();
        return stream(context);
    }

    @Override
    public Mono<String> callTools(Prompt prompt, List<Object> toolProviders) {

        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolProviders(toolProviders)
                .toolExecutionEnabled(true)
                .build();

        return execute(context);
    }

    @Override
    public Mono<String> callToolCallbacks(Prompt prompt, ToolCallback[] toolCallbacks) {

        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolCallbacks(List.of(toolCallbacks))
                .toolExecutionEnabled(true)
                .build();

        return execute(context);
    }

    @Override
    public Mono<ChatResponse> callToolsResponse(Prompt prompt, List<Object> toolProviders) {
        return callToolsResponse(prompt, toolProviders, true);
    }

    @Override
    public Mono<ChatResponse> callToolsResponse(Prompt prompt, List<Object> toolProviders, boolean runTools) {
        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolProviders(toolProviders)
                .toolExecutionEnabled(true)
                .toolCallsLeftToCaller(!runTools)
                .build();
        return executeChatResponse(context);
    }

    @Override
    public Mono<ChatResponse> callToolCallbacksResponse(Prompt prompt, ToolCallback[] toolCallbacks) {
        return callToolCallbacksResponse(prompt, toolCallbacks, true);
    }

    @Override
    public Mono<ChatResponse> callToolCallbacksResponse(Prompt prompt, ToolCallback[] toolCallbacks, boolean runTools) {
        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolCallbacks(List.of(toolCallbacks))
                .toolExecutionEnabled(true)
                .toolCallsLeftToCaller(!runTools)
                .build();
        return executeChatResponse(context);
    }

    /**
     * The whole response of a call, on the same path as execute: the model selection, the options and the tools, the
     * provider time limit, the response metadata, and the retry of a failure that may pass when sent again.
     */
    private Mono<ChatResponse> executeChatResponse(ExecutionContext context) {
        rememberCallTimer(context);
        Mono<ChatResponse> execution = blockingCall(context, () -> executeForChatResponse(context))
                .doOnError(error -> logCallFailure("LLM tool call", context, error));
        return isRetryDisabled(context) ? execution : execution.retryWhen(llmProviderRetry("LLM tool call", context));
    }

    @Override
    public Flux<String> streamTools(Prompt prompt, List<Object> toolProviders) {

        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolProviders(toolProviders)
                .toolExecutionEnabled(true)
                .streamingMode(true)
                .build();

        return stream(context);
    }

    @Override
    public Flux<String> streamToolCallbacks(Prompt prompt, ToolCallback[] toolCallbacks) {

        ExecutionContext context = ExecutionContext.builder()
                .prompt(prompt)
                .toolCallbacks(List.of(toolCallbacks))
                .toolExecutionEnabled(true)
                .streamingMode(true)
                .build();

        return stream(context);
    }

    /** The gates of the model servers the chat calls pass. */
    public void setModelServerGates(ModelServerGates modelServerGates) {
        this.modelServerGates = modelServerGates;
    }

    /** The observation registry the ChatClients observe through (Spring AI's chat client and advisor observations). */
    public void setObservationRegistry(ObservationRegistry observationRegistry) {
        this.observationRegistry = observationRegistry != null ? observationRegistry : ObservationRegistry.NOOP;
        chatClientCache.clear();
        chatClientNoAdvisorCache.clear();
    }

    private ChatClient buildChatClient(ChatModel model, Boolean advisorEnabled) {
        ProviderAwareChatOptionsFactory.checkModelDefaultOptions(model);
        if (!isAdvisorEnabled(advisorEnabled)) {
            return chatClientNoAdvisorCache.computeIfAbsent(model, m -> chatClientBuilder(m).build());
        }

        List<Advisor> currentAdvisors = advisorRegistry.getEnabled();

        if (!currentAdvisors.equals(cachedAdvisorSnapshot)) {
            chatClientCache.clear();
            cachedAdvisorSnapshot = List.copyOf(currentAdvisors);
        }

        return chatClientCache.computeIfAbsent(model, m -> {
            ChatClient.Builder builder = chatClientBuilder(m);
            if (!currentAdvisors.isEmpty()) {
                builder = builder.defaultAdvisors(currentAdvisors.toArray(new Advisor[0]));
            }
            return builder.build();
        });
    }

    /**
     * A ChatClient of the model with the advisors next to every Contexa call: the one that takes out of the merged
     * options what Contexa leaves out of its own instance's defaults, and the one that leaves the provider's thinking
     * generations out of the answer.
     */
    private ChatClient.Builder chatClientBuilder(ChatModel model) {
        return ChatClient.builder(model, observationRegistry, null, null)
                .defaultAdvisors(ContexaRequestOptionsAdvisor.INSTANCE, ThinkingGenerationAdvisor.INSTANCE);
    }

    private boolean isAdvisorEnabled(ExecutionContext context) {
        return context == null || isAdvisorEnabled(context.getAdvisorEnabled());
    }

    private boolean isAdvisorEnabled(Boolean advisorEnabled) {
        return !Boolean.FALSE.equals(advisorEnabled);
    }

    private boolean isRetryDisabled(ExecutionContext context) {
        if (context == null || context.getMetadata() == null) {
            return false;
        }
        Object value = context.getMetadata().get("disableRetries");
        if (value instanceof Boolean bool) {
            return bool;
        }
        if (value instanceof String text) {
            return Boolean.parseBoolean(text);
        }
        return false;
    }

    /**
     * A failure that may pass is sent again up to four times. Through a model server's gate, the server backs off
     * after a rate limit or an overload and the retry waits in line for it, so it is sent again at once;
     * any other failure is sent again after 2 s, 4 s, 8 s and 12 s, as without a gate. The attempt after a back-off
     * runs on the thread the back-off ends on, and it blocks for the model: both back-offs end on Contexa's blocking
     * scheduler, not on Reactor's parallel one, which the whole JVM shares.
     */
    private Retry llmProviderRetry(String operation, ExecutionContext context) {
        if (modelServerGates == null) {
            return Retry.backoff(PROVIDER_RETRY_ATTEMPTS, PROVIDER_RETRY_FIRST_BACKOFF)
                    .maxBackoff(PROVIDER_RETRY_MAX_BACKOFF)
                    .scheduler(ContexaBackgroundExecution.scheduler())
                    .filter(this::isRetryableProviderFailure)
                    .doBeforeRetry(retrySignal -> recordRetry(operation, context, retrySignal))
                    .onRetryExhaustedThrow((spec, retrySignal) -> retriesExhausted(operation, context,
                            retrySignal.failure()));
        }
        return Retry.from(signals -> signals.concatMap(retrySignal -> {
            Throwable failure = retrySignal.failure();
            if (!isRetryableProviderFailure(failure)) {
                return Mono.error(failure);
            }
            if (retrySignal.totalRetries() >= PROVIDER_RETRY_ATTEMPTS) {
                return Mono.error(retriesExhausted(operation, context, failure));
            }
            recordRetry(operation, context, retrySignal);
            boolean serverBacksOff = ModelServerSignals.isOverload(failure) && context != null
                    && context.getMetadata().get(MODEL_SERVER) != null;
            if (serverBacksOff) {
                return Mono.just(retrySignal.totalRetries());
            }
            long backoffMs = Math.min(PROVIDER_RETRY_MAX_BACKOFF.toMillis(),
                    PROVIDER_RETRY_FIRST_BACKOFF.toMillis() << Math.min(10, retrySignal.totalRetries()));
            return Mono.delay(Duration.ofMillis(backoffMs), ContexaBackgroundExecution.scheduler());
        }));
    }

    /**
     * As Retry.backoff ends: the last failure inside a retries-exhausted exception. Each attempt was a warning; that
     * every attempt failed is the error.
     */
    private Throwable retriesExhausted(String operation, ExecutionContext context, Throwable failure) {
        log.error("{} failed after {} retries - RequestId: {}", operation, PROVIDER_RETRY_ATTEMPTS,
                context != null ? context.getRequestId() : "unknown", failure);
        return Exceptions.retryExhausted("Retries exhausted: " + PROVIDER_RETRY_ATTEMPTS + "/"
                + PROVIDER_RETRY_ATTEMPTS, failure);
    }

    private void recordRetry(String operation, ExecutionContext context, Retry.RetrySignal retrySignal) {
        long retryCount = retrySignal.totalRetries() + 1;
        if (context != null) {
            context.addMetadata("providerRetryCount", retryCount);
        }
        log.warn("{} Retry #{} - RequestId: {}, Error: {}",
                operation,
                retryCount,
                context != null ? context.getRequestId() : "unknown",
                retrySignal.failure() != null ? retrySignal.failure().getMessage() : "unknown");
    }

    private boolean isRetryableProviderFailure(Throwable throwable) {
        if (ModelServerSignals.isUnreachable(throwable)) {
            // The server could not be reached at all: sent again within seconds it meets the same closed port.
            return false;
        }
        Throwable current = throwable;
        while (current != null) {
            if (isA(current, NON_TRANSIENT_AI_EXCEPTION)) {
                // The provider refused the request itself (an HTTP 4xx): sent again it gets the same answer, unless
                // the status is a timeout, a conflict or a rate limit.
                Integer status = httpStatus(current.getMessage());
                return status != null && RETRYABLE_CLIENT_STATUSES.contains(status);
            }
            Integer providerStatus = ProviderChatModelSupports.providerStatus(current);
            if (providerStatus != null) {
                return providerStatus >= 500 || RETRYABLE_CLIENT_STATUSES.contains(providerStatus);
            }
            if (isA(current, TRANSIENT_AI_EXCEPTION) || current instanceof IOException) {
                return true;
            }
            String className = current.getClass().getName();
            String message = current.getMessage();
            String normalized = message != null ? message.toLowerCase(Locale.ROOT) : "";
            if (normalized.contains("http 429")
                    || normalized.contains("http 408")
                    || normalized.contains("http 502")
                    || normalized.contains("http 503")
                    || normalized.contains("http 504")
                    || normalized.contains("bad gateway")
                    || normalized.contains("service unavailable")
                    || normalized.contains("gateway timeout")
                    || normalized.contains("upstream connect")
                    || normalized.contains("disconnect/reset")
                    || normalized.contains("connection termination")
                    || normalized.contains("connection reset")
                    || normalized.contains("connection refused")
                    || normalized.contains("temporarily unavailable")
                    || normalized.contains("429 too many requests")
                    || normalized.contains("rate limit")
                    || normalized.contains("rate_limit_exceeded")
                    || normalized.contains("requests per min")
                    || normalized.contains("tokens per min")
                    || normalized.contains("try again in")
                    || (className != null && className.toLowerCase(Locale.ROOT).contains("ratelimit"))) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }}

