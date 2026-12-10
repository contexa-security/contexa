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

import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacore.config.TieredLLMProperties;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.WeakHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.chat.client.ChatClient;
import org.springframework.ai.chat.messages.Message;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.model.tool.StructuredOutputChatOptions;
import org.springframework.util.ClassUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The options of Contexa's model calls, by provider. Spring AI 2's chat options are immutable: a call's options are
 * built through the provider's options builder ({@link ProviderChatModelSupport}), and a model's defaults are set once,
 * when Contexa makes its instance of the model ({@link #normalizedDefaultOptions}). Spring AI's ChatClient merges a
 * model's default options with the request's and a request cannot take a default out, so a field Contexa leaves out of
 * its own instances' defaults for a call is named to {@link ContexaRequestOptionsAdvisor}, which takes it out of the
 * merged options ({@link #applyOptions}).
 */
@Slf4j
public final class ProviderAwareChatOptionsFactory {

    private static final String OPENAI_CHAT_OPTIONS_CLASS = "org.springframework.ai.openai.OpenAiChatOptions";
    private static final String ANTHROPIC_CHAT_OPTIONS_CLASS = "org.springframework.ai.anthropic.AnthropicChatOptions";
    private static final JsonMapper SCHEMA_MAPPER = ContexaJsonMappers.mapper();
    /** The JSON schema keywords Anthropic's structured outputs refuse (Claude API documentation, checked 2026-10-14). */
    private static final List<String> ANTHROPIC_REFUSED_KEYWORDS = List.of("maxItems", "minimum", "maximum",
            "exclusiveMinimum", "exclusiveMaximum", "multipleOf", "minLength", "maxLength");
    private static final boolean OPENAI_OPTIONS_PRESENT =
            ClassUtils.isPresent(OPENAI_CHAT_OPTIONS_CLASS, ProviderAwareChatOptionsFactory.class.getClassLoader());
    /** The package names of Spring AI's chat providers other than OpenAI (Azure OpenAI has its own options). */
    private static final List<String> OTHER_PROVIDER_PACKAGES = List.of(".anthropic.", ".ollama.", ".azure.",
            ".vertexai.", ".google.", ".bedrock.", ".mistralai.", ".deepseek.", ".minimax.", ".zhipuai.",
            ".huggingface.", ".oci.");
    private static final String PROMPT_CACHE_KEY = "promptCacheKey";
    private static final String PROMPT_CACHE_KEY_APPLIED = "promptCacheKeyApplied";
    private static final String OPENAI_MAX_COMPLETION_TOKEN_PATTERNS_PROPERTY =
            "contexa.llm.model-capabilities.openai.max-completion-token-patterns";
    private static final String OPENAI_MAX_COMPLETION_TOKEN_PATTERNS_ENV =
            "CONTEXA_LLM_MODEL_CAPABILITIES_OPENAI_MAX_COMPLETION_TOKEN_PATTERNS";
    private static final String OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS_PROPERTY =
            "contexa.llm.model-capabilities.openai.default-sampling-only-patterns";
    private static final String OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS_ENV =
            "CONTEXA_LLM_MODEL_CAPABILITIES_OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS";
    private static final String OLLAMA_DISABLE_THINKING_PATTERNS_PROPERTY =
            "contexa.llm.model-capabilities.ollama.disable-thinking-patterns";
    private static final String OLLAMA_DISABLE_THINKING_PATTERNS_ENV =
            "CONTEXA_LLM_MODEL_CAPABILITIES_OLLAMA_DISABLE_THINKING_PATTERNS";
    private static final String TEMPERATURE = "temperature";
    private static final String TOP_P = "top_p";
    private static final String TOP_K = "top_k";
    private static final String MAX_TOKENS = "max_tokens";
    private static final String THINKING = "thinking";
    private static final AtomicReference<String> CONFIGURED_OPENAI_MODEL = new AtomicReference<>();
    private static final AtomicReference<String> CONFIGURED_OPENAI_MAX_COMPLETION_TOKEN_PATTERNS = new AtomicReference<>();
    private static final AtomicReference<String> CONFIGURED_OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS = new AtomicReference<>();
    private static final AtomicReference<String> CONFIGURED_OLLAMA_DISABLE_THINKING_PATTERNS = new AtomicReference<>();
    /**
     * The context every Ollama call asks for unless its prompt needs more, so one model runner serves all calls:
     * Ollama reloads the model when a call asks for another context length (about 3 s on the measured GPU).
     */
    static final int DEFAULT_OLLAMA_CONTEXT_LENGTH = 16_384;
    /** The largest context an Ollama call asks for, unless configured otherwise. */
    static final int DEFAULT_OLLAMA_MAX_CONTEXT_LENGTH = 32_768;
    /** The smallest context an Ollama call asks for (the server's own default). */
    static final int OLLAMA_MIN_CONTEXT_LENGTH = 4_096;
    /** The room an Ollama call keeps for its answer when it sets no answer limit. */
    static final int OLLAMA_DEFAULT_ANSWER_ROOM = 2_048;
    /** The room kept for the chat template's own tokens around the messages. */
    static final int OLLAMA_TEMPLATE_ROOM = 256;
    private static final AtomicInteger CONFIGURED_OLLAMA_MAX_CONTEXT_LENGTH =
            new AtomicInteger(DEFAULT_OLLAMA_MAX_CONTEXT_LENGTH);
    private static final AtomicInteger CONFIGURED_OLLAMA_CONTEXT_LENGTH =
            new AtomicInteger(DEFAULT_OLLAMA_CONTEXT_LENGTH);
    /** The application's chat models whose default options were checked at Contexa's first call on them. */
    private static final Map<ChatModel, Boolean> REPORTED_APPLICATION_MODELS =
            Collections.synchronizedMap(new WeakHashMap<>());

    private ProviderAwareChatOptionsFactory() {
    }

    /** The default options of a model as Contexa sets them, and the fields it took out of them. */
    public record NormalizedDefaults(ChatOptions options, Set<String> takenOut) {
    }

    public static void configureModelCapabilities(
            String openAiModel,
            String openAiMaxCompletionTokenPatterns,
            String openAiDefaultSamplingOnlyPatterns,
            String ollamaDisableThinkingPatterns) {
        setIfText(CONFIGURED_OPENAI_MODEL, openAiModel);
        setIfText(CONFIGURED_OPENAI_MAX_COMPLETION_TOKEN_PATTERNS, openAiMaxCompletionTokenPatterns);
        setIfText(CONFIGURED_OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS, openAiDefaultSamplingOnlyPatterns);
        setIfText(CONFIGURED_OLLAMA_DISABLE_THINKING_PATTERNS, ollamaDisableThinkingPatterns);
    }

    /** The Ollama models whose thinking is turned off (from the application configuration). */
    public static void configureOllamaModelCapabilities(String disableThinkingPatterns) {
        setIfText(CONFIGURED_OLLAMA_DISABLE_THINKING_PATTERNS, disableThinkingPatterns);
    }

    /** The largest context an Ollama call asks for (from the application configuration); none keeps the default. */
    public static void configureOllamaMaxContextLength(Integer maxContextLength) {
        CONFIGURED_OLLAMA_MAX_CONTEXT_LENGTH.set(maxContextLength != null && maxContextLength >= OLLAMA_MIN_CONTEXT_LENGTH
                ? maxContextLength : DEFAULT_OLLAMA_MAX_CONTEXT_LENGTH);
    }

    /**
     * The largest context an Ollama call asks for, which a prompt version and the longest input
     * must fit in.
     */
    public static int ollamaMaxContextLength() {
        return CONFIGURED_OLLAMA_MAX_CONTEXT_LENGTH.get();
    }

    /**
     * The context every Ollama call asks for unless its prompt needs more (from the application configuration);
     * none keeps the default. A num_ctx set on the Ollama options stands before it.
     */
    public static void configureOllamaContextLength(Integer contextLength) {
        CONFIGURED_OLLAMA_CONTEXT_LENGTH.set(contextLength != null && contextLength >= OLLAMA_MIN_CONTEXT_LENGTH
                ? contextLength : DEFAULT_OLLAMA_CONTEXT_LENGTH);
    }

    /**
     * Hands a call's options to the request: Spring AI's ChatClient merges them over the model's default options, and
     * the fields Contexa leaves out of its own instance's defaults for the call ({@link #leftOutOfDefaults}) are taken
     * out of the merged options by {@link ContexaRequestOptionsAdvisor}.
     */
    public static ChatClient.ChatClientRequestSpec applyOptions(ChatClient.ChatClientRequestSpec promptSpec,
                                                                ChatOptions options,
                                                                ChatModel selectedModel) {
        if (options == null) {
            return promptSpec;
        }
        return leaveOutOfDefaults(promptSpec.options(options.mutate()), options, selectedModel);
    }

    /**
     * Names to {@link ContexaRequestOptionsAdvisor} the fields Contexa leaves out of its own instance's defaults for a
     * call whose options are the given ones (none: the request carries the defaults as they are), without changing
     * the request's options.
     */
    public static ChatClient.ChatClientRequestSpec leaveOutOfDefaults(ChatClient.ChatClientRequestSpec promptSpec,
                                                                      ChatOptions requestOptions,
                                                                      ChatModel selectedModel) {
        Set<String> leftOut = leftOutOfDefaults(selectedModel,
                requestOptions != null ? requestOptions : ChatOptions.builder().build());
        if (leftOut.isEmpty()) {
            return promptSpec;
        }
        Set<String> fields = Set.copyOf(leftOut);
        return promptSpec.advisors(advisor -> advisor.param(ContexaRequestOptionsAdvisor.LEAVE_OUT, fields));
    }

    /**
     * The fields of a model instance Contexa made for its own calls ({@link ContexaChatModelInstances}) that its default
     * options hold, the call's options leave out, and Contexa leaves out of the defaults for the call: a sampling value
     * the model takes only by default, OpenAI's max_tokens beside the completion token field, a field the provider
     * refused for the model, the sampling an older Claude model refuses with thinking on. Spring AI 1.1 let Contexa
     * take them out of the defaults in place; the default options of Spring AI 2 are immutable. None for an
     * application's chat model, whose defaults go out as the application set them.
     */
    public static Set<String> leftOutOfDefaults(ChatModel selectedModel, ChatOptions options) {
        if (selectedModel == null || options == null || !ContexaChatModelInstances.isContexas(selectedModel)) {
            return Set.of();
        }
        ChatOptions defaults = selectedModel.getOptions();
        if (defaults == null) {
            return Set.of();
        }
        String modelName = firstNonBlank(options.getModel(), defaults.getModel());
        Set<String> candidates = new LinkedHashSet<>();
        if (isAnthropicOptions(defaults)) {
            candidates.addAll(List.of(TEMPERATURE, TOP_P, TOP_K));
            candidates.addAll(AnthropicThinkingOptions.leftOutOfDefaults(selectedModel, modelName));
        } else if (isOpenAiOptions(defaults)) {
            String openAiModel = firstNonBlank(modelName, configuredOpenAiModel());
            if (usesDefaultSamplingOnly(openAiModel)) {
                candidates.addAll(List.of(TEMPERATURE, TOP_P));
            }
            if (requiresMaxCompletionTokens(openAiModel)) {
                candidates.add(MAX_TOKENS);
            }
        }
        Set<String> leftOut = new LinkedHashSet<>();
        for (String field : candidates) {
            if (fieldValue(defaults, field) != null && fieldValue(options, field) == null) {
                leftOut.add(field);
            }
        }
        return leftOut;
    }

    private static Object fieldValue(ChatOptions options, String field) {
        return switch (field) {
            case TEMPERATURE -> options.getTemperature();
            case TOP_P -> options.getTopP();
            case TOP_K -> options.getTopK();
            case MAX_TOKENS -> options.getMaxTokens();
            case THINKING -> read(options, ProviderOptionField.ANTHROPIC_THINKING);
            default -> null;
        };
    }

    /**
     * Normalizes options a caller passed explicitly for the selected model. For a Claude model the options keep their
     * type, since they may carry tool callbacks, and only the sampling values are taken out.
     */
    public static ChatOptions normalizeExplicitOptions(ChatOptions options, ExecutionContext context, ChatModel selectedModel) {
        if (options == null) {
            return null;
        }
        String modelName = resolveModelName(context, selectedModel, options);
        if (isAnthropicModel(selectedModel, context) || isAnthropicOptions(options)) {
            return hasSamplingValues(options) ? withoutSamplingValues(options) : options;
        }
        boolean isOpenAi = isOpenAiOptions(options);
        boolean requiresMaxCompletion = requiresMaxCompletionTokens(modelName);
        boolean usesDefaultSamplingOnly = usesDefaultSamplingOnly(modelName);
        ProviderChatModelSupport openAi = ProviderChatModelSupports.ofProvider("openai");

        if (!isOpenAi && isOpenAiModel(selectedModel, context) && requiresMaxCompletion && openAi != null) {
            ChatOptions.Builder<?> builder = openAi.builder(null);
            if (modelName != null && !modelName.isBlank()) {
                builder.model(modelName);
            }
            if (!usesDefaultSamplingOnly && options.getTemperature() != null) {
                builder.temperature(options.getTemperature());
            }
            if (!usesDefaultSamplingOnly && options.getTopP() != null) {
                builder.topP(options.getTopP());
            }
            if (options.getMaxTokens() != null) {
                builder.maxTokens(options.getMaxTokens());
            }
            options = builder.build();
            isOpenAi = true;
        }

        if (!isOpenAi || openAi == null) {
            return withOutputSchema(options, context);
        }
        if (!requiresMaxCompletion) {
            return withOutputSchema(withPromptCacheKey(options, context), context);
        }

        ChatOptions.Builder<?> copy = openAi.builder(options);
        if (usesDefaultSamplingOnly) {
            copy.temperature(null);
            copy.topP(null);
        }
        Integer maxTokens = options.getMaxTokens();
        Object maxCompletionTokens = openAi.read(options, ProviderOptionField.MAX_COMPLETION_TOKENS);
        if (maxTokens != null && maxCompletionTokens == null) {
            copy.maxTokens(null);
            openAi.write(copy, ProviderOptionField.MAX_COMPLETION_TOKENS, maxTokens);
        } else if (maxTokens != null) {
            copy.maxTokens(null);
        }
        applyOpenAiRuntimeOptions(openAi, copy, context, modelName);
        return withOutputSchema(copy.build(), context);
    }

    /**
     * The default options of a chat model instance Contexa makes for its own calls ({@link ContexaChatModelInstances})
     * as the model it runs takes them: no sampling value for a model that takes none but the default (Spring AI 1.1's
     * own default temperature, 0.8, included), no field the provider refused for the model, and for an
     * OpenAI model as its configured capabilities say, the model named, the completion token field in place of
     * max_tokens, no sampling value. Set once when the instance is made; the options of Spring AI 2 are immutable.
     */
    public static NormalizedDefaults normalizedDefaultOptions(ChatOptions options) {
        Set<String> takenOut = new LinkedHashSet<>();
        if (options == null) {
            return new NormalizedDefaults(null, takenOut);
        }
        if (isAnthropicOptions(options)) {
            ChatOptions result = options;
            if (hasSamplingValues(options)) {
                takenOut.addAll(samplingFieldNames(options));
                result = withoutSamplingValues(options);
            }
            AnthropicThinkingOptions.Removed removed = AnthropicThinkingOptions.withoutRefused(result);
            takenOut.addAll(removed.fields());
            return new NormalizedDefaults(removed.options(), takenOut);
        }
        ProviderChatModelSupport openAi = ProviderChatModelSupports.ofOptions(options);
        if (!isOpenAiOptions(options) || openAi == null) {
            return new NormalizedDefaults(options, takenOut);
        }
        String modelName = firstNonBlank(options.getModel(), configuredOpenAiModel());
        boolean requiresMaxCompletion = requiresMaxCompletionTokens(modelName);
        boolean usesDefaultSamplingOnly = usesDefaultSamplingOnly(modelName);
        if (!requiresMaxCompletion && !usesDefaultSamplingOnly) {
            return new NormalizedDefaults(options, takenOut);
        }
        ChatOptions.Builder<?> builder = openAi.builder(options);
        if (modelName != null && !modelName.isBlank()) {
            builder.model(modelName);
        }
        if (usesDefaultSamplingOnly) {
            if (options.getTemperature() != null) {
                takenOut.add(TEMPERATURE);
            }
            if (options.getTopP() != null) {
                takenOut.add(TOP_P);
            }
            builder.temperature(null);
            builder.topP(null);
        }
        if (requiresMaxCompletion) {
            Integer maxTokens = options.getMaxTokens();
            Object maxCompletionTokens = openAi.read(options, ProviderOptionField.MAX_COMPLETION_TOKENS);
            builder.maxTokens(null);
            if (maxTokens != null && maxCompletionTokens == null) {
                openAi.write(builder, ProviderOptionField.MAX_COMPLETION_TOKENS, maxTokens);
            }
            if (maxTokens != null) {
                takenOut.add(MAX_TOKENS);
            }
        }
        return new NormalizedDefaults(builder.build(), takenOut);
    }

    /**
     * The first Contexa call on an application's chat model. When its defaults hold what Contexa leaves out of the
     * defaults of its own instances, Contexa's requests send that too (Spring AI merges it back), and the provider may
     * refuse them: logged once for the model, whose options stay as the application set them. A model Contexa made for
     * its own calls had its defaults set when it was made, and what a call leaves out of them is taken out of its
     * request ({@link #applyOptions}).
     */
    public static void checkModelDefaultOptions(ChatModel selectedModel) {
        if (selectedModel == null || ContexaChatModelInstances.isContexas(selectedModel)) {
            return;
        }
        if (REPORTED_APPLICATION_MODELS.putIfAbsent(selectedModel, Boolean.TRUE) != null) {
            return;
        }
        ChatOptions defaults = selectedModel.getOptions();
        if (!isAnthropicOptions(defaults) && !isOpenAiOptions(defaults)) {
            return;
        }
        Set<String> kept = normalizedDefaultOptions(defaults).takenOut();
        if (!kept.isEmpty()) {
            log.error("[ProviderAwareChatOptionsFactory] The chat model {} is the application's and Contexa has no"
                            + " instance of its own of it, so its default options stay as the application set them:"
                            + " Contexa's requests to model {} send its default {} as well, which that model does not"
                            + " take or its provider refused. A bean of the provider's own chat model class gets an"
                            + " instance of Contexa's own.",
                    selectedModel.getClass().getName(), defaults.getModel(), kept);
        }
    }

    private static List<String> samplingFieldNames(ChatOptions options) {
        List<String> fields = new ArrayList<>();
        if (options.getTemperature() != null) {
            fields.add(TEMPERATURE);
        }
        if (options.getTopP() != null) {
            fields.add(TOP_P);
        }
        if (options.getTopK() != null) {
            fields.add(TOP_K);
        }
        return fields;
    }

    public static Prompt normalizePromptOptions(Prompt prompt, ExecutionContext context, ChatModel selectedModel) {
        if (prompt == null || prompt.getOptions() == null) {
            return prompt;
        }
        ChatOptions normalizedOptions = normalizeExplicitOptions(prompt.getOptions(), context, selectedModel);
        if (normalizedOptions == prompt.getOptions()) {
            return prompt;
        }
        return new Prompt(prompt.getInstructions(), normalizedOptions);
    }

    public static ChatOptions buildRuntimeOptions(ExecutionContext context, ChatModel selectedModel) {
        return buildRuntimeOptions(context, selectedModel, null);
    }

    public static ChatOptions buildRuntimeOptions(ExecutionContext context, ChatModel selectedModel, TieredLLMProperties tieredLLMProperties) {
        ChatOptions options = runtimeOptions(context, selectedModel, tieredLLMProperties);
        recordDeterminismNotApplied(context, options);
        recordProviderReasoningEffort(context, options);
        return options;
    }

    /** The reasoning effort the options carry to the provider, recorded on the call. */
    private static void recordProviderReasoningEffort(ExecutionContext context, ChatOptions options) {
        String reasoningEffort = text(read(options, ProviderOptionField.REASONING_EFFORT));
        if (context != null && reasoningEffort != null) {
            context.addMetadata(ExecutionContext.PROVIDER_REASONING_EFFORT, reasoningEffort);
        }
    }

    /**
     * The determinism settings the call asked for (a security decision's platform values) that the options do not
     * carry because the provider or the model does not take them, recorded on the call.
     */
    private static void recordDeterminismNotApplied(ExecutionContext context, ChatOptions options) {
        if (context == null) {
            return;
        }
        List<String> notApplied = new ArrayList<>();
        if (context.getTemperature() != null && (options == null || options.getTemperature() == null)) {
            notApplied.add(TEMPERATURE);
        }
        if (context.getSeed() != null && !(read(options, ProviderOptionField.SEED) instanceof Integer)) {
            notApplied.add("seed");
        }
        if (!notApplied.isEmpty()) {
            context.addMetadata(ExecutionContext.DETERMINISM_NOT_APPLIED, List.copyOf(notApplied));
        }
    }

    private static ChatOptions runtimeOptions(ExecutionContext context, ChatModel selectedModel, TieredLLMProperties tieredLLMProperties) {
        if (context == null) {
            return ChatOptions.builder().build();
        }
        String modelName = resolveModelName(context, selectedModel, null);
        if (isAnthropicModel(selectedModel, context)) {
            return withOutputSchema(buildAnthropicOptions(context, selectedModel, modelName), context);
        }
        if (isOpenAiModel(selectedModel, context) && requiresMaxCompletionTokens(modelName)) {
            return withOutputSchema(buildOpenAiCompletionTokenOptions(context, selectedModel, modelName), context);
        }
        if (isOllamaModel(selectedModel, context)) {
            return withOutputSchema(buildOllamaOptions(context, selectedModel, tieredLLMProperties), context);
        }
        if (isOpenAiModel(selectedModel, context) && needsOpenAiOptions(context)) {
            return withOutputSchema(buildOpenAiPromptCacheOptions(context, selectedModel, modelName), context);
        }
        return withOutputSchema(buildGenericChatOptions(context), context);
    }

    public static boolean requiresProviderSpecificOptions(ExecutionContext context, ChatModel selectedModel) {
        if (context != null && context.getMetadata().containsKey(ExecutionContext.ANTHROPIC_THINKING)
                && isAnthropicModel(selectedModel, context)) {
            // A layer's Anthropic thinking settings travel on the Anthropic options, whatever else the call sets.
            return true;
        }
        String modelName = resolveModelName(context, selectedModel, null);
        if (isOpenAiModel(selectedModel, context) && requiresMaxCompletionTokens(modelName)) {
            return true;
        }
        if (isOllamaModel(selectedModel, context)) {
            return true;
        }
        return isOpenAiModel(selectedModel, context) && needsOpenAiOptions(context);
    }

    /**
     * An OpenAI model outside the completion token rule takes the provider options only for what the generic options
     * cannot carry: the prompt cache key or the output schema.
     */
    private static boolean needsOpenAiOptions(ExecutionContext context) {
        return metadataText(context, PROMPT_CACHE_KEY) != null
                || metadataText(context, ExecutionContext.OUTPUT_SCHEMA) != null;
    }

    /**
     * Puts the context's output schema on options that support structured output and records that it went out;
     * options that cannot carry a schema stay as they are, and the system text then states the schema.
     */
    private static ChatOptions withOutputSchema(ChatOptions options, ExecutionContext context) {
        String schema = context != null ? metadataText(context, ExecutionContext.OUTPUT_SCHEMA) : null;
        if (schema == null || !(options instanceof StructuredOutputChatOptions structured)) {
            return options;
        }
        StructuredOutputChatOptions.Builder<?> builder = structured.mutate();
        builder.outputSchema(isAnthropicOptions(options) ? anthropicSchema(schema) : schema);
        ProviderChatModelSupport support = ProviderChatModelSupports.ofOptions(options);
        if (support != null) {
            support.write(builder, ProviderOptionField.STRICT_OUTPUT_SCHEMA, schema);
        }
        context.addMetadata(ExecutionContext.OUTPUT_SCHEMA_APPLIED, true);
        return builder.build();
    }

    static boolean requiresMaxCompletionTokens(String modelName) {
        return matchesConfiguredModelPattern(
                modelName,
                OPENAI_MAX_COMPLETION_TOKEN_PATTERNS_PROPERTY,
                OPENAI_MAX_COMPLETION_TOKEN_PATTERNS_ENV);
    }

    static boolean usesDefaultSamplingOnly(String modelName) {
        return matchesConfiguredModelPattern(
                modelName,
                OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS_PROPERTY,
                OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS_ENV);
    }

    /**
     * Anthropic options on the model's own defaults, as Contexa has them for the call ({@link
     * AnthropicThinkingOptions#effectiveDefaults}): Spring AI turns any other options into new Anthropic options whose
     * prompt cache is off, and those override the cache the defaults configure. No Claude model gets a sampling value:
     * Spring AI 2.1's Anthropic chat model (Anthropic Java SDK 3.8, API version 2026-10-21) sends no temperature, top-p
     * or top-k and discards those in the options (Spring AI 2.1 upgrade notes, "Sampling values in model defaults and
     * request options are discarded"), so a call records the determinism temperature it asked for as not applied. The
     * layer's thinking settings are applied as far as the model takes them and Contexa sends them, and the output limit
     * adds the thinking budget or allowance.
     */
    private static ChatOptions buildAnthropicOptions(ExecutionContext context, ChatModel selectedModel, String modelName) {
        ChatOptions requested = buildGenericChatOptions(context);
        ChatOptions defaults = selectedModel != null ? AnthropicThinkingOptions.effectiveDefaults(selectedModel) : null;
        ChatOptions options;
        if (isAnthropicOptions(defaults)) {
            ChatOptions.Builder<?> merged = defaults.mutate();
            merged.combineWith(requested.mutate());
            options = merged.build();
        } else {
            options = requested;
        }
        ChatOptions sampled = hasSamplingValues(options) ? withoutSamplingValues(options) : options;
        try {
            return AnthropicThinkingOptions.apply(sampled, context, selectedModel, modelName);
        } catch (RuntimeException ex) {
            // The call never fails on the thinking settings: it goes out as it did before they existed.
            log.error("Anthropic thinking settings could not be applied; the request goes out without them", ex);
            return sampled;
        }
    }

    /**
     * The schema without the keywords Anthropic's structured outputs refuse (an HTTP 400 for the whole request):
     * numeric and length bounds, a maximum of items, a minimum of more than one item. The response processor still
     * checks what they said.
     */
    static String anthropicSchema(String schema) {
        try {
            JsonNode tree = SCHEMA_MAPPER.readTree(schema);
            withoutAnthropicRefusedKeywords(tree);
            return SCHEMA_MAPPER.writeValueAsString(tree);
        } catch (JacksonException e) {
            return schema;
        }
    }

    private static void withoutAnthropicRefusedKeywords(JsonNode node) {
        if (node instanceof ObjectNode object) {
            object.remove(ANTHROPIC_REFUSED_KEYWORDS);
            JsonNode minItems = object.get("minItems");
            if (minItems != null && minItems.isInt() && minItems.intValue() > 1) {
                object.remove("minItems");
            }
            object.values().forEach(ProviderAwareChatOptionsFactory::withoutAnthropicRefusedKeywords);
        }
        else if (node instanceof ArrayNode array) {
            array.values().forEach(ProviderAwareChatOptionsFactory::withoutAnthropicRefusedKeywords);
        }
    }

    private static boolean hasSamplingValues(ChatOptions options) {
        return options.getTemperature() != null || options.getTopP() != null || options.getTopK() != null;
    }

    private static ChatOptions withoutSamplingValues(ChatOptions options) {
        ChatOptions.Builder<?> builder = options.mutate();
        builder.temperature(null);
        builder.topP(null);
        builder.topK(null);
        return builder.build();
    }

    private static boolean isAnthropicModel(ChatModel selectedModel, ExecutionContext context) {
        if (selectedModel != null
                && selectedModel.getClass().getName().toLowerCase(Locale.ROOT).contains(".anthropic.")) {
            return true;
        }
        if (selectedModel != null && isAnthropicOptions(selectedModel.getOptions())) {
            return true;
        }
        Object provider = context != null ? context.getMetadata().get("selectedModelProvider") : null;
        return provider != null && String.valueOf(provider).trim().equalsIgnoreCase("anthropic");
    }

    private static boolean isAnthropicOptions(Object options) {
        return options != null && options.getClass().getName().equals(ANTHROPIC_CHAT_OPTIONS_CLASS);
    }

    private static ChatOptions buildGenericChatOptions(ExecutionContext context) {
        ChatOptions.Builder<?> optionsBuilder = ChatOptions.builder();
        if (context.getPreferredModel() != null && !context.getPreferredModel().isBlank()) {
            optionsBuilder.model(context.getPreferredModel());
        }
        if (context.getTemperature() != null) {
            optionsBuilder.temperature(context.getTemperature());
        }
        if (context.getTopP() != null) {
            optionsBuilder.topP(context.getTopP());
        }
        if (context.getMaxTokens() != null) {
            optionsBuilder.maxTokens(context.getMaxTokens());
        }
        return optionsBuilder.build();
    }

    /**
     * OpenAI options for a model outside the completion token rule: what the generic options carry plus the prompt
     * cache key; the output schema is added after. The reasoning model options are left out, since older
     * models refuse them. Spring AI 2's OpenAI options name a model of their own (gpt-5-mini) when built without one,
     * and a request that names a model replaces the model's own, so options not made from the model's own name the
     * model the call runs.
     */
    private static ChatOptions buildOpenAiPromptCacheOptions(ExecutionContext context, ChatModel selectedModel,
                                                            String modelName) {
        ProviderChatModelSupport openAi = requiredOpenAiSupport();
        ChatOptions defaults = openAiDefaults(selectedModel);
        ChatOptions.Builder<?> builder = openAi.builder(defaults);
        if (context.getPreferredModel() != null && !context.getPreferredModel().isBlank()) {
            builder.model(context.getPreferredModel());
        } else if (defaults == null && modelName != null && !modelName.isBlank()) {
            builder.model(modelName);
        }
        if (context.getTemperature() != null) {
            builder.temperature(context.getTemperature());
        }
        if (context.getTopP() != null) {
            builder.topP(context.getTopP());
        }
        if (context.getMaxTokens() != null) {
            builder.maxTokens(context.getMaxTokens());
        }
        applyPromptCacheKey(openAi, builder, context);
        return builder.build();
    }

    private static ChatOptions withPromptCacheKey(ChatOptions options, ExecutionContext context) {
        ProviderChatModelSupport openAi = ProviderChatModelSupports.ofOptions(options);
        if (metadataText(context, PROMPT_CACHE_KEY) == null || openAi == null || !isOpenAiOptions(options)) {
            return options;
        }
        ChatOptions.Builder<?> builder = openAi.builder(options);
        applyPromptCacheKey(openAi, builder, context);
        return builder.build();
    }

    /** Sends the request's provider prompt cache key and records that it was sent. */
    private static void applyPromptCacheKey(ProviderChatModelSupport openAi, ChatOptions.Builder<?> builder,
                                            ExecutionContext context) {
        String promptCacheKey = metadataText(context, PROMPT_CACHE_KEY);
        if (promptCacheKey == null) {
            return;
        }
        if (openAi.write(builder, ProviderOptionField.PROMPT_CACHE_KEY, promptCacheKey)) {
            context.addMetadata(PROMPT_CACHE_KEY_APPLIED, true);
        }
    }

    private static ChatOptions buildOpenAiCompletionTokenOptions(
            ExecutionContext context,
            ChatModel selectedModel,
            String modelName) {
        ProviderChatModelSupport openAi = requiredOpenAiSupport();
        ChatOptions defaults = openAiDefaults(selectedModel);
        ChatOptions.Builder<?> builder = openAi.builder(defaults);
        if (modelName != null && !modelName.isBlank()) {
            builder.model(modelName);
        }
        boolean usesDefaultSamplingOnly = usesDefaultSamplingOnly(modelName);
        if (usesDefaultSamplingOnly) {
            builder.temperature(null);
            builder.topP(null);
        }
        if (!usesDefaultSamplingOnly && context.getTemperature() != null) {
            builder.temperature(context.getTemperature());
        }
        if (!usesDefaultSamplingOnly && context.getTopP() != null) {
            builder.topP(context.getTopP());
        }
        if (context.getSeed() != null) {
            // The OpenAI reasoning models take a seed though only the default sampling (checked on gpt-6-luna).
            openAi.write(builder, ProviderOptionField.SEED, context.getSeed());
        }
        if (context.getMaxTokens() != null) {
            builder.maxTokens(null);
            openAi.write(builder, ProviderOptionField.MAX_COMPLETION_TOKENS, context.getMaxTokens());
        } else {
            Integer defaultMaxTokens = defaults != null ? defaults.getMaxTokens() : null;
            Object defaultMaxCompletionTokens = defaults != null
                    ? openAi.read(defaults, ProviderOptionField.MAX_COMPLETION_TOKENS) : null;
            builder.maxTokens(null);
            if (defaultMaxTokens != null && defaultMaxCompletionTokens == null) {
                openAi.write(builder, ProviderOptionField.MAX_COMPLETION_TOKENS, defaultMaxTokens);
            }
        }
        applyOpenAiRuntimeOptions(openAi, builder, context, modelName);
        return builder.build();
    }

    private static void applyOpenAiRuntimeOptions(ProviderChatModelSupport openAi, ChatOptions.Builder<?> builder,
                                                  ExecutionContext context, String modelName) {
        if (context == null) {
            return;
        }
        String reasoningEffort = firstNonBlank(
                metadataText(context, "openAiReasoningEffort"),
                metadataText(context, "runtimeOpenAiReasoningEffort"));
        if (reasoningEffort != null) {
            openAi.write(builder, ProviderOptionField.REASONING_EFFORT, reasoningEffort);
            context.addMetadata("openAiReasoningEffort", reasoningEffort);
        }
        String verbosity = firstNonBlank(
                metadataText(context, "openAiVerbosity"),
                metadataText(context, "runtimeOpenAiVerbosity"));
        // OpenAI o1/o3/o4 reasoning models reject the GPT-5-only 'verbosity' parameter with HTTP 400.
        if (isOpenAiOSeriesModel(modelName)) {
            openAi.write(builder, ProviderOptionField.VERBOSITY, null);
        } else if (verbosity != null) {
            openAi.write(builder, ProviderOptionField.VERBOSITY, verbosity);
            context.addMetadata("openAiVerbosity", verbosity);
        }
        applyPromptCacheKey(openAi, builder, context);
    }

    private static boolean isOpenAiOSeriesModel(String modelName) {
        if (modelName == null || modelName.isBlank()) {
            return false;
        }
        String normalized = modelName.trim().toLowerCase(Locale.ROOT);
        return normalized.length() >= 2 && normalized.charAt(0) == 'o' && Character.isDigit(normalized.charAt(1));
    }

    /** The default options of an OpenAI model to start a call's options from; none for any other model. */
    private static ChatOptions openAiDefaults(ChatModel selectedModel) {
        ChatOptions defaults = selectedModel != null ? selectedModel.getOptions() : null;
        return isOpenAiOptions(defaults) ? defaults : null;
    }

    private static ProviderChatModelSupport requiredOpenAiSupport() {
        ProviderChatModelSupport openAi = ProviderChatModelSupports.ofProvider("openai");
        if (openAi == null) {
            throw new IllegalStateException("OpenAI chat options are not on the runtime classpath");
        }
        return openAi;
    }

    private static boolean isOpenAiModel(ChatModel selectedModel, ExecutionContext context) {
        // A model of another provider Spring AI names is never OpenAI, whatever the configured priority says; and
        // without OpenAI on the classpath no model is.
        if (isOtherProvidersModel(selectedModel) || !OPENAI_OPTIONS_PRESENT) {
            return false;
        }
        if (selectedModel != null && selectedModel.getClass().getName().toLowerCase(Locale.ROOT).contains(".openai.")) {
            return true;
        }
        Object provider = context != null ? context.getMetadata().get("selectedModelProvider") : null;
        if (provider != null && String.valueOf(provider).trim().equalsIgnoreCase("openai")) {
            return true;
        }
        return "openai".equalsIgnoreCase(configuredChatProvider());
    }

    /** Whether the model or its default options belong to a provider other than OpenAI, by their package. */
    private static boolean isOtherProvidersModel(ChatModel selectedModel) {
        if (selectedModel == null) {
            return false;
        }
        ChatOptions defaults = selectedModel.getOptions();
        String model = selectedModel.getClass().getName().toLowerCase(Locale.ROOT);
        String options = defaults != null ? defaults.getClass().getName().toLowerCase(Locale.ROOT) : "";
        return OTHER_PROVIDER_PACKAGES.stream().anyMatch(name -> model.contains(name) || options.contains(name));
    }

    private static boolean isOpenAiOptions(Object options) {
        return options != null && options.getClass().getName().equals(OPENAI_CHAT_OPTIONS_CLASS);
    }

    private static String resolveModelName(ExecutionContext context, ChatModel selectedModel, ChatOptions explicitOptions) {
        String explicitRequest = null;
        String selectedModelHint = null;
        ChatOptions defaultOptions = selectedModel != null ? selectedModel.getOptions() : null;
        if (context != null) {
            explicitRequest = firstNonBlank(
                    context.getPreferredModel(),
                    metadataText(context, "preferredModel"),
                    metadataText(context, "requestedModelId"));
            selectedModelHint = firstNonBlank(
                    metadataText(context, "runtimeModelId"),
                    metadataText(context, "selectedModelId"),
                    metadataText(context, "providerResponseModel"));
        }
        if (isOpenAiModel(selectedModel, context) || isOpenAiOptions(explicitOptions) || isOpenAiOptions(defaultOptions)) {
            return firstNonBlank(
                    modelOf(explicitOptions),
                    modelOf(defaultOptions),
                    configuredOpenAiModel(),
                    explicitRequest,
                    selectedModelHint);
        }
        return firstNonBlank(
                explicitRequest,
                modelOf(explicitOptions),
                modelOf(defaultOptions),
                configuredOpenAiModel(),
                selectedModelHint);
    }

    private static String modelOf(ChatOptions options) {
        return options != null ? options.getModel() : null;
    }

    /** Spring AI 2's key first, then its deprecated alias with ".options", as a system property, then as a variable. */
    private static String configuredOpenAiModel() {
        return firstNonBlank(
                System.getProperty("spring.ai.openai.chat.model"),
                System.getenv("SPRING_AI_OPENAI_CHAT_MODEL"),
                System.getProperty("spring.ai.openai.chat.options.model"),
                System.getenv("SPRING_AI_OPENAI_CHAT_OPTIONS_MODEL"),
                CONFIGURED_OPENAI_MODEL.get());
    }

    private static String configuredChatProvider() {
        return firstNonBlank(
                System.getProperty("contexa.llm.selection.chat.priority"),
                System.getenv("CONTEXA_LLM_SELECTION_CHAT_PRIORITY"));
    }

    private static boolean matchesConfiguredModelPattern(String modelName, String propertyName, String envName) {
        if (modelName == null || modelName.isBlank()) {
            return false;
        }
        String configuredPatterns = firstNonBlank(
                System.getProperty(propertyName),
                System.getenv(envName),
                configuredPatternOverride(propertyName));
        if (configuredPatterns == null || configuredPatterns.isBlank()) {
            return false;
        }
        String resolvedModelName = modelName.trim();
        for (String rawPattern : configuredPatterns.split("[,;\\r\\n]+")) {
            String pattern = rawPattern.trim();
            if (pattern.isEmpty()) {
                continue;
            }
            try {
                if (Pattern.compile(pattern, Pattern.CASE_INSENSITIVE).matcher(resolvedModelName).matches()) {
                    return true;
                }
            } catch (PatternSyntaxException ex) {
                log.error("Ignoring invalid LLM model capability pattern '{}' from {}", pattern, propertyName);
            }
        }
        return false;
    }

    private static String configuredPatternOverride(String propertyName) {
        return switch (propertyName) {
            case OPENAI_MAX_COMPLETION_TOKEN_PATTERNS_PROPERTY -> CONFIGURED_OPENAI_MAX_COMPLETION_TOKEN_PATTERNS.get();
            case OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS_PROPERTY -> CONFIGURED_OPENAI_DEFAULT_SAMPLING_ONLY_PATTERNS.get();
            case OLLAMA_DISABLE_THINKING_PATTERNS_PROPERTY -> CONFIGURED_OLLAMA_DISABLE_THINKING_PATTERNS.get();
            default -> null;
        };
    }

    private static void setIfText(AtomicReference<String> target, String value) {
        if (value == null || value.isBlank()) {
            return;
        }
        target.set(value.trim());
    }

    private static String metadataText(ExecutionContext context, String key) {
        Object value = context.getMetadata().get(key);
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    private static String firstNonBlank(String... values) {
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                return value.trim();
            }
        }
        return null;
    }

    private static String text(Object value) {
        if (value == null) {
            return null;
        }
        String text = String.valueOf(value).trim();
        return text.isEmpty() ? null : text;
    }

    /** A provider field of the options through their provider's support; null for options no support reads. */
    private static Object read(ChatOptions options, ProviderOptionField field) {
        ProviderChatModelSupport support = ProviderChatModelSupports.ofOptions(options);
        return support != null ? support.read(options, field) : null;
    }

    private static boolean isOllamaModel(ChatModel selectedModel, ExecutionContext context) {
        if (selectedModel != null && selectedModel.getClass().getName().toLowerCase(Locale.ROOT).contains(".ollama.")) {
            return true;
        }
        Object provider = context != null ? context.getMetadata().get("selectedModelProvider") : null;
        return provider != null && String.valueOf(provider).trim().equalsIgnoreCase("ollama");
    }

    private static ChatOptions buildOllamaOptions(ExecutionContext context, ChatModel selectedModel, TieredLLMProperties tieredLLMProperties) {
        ChatOptions defaultOptions = selectedModel.getOptions();
        try {
            ProviderChatModelSupport ollama = ProviderChatModelSupports.ofProvider("ollama");
            if (ollama == null) {
                throw new IllegalStateException("Ollama chat options are not on the runtime classpath");
            }
            String modelName = determineOllamaModelName(context, selectedModel, tieredLLMProperties);
            ChatOptions.Builder<?> builder = ollama.builder(ollama.supportsOptions(defaultOptions) ? defaultOptions : null);
            if (modelName != null && !modelName.isBlank()) {
                builder.model(modelName);
            }
            if (context.getTemperature() != null) {
                builder.temperature(context.getTemperature());
            }
            if (context.getTopP() != null) {
                builder.topP(context.getTopP());
            }
            if (context.getSeed() != null) {
                ollama.write(builder, ProviderOptionField.SEED, context.getSeed());
            }
            if (context.getMaxTokens() != null) {
                ollama.write(builder, ProviderOptionField.NUM_PREDICT, context.getMaxTokens());
            }
            if (shouldDisableOllamaThinking(context, modelName)) {
                ollama.write(builder, ProviderOptionField.THINKING_OFF, Boolean.TRUE);
            }
            applyOllamaContextLength(context, defaultOptions, ollama, builder);
            return builder.build();
        } catch (RuntimeException e) {
            log.error("Failed to build Ollama options", e);
            return defaultOptions;
        }
    }

    /**
     * An Ollama server reads a prompt within its context length (num_ctx), 4,096 tokens unless a call asks for more,
     * and cuts the front of a longer prompt in silence, the system text first. A call therefore asks for one context,
     * the num_ctx of the Ollama options or else the configured context (16,384 tokens by default), so one model runner
     * serves every call (Ollama reloads the model for another length), and doubles it only for a prompt and answer that
     * do not fit, up to the largest configured context. Ollama's own refusal of a cut (truncate false) is not sent:
     * Spring AI puts it among the model options, which Ollama ignores as an unknown option; a cut is found from the
     * input tokens the server reports (UnifiedLLMOrchestrator).
     */
    static void applyOllamaContextLength(ExecutionContext context, ChatOptions defaultOptions,
                                         ProviderChatModelSupport ollama, ChatOptions.Builder<?> builder) {
        Object configuredValue = ollama.read(defaultOptions, ProviderOptionField.NUM_CTX);
        Integer configured = configuredValue instanceof Integer number ? number : null;
        int estimated = estimatedPromptTokens(context.getPrompt());
        int answer = context.getMaxTokens() != null && context.getMaxTokens() > 0
                ? context.getMaxTokens() : OLLAMA_DEFAULT_ANSWER_ROOM;
        long needed = (long) estimated + answer + OLLAMA_TEMPLATE_ROOM;
        int start = Math.max(OLLAMA_MIN_CONTEXT_LENGTH,
                configured != null && configured > 0 ? configured : CONFIGURED_OLLAMA_CONTEXT_LENGTH.get());
        int largest = Math.max(CONFIGURED_OLLAMA_MAX_CONTEXT_LENGTH.get(), start);
        int length = start;
        while (length < needed && length < largest) {
            length = (int) Math.min(largest, length * 2L);
        }
        if (needed > length) {
            log.error("[ProviderAwareChatOptionsFactory] The prompt of about {} tokens with room for a {}-token answer"
                    + " does not fit the largest context {} an Ollama call asks for; the server will cut it",
                    estimated, answer, length);
        }
        ollama.write(builder, ProviderOptionField.NUM_CTX, length);
        context.addMetadata(ExecutionContext.PROVIDER_CONTEXT_LENGTH, length);
        context.addMetadata(ExecutionContext.ESTIMATED_PROMPT_TOKENS, estimated);
    }

    /**
     * The input tokens of a prompt, estimated from above without the model's tokenizer: one token per three UTF-8
     * bytes (English text runs near four bytes a token; a Korean syllable takes three bytes and about one token).
     */
    static int estimatedPromptTokens(Prompt prompt) {
        if (prompt == null || prompt.getInstructions() == null) {
            return 0;
        }
        long bytes = 0;
        for (Message message : prompt.getInstructions()) {
            String text = message != null ? message.getText() : null;
            if (text != null) {
                bytes += text.getBytes(StandardCharsets.UTF_8).length;
            }
        }
        return (int) Math.min(Integer.MAX_VALUE, (bytes + 2) / 3);
    }

    private static String determineOllamaModelName(ExecutionContext context, ChatModel selectedModel, TieredLLMProperties tieredLLMProperties) {
        String selectedModelId = resolveSelectedModelId(context);
        if (selectedModelId != null) {
            return selectedModelId;
        }

        if (context.getPreferredModel() != null && !context.getPreferredModel().isEmpty()) {
            return context.getPreferredModel();
        }

        String selectedModelDefault = selectedModel != null && selectedModel.getOptions() != null
                ? selectedModel.getOptions().getModel() : null;
        if (selectedModelDefault != null && selectedModelDefault.isBlank()) {
            selectedModelDefault = null;
        }

        if (context.getAnalysisLevel() != null) {
            int tier = context.getAnalysisLevel().getDefaultTier();
            String configured = tieredLLMProperties != null ? tieredLLMProperties.getModelNameForTier(tier) : null;
            return configured != null && !configured.isBlank() ? configured : selectedModelDefault;
        }

        if (context.getTier() != null) {
            String configured = resolveConfiguredModelNameForTier(context.getTier(), tieredLLMProperties);
            return configured != null && !configured.isBlank() ? configured : selectedModelDefault;
        }

        if (context.getSecurityTaskType() != null) {
            int tier = context.getSecurityTaskType().getDefaultTier();
            String configured = tieredLLMProperties != null ? tieredLLMProperties.getModelNameForTier(tier) : null;
            return configured != null && !configured.isBlank() ? configured : selectedModelDefault;
        }

        String defaultModel = resolveConfiguredModelNameForTier(1, tieredLLMProperties);
        if (defaultModel == null || defaultModel.isBlank()) {
            defaultModel = selectedModelDefault;
        }
        if (defaultModel == null || defaultModel.isBlank()) {
            log.error("Model selection unavailable, using default model: {}", defaultModel);
        }
        return defaultModel;
    }

    public static String resolveSelectedModelId(ExecutionContext context) {
        if (context == null || context.getMetadata() == null) {
            return null;
        }
        for (String key : List.of("selectedModelId", "runtimeModelId", "requestedModelId")) {
            Object value = context.getMetadata().get(key);
            if (value != null) {
                String text = String.valueOf(value).trim();
                if (!text.isEmpty()) {
                    return text;
                }
            }
        }
        return null;
    }

    private static String resolveConfiguredModelNameForTier(Integer tier, TieredLLMProperties tieredLLMProperties) {
        if (tieredLLMProperties == null) {
            return null;
        }
        if (tier == null || tier <= 1) {
            return tieredLLMProperties.getModelNameForTier(1);
        }
        return tieredLLMProperties.getModelNameForTier(Math.min(tier, 2));
    }

    private static boolean shouldDisableOllamaThinking(ExecutionContext context, String modelName) {
        if (context == null) {
            return false;
        }
        Object metadataValue = context.getMetadata() != null ? context.getMetadata().get("disableOllamaThinking") : null;
        if (metadataValue instanceof Boolean bool) {
            return bool;
        }
        if (metadataValue instanceof String text) {
            return Boolean.parseBoolean(text);
        }
        if (modelName == null) {
            return false;
        }
        return matchesConfiguredModelPattern(
                modelName,
                OLLAMA_DISABLE_THINKING_PATTERNS_PROPERTY,
                OLLAMA_DISABLE_THINKING_PATTERNS_ENV);
    }
}
