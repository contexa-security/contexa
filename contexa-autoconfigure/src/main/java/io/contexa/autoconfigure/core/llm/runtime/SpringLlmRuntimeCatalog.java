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
package io.contexa.autoconfigure.core.llm.runtime;

import io.contexa.autoconfigure.compat.EmbeddingDimensionResolver;
import io.contexa.autoconfigure.core.llm.ContexaChatModelCopies;
import io.contexa.autoconfigure.core.llm.CoreLLMTieredAutoConfiguration;
import io.contexa.autoconfigure.properties.ContexaLlmBindingProperties;
import io.contexa.autoconfigure.properties.ContexaProperties;
import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeBinding;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeCatalog;
import io.contexa.contexacore.std.llm.runtime.LlmRuntimeType;
import lombok.extern.slf4j.Slf4j;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.util.StringUtils;

import java.util.*;
import java.util.stream.Collectors;

@Slf4j
public class SpringLlmRuntimeCatalog implements LlmRuntimeCatalog {

    private final ConfigurableApplicationContext applicationContext;
    private final ConfigurableListableBeanFactory beanFactory;
    private final ContexaProperties contexaProperties;
    private final ContexaLlmBindingProperties bindingProperties;

    /**
     * The model beans Contexa builds itself, by name. What they run is Contexa's own setting; the Spring AI property of the same provider
     * belongs to the application's bean of that provider, and reading it for Contexa's bean gave both the same model id.
     */
    private static final Set<String> CONTEXA_MODEL_BEANS = Set.of(
            "contexaOllamaChatModel", "contexaDedicatedOllamaEmbeddingModel", "contexaSharedOllamaEmbeddingModel");

    /** The chat models Contexa calls are its own instances of the application's beans. */
    private final ContexaChatModelCopies chatModelCopies;

    private volatile Snapshot snapshot;

    public SpringLlmRuntimeCatalog(
            ConfigurableApplicationContext applicationContext,
            ContexaProperties contexaProperties,
            ContexaLlmBindingProperties bindingProperties) {
        this.applicationContext = applicationContext;
        this.beanFactory = applicationContext.getBeanFactory();
        this.contexaProperties = contexaProperties;
        this.bindingProperties = bindingProperties;
        this.chatModelCopies = new ContexaChatModelCopies(applicationContext.getEnvironment(),
                ProviderCollaborators.of(beanFactory));
    }

    @Override
    public List<LlmRuntimeBinding> getChatBindings() {
        return ensureSnapshot().chatBindings();
    }

    @Override
    public List<LlmRuntimeBinding> getEmbeddingBindings() {
        return ensureSnapshot().embeddingBindings();
    }

    @Override
    public Optional<LlmRuntimeBinding> findChatBinding(String selector) {
        return findBinding(getChatBindings(), selector, ensureSnapshot().ambiguousChat());
    }

    @Override
    public Optional<LlmRuntimeBinding> findEmbeddingBinding(String selector) {
        return findBinding(getEmbeddingBindings(), selector, ensureSnapshot().ambiguousEmbedding());
    }

    @Override
    public ChatModel resolveChatModel(String selector) {
        LlmRuntimeBinding binding = findChatBinding(selector)
                .orElseThrow(() -> new IllegalStateException("No chat runtime binding found for selector: " + selector));
        return contexas(binding.getBeanName(), applicationContext.getBean(binding.getBeanName(), ChatModel.class),
                ChatModel.class);
    }

    @Override
    public EmbeddingModel resolveEmbeddingModel(String selector) {
        LlmRuntimeBinding binding = findEmbeddingBinding(selector)
                .orElseThrow(() -> new IllegalStateException("No embedding runtime binding found for selector: " + selector));
        return applicationContext.getBean(binding.getBeanName(), EmbeddingModel.class);
    }

    @Override
    public Optional<ChatModel> resolvePrimaryChatModel(String priorityConfig) {
        return resolvePrimary(getChatBindings(), priorityConfig, ChatModel.class, true);
    }

    @Override
    public Optional<ChatModel> resolveProviderChatModel(String provider) {
        // The fixed selection: the named provider's bindings only, never another provider's.
        return resolvePrimary(getChatBindings(), provider, ChatModel.class, false);
    }

    @Override
    public Optional<EmbeddingModel> resolvePrimaryEmbeddingModel(String priorityConfig) {
        return resolvePrimary(getEmbeddingBindings(), priorityConfig, EmbeddingModel.class, true);
    }

    @Override
    public Optional<ChatModel> resolveSpringPrimaryChatModel() {
        return resolveSpringPrimary(getChatBindings(), ChatModel.class, "chat", "contexa.llm.selection.chat.mode");
    }

    @Override
    public Optional<EmbeddingModel> resolveSpringPrimaryEmbeddingModel() {
        return resolveSpringPrimary(getEmbeddingBindings(), EmbeddingModel.class, "embedding", "contexa.llm.selection.embedding.mode");
    }

    private Snapshot ensureSnapshot() {
        Snapshot current = snapshot;
        if (current != null) {
            return current;
        }
        synchronized (this) {
            if (snapshot == null) {
                List<LlmRuntimeBinding> chatBindings = discoverBindings(ChatModel.class, LlmRuntimeType.CHAT, bindingProperties.getChat());
                List<LlmRuntimeBinding> embeddingBindings = discoverBindings(EmbeddingModel.class, LlmRuntimeType.EMBEDDING, bindingProperties.getEmbedding());
                Map<String, String> ambiguousChat = validateUniqueSelectors(chatBindings, "chat");
                Map<String, String> ambiguousEmbedding = validateUniqueSelectors(embeddingBindings, "embedding");
                snapshot = new Snapshot(chatBindings, embeddingBindings, ambiguousChat, ambiguousEmbedding);
            }
            return snapshot;
        }
    }

    private <T> Optional<T> resolvePrimary(List<LlmRuntimeBinding> bindings, String priorityConfig, Class<T> beanType,
                                           boolean anyBindingAfterThePriority) {
        RuntimeException firstFailure = null;
        for (String provider : parsePriority(priorityConfig)) {
            List<LlmRuntimeBinding> providerBindings = bindings.stream()
                    .filter(binding -> provider.equalsIgnoreCase(binding.getProvider()))
                    .sorted(bindingComparator())
                    .toList();
            for (LlmRuntimeBinding binding : providerBindings) {
                try {
                    return Optional.of(contexas(binding.getBeanName(),
                            applicationContext.getBean(binding.getBeanName(), beanType), beanType));
                }
                catch (RuntimeException ex) {
                    if (firstFailure == null) {
                        firstFailure = ex;
                    }
                    log.warn("LLM runtime provider '{}' binding '{}' is not ready: {}",
                            provider, binding.getBeanName(), ex.getMessage());
                }
            }
        }

        if (!anyBindingAfterThePriority) {
            return Optional.empty();
        }
        for (LlmRuntimeBinding binding : bindings.stream().sorted(bindingComparator()).toList()) {
            try {
                return Optional.of(contexas(binding.getBeanName(),
                        applicationContext.getBean(binding.getBeanName(), beanType), beanType));
            }
            catch (RuntimeException ex) {
                if (firstFailure == null) {
                    firstFailure = ex;
                }
                log.warn("LLM runtime binding '{}' is not ready: {}", binding.getBeanName(), ex.getMessage());
            }
        }

        if (firstFailure != null) {
            throw firstFailure;
        }
        return Optional.empty();
    }

    private <T> Optional<T> resolveSpringPrimary(
            List<LlmRuntimeBinding> bindings,
            Class<T> beanType,
            String runtimeType,
            String modeProperty) {
        if (bindings.isEmpty()) {
            return Optional.empty();
        }

        List<LlmRuntimeBinding> primaryBindings = bindings.stream()
                .filter(LlmRuntimeBinding::isPrimary)
                .sorted(bindingComparator())
                .toList();

        if (primaryBindings.size() > 1) {
            throw new IllegalStateException("Multiple " + runtimeType + " runtime bindings are marked primary: "
                    + describeBindings(primaryBindings)
                    + ". Keep only one @Primary Spring AI bean or switch to dynamic priority selection via "
                    + modeProperty + "=dynamic-priority.");
        }
        if (primaryBindings.size() == 1) {
            String beanName = primaryBindings.get(0).getBeanName();
            return Optional.of(contexas(beanName, applicationContext.getBean(beanName, beanType), beanType));
        }
        if (bindings.size() == 1) {
            String beanName = bindings.get(0).getBeanName();
            return Optional.of(contexas(beanName, applicationContext.getBean(beanName, beanType), beanType));
        }

        throw new IllegalStateException("Multiple " + runtimeType + " runtime bindings are available but none is marked primary: "
                + describeBindings(bindings)
                + ". Mark one Spring AI bean as @Primary or configure "
                + modeProperty + "=dynamic-priority with an explicit priority list.");
    }

    /**
     * What Contexa calls for a model bean: its own instance of an application's chat model, or the bean as it is
     * (Contexa's own model beans, embedding models).
     */
    private <T> T contexas(String beanName, T bean, Class<T> beanType) {
        if (beanType == ChatModel.class && bean instanceof ChatModel chat && !CONTEXA_MODEL_BEANS.contains(beanName)) {
            return beanType.cast(chatModelCopies.of(chat));
        }
        return bean;
    }

    private String describeBindings(List<LlmRuntimeBinding> bindings) {
        return bindings.stream()
                .map(binding -> binding.getBeanName() + "[provider=" + binding.getProvider() + ", model=" + binding.getModelId() + "]")
                .collect(Collectors.joining(", "));
    }

    private List<LlmRuntimeBinding> discoverBindings(
            Class<?> beanType,
            LlmRuntimeType runtimeType,
            Map<String, ContexaLlmBindingProperties.Binding> configuredBindings) {
        List<LlmRuntimeBinding> bindings = new ArrayList<>();
        Set<String> matchedConfigKeys = new LinkedHashSet<>();

        String[] beanNames = beanFactory.getBeanNamesForType(beanType, true, false);
        Arrays.sort(beanNames);
        for (String beanName : beanNames) {
            if (shouldSkip(beanName)) {
                continue;
            }
            List<Map.Entry<String, ContexaLlmBindingProperties.Binding>> matchedBindings = configuredBindings.entrySet().stream()
                    .filter(entry -> entry.getValue() != null && entry.getValue().isEnabled())
                    .filter(entry -> matchesBinding(entry.getKey(), entry.getValue(), beanName))
                    .toList();

            if (matchedBindings.isEmpty()) {
                bindings.add(createBinding(beanName, beanType, runtimeType, beanName, null));
                continue;
            }

            for (Map.Entry<String, ContexaLlmBindingProperties.Binding> entry : matchedBindings) {
                bindings.add(createBinding(beanName, beanType, runtimeType, entry.getKey(), entry.getValue()));
                matchedConfigKeys.add(entry.getKey());
            }
        }

        for (Map.Entry<String, ContexaLlmBindingProperties.Binding> entry : configuredBindings.entrySet()) {
            if (matchedConfigKeys.contains(entry.getKey()) || entry.getValue() == null || !entry.getValue().isEnabled()) {
                continue;
            }
            if (!StringUtils.hasText(entry.getValue().getBeanName())) {
                continue;
            }
            if (!beanFactory.containsBean(entry.getValue().getBeanName())) {
                log.warn("Configured LLM binding '{}' references missing bean '{}'", entry.getKey(), entry.getValue().getBeanName());
                continue;
            }
            bindings.add(createBinding(entry.getValue().getBeanName(), beanType, runtimeType, entry.getKey(), entry.getValue()));
        }

        return bindings.stream()
                .sorted(bindingComparator())
                .toList();
    }

    private LlmRuntimeBinding createBinding(
            String beanName,
            Class<?> beanType,
            LlmRuntimeType runtimeType,
            String bindingKey,
            ContexaLlmBindingProperties.Binding configuredBinding) {
        String runtimeId = normalize(bindingKey != null ? bindingKey : beanName);
        String provider = normalize(configuredBinding != null ? configuredBinding.getProvider() : null);
        if (provider == null) {
            provider = inferProvider(beanName, beanFactory.getType(beanName, false));
        }
        String modelId = normalize(configuredBinding != null ? configuredBinding.getModelId() : null);
        if (modelId == null) {
            modelId = inferModelId(beanName, beanType, runtimeType, provider);
        }

        Set<String> aliases = new LinkedHashSet<>();
        aliases.add(beanName);
        aliases.add(runtimeId);
        if (StringUtils.hasText(modelId)) {
            aliases.add(modelId);
        }
        if (configuredBinding != null && configuredBinding.getAliases() != null) {
            aliases.addAll(configuredBinding.getAliases());
        }

        return new LlmRuntimeBinding(
                runtimeId,
                beanName,
                provider,
                modelId,
                aliases,
                runtimeType,
                (configuredBinding != null && configuredBinding.isPrimary()) || isPrimaryBean(beanName),
                configuredBinding != null ? "configured" : "spring"
        );
    }

    private boolean matchesBinding(String key, ContexaLlmBindingProperties.Binding binding, String beanName) {
        if (key != null && key.equals(beanName)) {
            return true;
        }
        return StringUtils.hasText(binding.getBeanName()) && beanName.equals(binding.getBeanName().trim());
    }

    private boolean shouldSkip(String beanName) {
        return "contexaPrimaryChatModel".equals(beanName)
                || "contexaPrimaryEmbeddingModel".equals(beanName)
                || "contexaEmbeddingModel".equals(beanName);
    }

    private boolean isPrimaryBean(String beanName) {
        if (!beanFactory.containsBeanDefinition(beanName)) {
            return false;
        }
        return beanFactory.getBeanDefinition(beanName).isPrimary();
    }

    private String inferProvider(String beanName, Class<?> beanType) {
        String source = ((beanType != null ? beanType.getName() : "") + ":" + beanName).toLowerCase(Locale.ROOT);
        if (source.contains("ollama")) {
            return "ollama";
        }
        if (source.contains("anthropic") || source.contains("claude")) {
            return "anthropic";
        }
        if (source.contains("openai") || source.contains("azureopenai")) {
            return "openai";
        }
        if (source.contains("gemini") || source.contains("vertex")) {
            return "gemini";
        }
        if (source.contains("mistral")) {
            return "mistral";
        }
        if (source.contains("bedrock")) {
            return "bedrock";
        }
        if (source.contains("huggingface") || source.contains("hf")) {
            return "huggingface";
        }
        return "spring";
    }

    private String inferModelId(String beanName, Class<?> beanType, LlmRuntimeType runtimeType, String provider) {
        if (CONTEXA_MODEL_BEANS.contains(beanName)) {
            return contexaModelId(runtimeType);
        }
        String configuredModelId = configuredProviderModelId(provider, runtimeType);
        if (configuredModelId != null) {
            return configuredModelId;
        }
        return beanName;
    }

    private String contexaModelId(LlmRuntimeType runtimeType) {
        String configured = switch (runtimeType) {
            case CHAT -> contexaProperties.getLlm().getChat().getOllama().getModel();
            case EMBEDDING -> contexaProperties.getLlm().getEmbedding().getOllama().getModel();
        };
        if (StringUtils.hasText(configured)) {
            return configured.trim();
        }
        return switch (runtimeType) {
            case CHAT -> CoreLLMTieredAutoConfiguration.DEFAULT_OLLAMA_CHAT_MODEL;
            case EMBEDDING -> EmbeddingDimensionResolver.DEFAULT_OLLAMA_EMBEDDING_MODEL;
        };
    }

    private String configuredProviderModelId(String provider, LlmRuntimeType runtimeType) {
        if (!StringUtils.hasText(provider) || runtimeType == null) {
            return null;
        }
        Environment environment = applicationContext.getEnvironment();
        if (environment == null) {
            return null;
        }

        String normalizedProvider = provider.trim().toLowerCase(Locale.ROOT);
        List<String> keys = switch (runtimeType) {
            case CHAT -> chatModelPropertyKeys(normalizedProvider);
            case EMBEDDING -> embeddingModelPropertyKeys(normalizedProvider);
        };
        for (String key : keys) {
            String value = normalize(environment.getProperty(key));
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    /**
     * The properties naming a provider's chat model, Spring AI 2's key before its deprecated alias with ".options";
     * an Azure OpenAI deployment's name before the model, the deployment being what an Azure application names.
     */
    private List<String> chatModelPropertyKeys(String provider) {
        return switch (provider) {
            case "openai" -> openAiModelPropertyKeys(AzureOpenAiSettings.CHAT);
            case "anthropic" -> List.of("spring.ai.anthropic.chat.model", "spring.ai.anthropic.chat.options.model");
            case "ollama" -> List.of("spring.ai.ollama.chat.model", "spring.ai.ollama.chat.options.model");
            default -> List.of();
        };
    }

    private List<String> embeddingModelPropertyKeys(String provider) {
        return switch (provider) {
            case "openai" -> openAiModelPropertyKeys(AzureOpenAiSettings.EMBEDDING);
            case "ollama" -> List.of("spring.ai.ollama.embedding.model", "spring.ai.ollama.embedding.options.model");
            default -> List.of();
        };
    }

    private List<String> openAiModelPropertyKeys(String kind) {
        List<String> keys = new ArrayList<>();
        if (AzureOpenAiSettings.isAzure(applicationContext.getEnvironment(), kind)) {
            keys.addAll(AzureOpenAiSettings.deploymentNameKeys(kind));
        }
        keys.add("spring.ai.openai." + kind + ".model");
        keys.add("spring.ai.openai." + kind + ".options.model");
        return keys;
    }

    /**
     * Stops the start where two bindings answer to a name someone chose for one of them (a bean name, a runtime id, an alias).
     * A model id two of the application's own beans run is no such name: the application starts with them as it does alone,
     * and the id is kept as ambiguous, so that Contexa stops only when it is asked for that id (see findBinding).
     *
     * @return the model ids several of the application's beans run, each with the reason a request for it is refused
     */
    private Map<String, String> validateUniqueSelectors(List<LlmRuntimeBinding> bindings, String runtimeType) {
        Map<String, LlmRuntimeBinding> selectors = new LinkedHashMap<>();
        Map<String, String> ambiguous = new LinkedHashMap<>();
        for (LlmRuntimeBinding binding : bindings) {
            for (String selector : selectorsOf(binding)) {
                LlmRuntimeBinding existing = selectors.putIfAbsent(selector, binding);
                if (existing != null && !sameBinding(existing, binding)) {
                    if (sharedModelId(existing, binding, selector)) {
                        // the application's own bean and Contexa's run the same model: that is no ambiguity for the application, and a start must not stop for it
                        selectors.put(selector, isContexaModelBean(existing) ? existing : binding);
                        continue;
                    }
                    if (applicationModelId(existing, binding, selector)) {
                        ambiguous.putIfAbsent(selector, "Duplicate " + runtimeType + " runtime selector '" + selector + "' is the model of several of the "
                                + "application's beans: " + describeBinding(existing) + ", " + describeBinding(binding)
                                + ". Name the one Contexa uses by its bean name or its runtime id.");
                        continue;
                    }
                    throw new IllegalStateException("Duplicate " + runtimeType + " runtime selector '" + selector + "' is mapped by multiple bindings: "
                            + describeBinding(existing) + ", " + describeBinding(binding)
                            + ". Keep bean names, runtime ids, model ids, and aliases unique.");
                }
            }
        }
        return ambiguous;
    }

    /** Neither of the two is Contexa's own bean, and the selector is the model id both run (not a bean name or a runtime id). */
    private boolean applicationModelId(LlmRuntimeBinding first, LlmRuntimeBinding second, String selector) {
        return !isContexaModelBean(first) && !isContexaModelBean(second)
                && selector.equals(first.getModelId()) && selector.equals(second.getModelId())
                && !selector.equals(first.getBeanName()) && !selector.equals(second.getBeanName())
                && !selector.equals(first.getRuntimeId()) && !selector.equals(second.getRuntimeId());
    }

    private boolean isContexaModelBean(LlmRuntimeBinding binding) {
        return binding.getBeanName() != null && CONTEXA_MODEL_BEANS.contains(binding.getBeanName());
    }

    /** Exactly one of the two is Contexa's own bean, and the selector is the model id both run (not a bean name or a runtime id someone chose). */
    private boolean sharedModelId(LlmRuntimeBinding first, LlmRuntimeBinding second, String selector) {
        if (isContexaModelBean(first) == isContexaModelBean(second)) {
            return false;
        }
        return selector.equals(first.getModelId()) && selector.equals(second.getModelId());
    }

    private Set<String> selectorsOf(LlmRuntimeBinding binding) {
        Set<String> selectors = new LinkedHashSet<>();
        if (binding.getRuntimeId() != null) {
            selectors.add(binding.getRuntimeId());
        }
        if (binding.getBeanName() != null) {
            selectors.add(binding.getBeanName());
        }
        if (binding.getModelId() != null) {
            selectors.add(binding.getModelId());
        }
        selectors.addAll(binding.getAliases());
        return selectors;
    }

    private boolean sameBinding(LlmRuntimeBinding left, LlmRuntimeBinding right) {
        return Objects.equals(left.getBeanName(), right.getBeanName())
                && Objects.equals(left.getRuntimeId(), right.getRuntimeId())
                && Objects.equals(left.getModelId(), right.getModelId())
                && Objects.equals(left.getProvider(), right.getProvider());
    }

    private String describeBinding(LlmRuntimeBinding binding) {
        return binding.getBeanName() + "[runtimeId=" + binding.getRuntimeId()
                + ", provider=" + binding.getProvider()
                + ", model=" + binding.getModelId() + "]";
    }
    private Optional<LlmRuntimeBinding> findBinding(List<LlmRuntimeBinding> bindings, String selector, Map<String, String> ambiguous) {
        if (!StringUtils.hasText(selector)) {
            return Optional.empty();
        }
        String normalized = selector.trim();
        List<LlmRuntimeBinding> matched = bindings.stream().filter(binding -> binding.matches(normalized)).toList();
        if (matched.size() < 2) {
            return matched.stream().findFirst();
        }
        Optional<LlmRuntimeBinding> named = matched.stream()
                .filter(binding -> normalized.equals(binding.getRuntimeId()) || normalized.equals(binding.getBeanName())).findFirst()
                .or(() -> matched.stream().filter(this::isContexaModelBean).findFirst());
        if (named.isEmpty() && ambiguous.containsKey(normalized)) {
            // Contexa was asked for a model several of the application's beans run: picking one of them would be a guess
            throw new IllegalStateException(ambiguous.get(normalized));
        }
        return named.or(() -> matched.stream().findFirst());
    }

    private List<String> parsePriority(String priorityConfig) {
        if (!StringUtils.hasText(priorityConfig)) {
            return List.of();
        }
        return Arrays.stream(priorityConfig.split(","))
                .map(String::trim)
                .filter(value -> !value.isEmpty())
                .map(String::toLowerCase)
                .distinct()
                .toList();
    }

    private Comparator<LlmRuntimeBinding> bindingComparator() {
        return Comparator.comparing(LlmRuntimeBinding::isPrimary).reversed()
                .thenComparing(binding -> binding.getProvider() == null ? "zzzz" : binding.getProvider())
                .thenComparing(binding -> binding.getRuntimeId() == null ? "zzzz" : binding.getRuntimeId());
    }

    private String normalize(String value) {
        if (!StringUtils.hasText(value)) {
            return null;
        }
        return value.trim();
    }

    private record Snapshot(List<LlmRuntimeBinding> chatBindings, List<LlmRuntimeBinding> embeddingBindings,
                            Map<String, String> ambiguousChat, Map<String, String> ambiguousEmbedding) {
    }
}
