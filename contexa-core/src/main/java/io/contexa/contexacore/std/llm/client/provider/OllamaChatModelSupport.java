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
package io.contexa.contexacore.std.llm.client.provider;

import io.contexa.contexacore.std.llm.client.ProviderChatModelSupport;
import io.contexa.contexacore.std.llm.client.ProviderCollaborators;
import io.contexa.contexacore.std.llm.client.ProviderOptionField;
import java.util.Optional;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.ollama.OllamaChatModel;
import org.springframework.ai.ollama.api.OllamaChatOptions;
import org.springframework.ai.ollama.api.ThinkOption;

/**
 * Ollama's chat models and options for Contexa. Contexa runs Ollama's layers on one model by naming the model in each
 * request, and makes no instance of an Ollama chat model: Spring AI 1.1's Ollama model had no copy of itself either.
 */
public final class OllamaChatModelSupport implements ProviderChatModelSupport {

    @Override
    public String provider() {
        return "ollama";
    }

    @Override
    public boolean supports(ChatModel model) {
        return model instanceof OllamaChatModel;
    }

    @Override
    public boolean supportsOptions(ChatOptions options) {
        return options instanceof OllamaChatOptions;
    }

    @Override
    public ChatOptions.Builder<?> builder(ChatOptions values) {
        if (values instanceof OllamaChatOptions ollama) {
            return ollama.mutate();
        }
        OllamaChatOptions.Builder builder = OllamaChatOptions.builder();
        if (values != null) {
            builder.combineWith(values.mutate());
        }
        return builder;
    }

    @Override
    public Optional<ChatModel> withDefaultOptions(ChatModel base, ChatOptions defaults, ProviderCollaborators collaborators) {
        return Optional.empty();
    }

    @Override
    public Object read(ChatOptions options, ProviderOptionField field) {
        if (!(options instanceof OllamaChatOptions ollama)) {
            return null;
        }
        return switch (field) {
            case NUM_CTX -> ollama.getNumCtx();
            case NUM_PREDICT -> ollama.getNumPredict();
            case SEED -> ollama.getSeed();
            case THINKING_OFF -> ThinkOption.ThinkBoolean.DISABLED.equals(ollama.getThinkOption()) ? Boolean.TRUE : null;
            default -> null;
        };
    }

    @Override
    public boolean write(ChatOptions.Builder<?> builder, ProviderOptionField field, Object value) {
        if (!(builder instanceof OllamaChatOptions.Builder ollama)) {
            return false;
        }
        switch (field) {
            case NUM_CTX -> ollama.numCtx((Integer) value);
            case NUM_PREDICT -> ollama.numPredict((Integer) value);
            case SEED -> ollama.seed((Integer) value);
            case THINKING_OFF -> ollama.thinkOption(Boolean.TRUE.equals(value) ? ThinkOption.ThinkBoolean.DISABLED : null);
            default -> {
                return false;
            }
        }
        return true;
    }
}
