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

import com.openai.client.OpenAIClient;
import com.openai.client.OpenAIClientAsync;
import java.util.Optional;
import org.springframework.ai.openai.OpenAiChatModel;

/**
 * OpenAI SDK clients of Contexa's own for an application's OpenAI chat model whose clients Spring AI built from
 * connection settings it keeps out of the model's options: the same settings and the application's HTTP client
 * customizers, on a connection pool and dispatcher of Contexa's own. Spring AI 1.1 built such a model on the
 * application's RestClient builder, whose request factory sent Contexa's calls over a connection of Contexa's own.
 */
public interface OpenAiModelClients {

    /**
     * Contexa's clients for the model, built from the connection settings the model's own clients were built from; empty
     * when those settings are not known for the model.
     */
    Optional<Clients> clientsFor(OpenAiChatModel model);

    /** A synchronous and an asynchronous OpenAI client. */
    record Clients(OpenAIClient sync, OpenAIClientAsync async) {
    }
}
