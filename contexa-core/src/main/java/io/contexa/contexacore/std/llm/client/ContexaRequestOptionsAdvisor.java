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

import java.util.Collection;
import org.springframework.ai.chat.client.ChatClientRequest;
import org.springframework.ai.chat.client.ChatClientResponse;
import org.springframework.ai.chat.client.advisor.api.CallAdvisor;
import org.springframework.ai.chat.client.advisor.api.CallAdvisorChain;
import org.springframework.ai.chat.client.advisor.api.StreamAdvisor;
import org.springframework.ai.chat.client.advisor.api.StreamAdvisorChain;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.core.Ordered;
import reactor.core.publisher.Flux;

/**
 * Takes out of a request's options the fields Contexa leaves out of its own chat model instances' defaults for the
 * call: a sampling value the model refuses, a field the provider refused for the model, the sampling an older Claude
 * model refuses with thinking on. Spring AI 2's ChatClient merges a model's default options with the
 * request's before the first advisor and a request cannot take a default out, so the fields named in the advisor
 * parameter {@link #LEAVE_OUT} are taken out of the merged options here, next to the model call, on every round of a
 * tool call loop. A request without the parameter goes on as it is.
 */
public final class ContexaRequestOptionsAdvisor implements CallAdvisor, StreamAdvisor {

    /** The advisor parameter naming the fields to take out: "thinking", "temperature", "top_p", "top_k", "max_tokens". */
    public static final String LEAVE_OUT = "contexaRequestOptionsLeaveOut";

    public static final ContexaRequestOptionsAdvisor INSTANCE = new ContexaRequestOptionsAdvisor();

    private ContexaRequestOptionsAdvisor() {
    }

    @Override
    public ChatClientResponse adviseCall(ChatClientRequest request, CallAdvisorChain chain) {
        return chain.nextCall(withoutLeftOut(request));
    }

    @Override
    public Flux<ChatClientResponse> adviseStream(ChatClientRequest request, StreamAdvisorChain chain) {
        return chain.nextStream(withoutLeftOut(request));
    }

    static ChatClientRequest withoutLeftOut(ChatClientRequest request) {
        Object fields = request.context().get(LEAVE_OUT);
        ChatOptions options = request.prompt() != null ? request.prompt().getOptions() : null;
        if (!(fields instanceof Collection<?> names) || names.isEmpty() || options == null) {
            return request;
        }
        ChatOptions.Builder<?> builder = options.mutate();
        for (Object name : names) {
            switch (String.valueOf(name)) {
                case "temperature" -> builder.temperature(null);
                case "top_p" -> builder.topP(null);
                case "top_k" -> builder.topK(null);
                case "max_tokens" -> builder.maxTokens(null);
                case "thinking" -> {
                    ProviderChatModelSupport support = ProviderChatModelSupports.ofOptions(options);
                    if (support != null) {
                        support.write(builder, ProviderOptionField.ANTHROPIC_THINKING, null);
                    }
                }
                default -> {
                }
            }
        }
        Prompt prompt = request.prompt().mutate().chatOptions(builder.build()).build();
        return request.mutate().prompt(prompt).build();
    }

    @Override
    public String getName() {
        return "ContexaRequestOptionsAdvisor";
    }

    @Override
    public int getOrder() {
        return Ordered.LOWEST_PRECEDENCE - 2;
    }
}
