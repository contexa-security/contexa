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

import org.springframework.ai.document.Document;
import org.springframework.ai.embedding.BatchingStrategy;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.embedding.EmbeddingOptions;
import org.springframework.ai.embedding.EmbeddingRequest;
import org.springframework.ai.embedding.EmbeddingResponse;

import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;
import org.springframework.ai.embedding.Embedding;

/**
 * The embedding model Contexa's vector store embeds with, each call through the gate of its model server, so an
 * embedding goes in before the chats waiting for the same server instead of queueing behind all of them there.
 */
public final class GatedEmbeddingModel implements EmbeddingModel {

    private static final ThreadLocal<PrecomputedQuery> PRECOMPUTED = new ThreadLocal<>();

    private record PrecomputedQuery(String text, float[] vector) {
    }

    /**
     * Scopes a single precomputed query embedding to the current thread so that {@code PgVectorSearchSettings}
     * can complete the embedding HTTP call and {@link ModelServerGate} wait outside a JDBC transaction before
     * entering the short read-only SQL transaction for {@code SET LOCAL ...} + similarity search.
     */
    public interface PrecomputedScope extends AutoCloseable {
        @Override
        void close();
    }

    public static PrecomputedScope withPrecomputed(String text, float[] vector) {
        if (text == null || vector == null) {
            return () -> { };
        }
        PrecomputedQuery previous = PRECOMPUTED.get();
        PRECOMPUTED.set(new PrecomputedQuery(text, vector));
        return () -> {
            if (previous == null) {
                PRECOMPUTED.remove();
            } else {
                PRECOMPUTED.set(previous);
            }
        };
    }

    private static float[] matchPrecomputed(String text) {
        PrecomputedQuery cached = PRECOMPUTED.get();
        return cached != null && Objects.equals(cached.text(), text) ? cached.vector() : null;
    }

    private final EmbeddingModel delegate;
    private final ModelServerGates gates;
    private final String modelName;

    public GatedEmbeddingModel(EmbeddingModel delegate, ModelServerGates gates) {
        this.delegate = delegate;
        this.gates = gates;
        this.modelName = gates != null ? gates.embeddingModelName(delegate) : CallKind.EMBEDDING.name();
    }

    /** The embedding model the calls go to. */
    public EmbeddingModel delegate() {
        return delegate;
    }

    @Override
    public EmbeddingResponse call(EmbeddingRequest request) {
        if (request != null && request.getInstructions() != null && request.getInstructions().size() == 1) {
            float[] precomputed = matchPrecomputed(request.getInstructions().get(0));
            if (precomputed != null) {
                return new EmbeddingResponse(List.of(new Embedding(precomputed, 0)));
            }
        }
        return gated(() -> delegate.call(request));
    }

    @Override
    public float[] embed(Document document) {
        return gated(() -> delegate.embed(document));
    }

    @Override
    public String getEmbeddingContent(Document document) {
        return delegate.getEmbeddingContent(document);
    }

    @Override
    public float[] embed(String text) {
        float[] precomputed = matchPrecomputed(text);
        if (precomputed != null) {
            return precomputed;
        }
        return gated(() -> delegate.embed(text));
    }

    @Override
    public List<float[]> embed(List<String> texts) {
        if (texts != null && texts.size() == 1) {
            float[] precomputed = matchPrecomputed(texts.get(0));
            if (precomputed != null) {
                return List.of(precomputed);
            }
        }
        return gated(() -> delegate.embed(texts));
    }

    @Override
    public List<float[]> embed(List<Document> documents, EmbeddingOptions options, BatchingStrategy batchingStrategy) {
        return gated(() -> delegate.embed(documents, options, batchingStrategy));
    }

    @Override
    public EmbeddingResponse embedForResponse(List<String> texts) {
        if (texts != null && texts.size() == 1) {
            float[] precomputed = matchPrecomputed(texts.get(0));
            if (precomputed != null) {
                return new EmbeddingResponse(List.of(new Embedding(precomputed, 0)));
            }
        }
        return gated(() -> delegate.embedForResponse(texts));
    }

    @Override
    public int dimensions() {
        return gated(delegate::dimensions);
    }

    private <T> T gated(Supplier<T> call) {
        ModelServerGate gate = gates != null ? gates.gateFor(delegate, CallKind.EMBEDDING) : null;
        if (gate == null) {
            return inScope(call);
        }
        ModelCallTimer timer = ModelCallTimer.current();
        ModelServerGate.Permit permit;
        try {
            permit = gate.enter(CallKind.EMBEDDING, modelName, gates.maxWaitMs(timer), timer);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Interrupted while waiting for model server " + gate.server().key(),
                    interrupted);
        }
        try (permit) {
            return permit.scope(() -> inScope(call)).call();
        } catch (RuntimeException failure) {
            if (ModelServerSignals.isOverload(failure)) {
                permit.overloaded();
            }
            throw failure;
        } catch (Exception unreachable) {
            // The embedding call throws no checked exception.
            throw new IllegalStateException(unreachable);
        }
    }

    /** The embedding runs as a model call of Contexa: the client's own retry stops at once for an unreachable server. */
    private static <T> T inScope(Supplier<T> call) {
        try {
            return ModelCallScope.call(call::get);
        } catch (RuntimeException failure) {
            throw failure;
        } catch (Exception unexpected) {
            // The embedding call throws no checked exception.
            throw new IllegalStateException(unexpected);
        }
    }
}
