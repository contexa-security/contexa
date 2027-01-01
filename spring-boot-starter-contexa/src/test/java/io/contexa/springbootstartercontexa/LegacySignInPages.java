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
package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.RequestDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.springframework.ai.chat.messages.AssistantMessage;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.model.Generation;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.ai.document.Document;
import org.springframework.ai.embedding.Embedding;
import org.springframework.ai.embedding.EmbeddingModel;
import org.springframework.ai.embedding.EmbeddingRequest;
import org.springframework.ai.embedding.EmbeddingResponse;
import org.springframework.ai.vectorstore.SimpleVectorStore;
import org.springframework.ai.vectorstore.VectorStore;
import org.springframework.context.annotation.Bean;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The pages of every legacy application of these tests: what Contexa knows of the user of the request, written as one
 * {@code name=value} on a line. The model answers the same to every prompt, so the tests measure who a decision is made
 * for and applied to, never how good it is. An application of these tests extends it: Contexa leaves an imported
 * configuration of its own package to its auto-configuration.
 */
abstract class LegacySignInPages {

    /** What the model answers to the next prompts. */
    static volatile String action = "ALLOW";

    @Bean
    Orders orders() {
        return new Orders();
    }

    @Bean
    ChatModel fixedChatModel() {
        return new ChatModel() {
            @Override
            public ChatResponse call(Prompt prompt) {
                return new ChatResponse(List.of(new Generation(new AssistantMessage("{\"riskScore\":"
                        + ("ALLOW".equals(action) ? "0.1" : "0.95") + ",\"confidence\":0.9,\"action\":\"" + action
                        + "\",\"reasoning\":\"The fixed answer of the test\"}"))));
            }

            @Override
            public ChatOptions getOptions() {
                return ChatOptions.builder().build();
            }
        };
    }

    @Bean
    EmbeddingModel fixedEmbeddingModel() {
        return new EmbeddingModel() {
            @Override
            public EmbeddingResponse call(EmbeddingRequest request) {
                List<Embedding> embeddings = new ArrayList<>();
                for (int i = 0; i < request.getInstructions().size(); i++) {
                    embeddings.add(new Embedding(new float[]{0.1f, 0.2f, 0.3f, 0.4f}, i));
                }
                return new EmbeddingResponse(embeddings);
            }

            @Override
            public float[] embed(Document document) {
                return new float[]{0.1f, 0.2f, 0.3f, 0.4f};
            }
        };
    }

    @Bean(name = "contexaVectorStore")
    VectorStore contexaVectorStore(EmbeddingModel fixedEmbeddingModel) {
        return SimpleVectorStore.builder(fixedEmbeddingModel).build();
    }

    /** The protected work of the application, and the calls of it that ran. */
    public static class Orders {

        private final Set<String> ran = ConcurrentHashMap.newKeySet();

        @Protectable(verificationRequired = false)
        public String read(String run) {
            ran.add(run);
            return run;
        }

        @Protectable(verificationRequired = false, sync = true)
        public String export(String run) {
            ran.add(run);
            return run;
        }

        public boolean ran(String run) {
            return ran.contains(run);
        }
    }

    /** Spring registers it by itself, as a component inside the application's configuration. */
    @RestController
    static class Pages {

        private final Orders orders;

        Pages(Orders orders) {
            this.orders = orders;
        }

        @RequestMapping("/{way}/who")
        String who(HttpServletRequest request) {
            return view(request);
        }

        @RequestMapping("/{way}/open/{run}")
        String open(HttpServletRequest request) {
            return view(request);
        }

        @RequestMapping("/{way}/secured/{run}")
        String secured(@PathVariable String run, HttpServletRequest request) {
            String before = ContexaIdentity.userId(request);
            orders.read(run);
            return view(request) + "userBefore=" + before + "\nran=" + (orders.ran(run) ? "yes" : "no") + "\n";
        }

        @RequestMapping("/{way}/sync/{run}")
        String sync(@PathVariable String run, HttpServletRequest request) {
            String before = ContexaIdentity.userId(request);
            orders.export(run);
            return view(request) + "userBefore=" + before + "\nran=" + (orders.ran(run) ? "yes" : "no") + "\n";
        }

        @GetMapping("/{way}/ran/{run}")
        String ran(@PathVariable String run) {
            return "ran=" + (orders.ran(run) ? "yes" : "no") + "\n";
        }

        /** The application gives the session another id, as it does against session fixation. */
        @GetMapping("/{way}/rotate")
        String rotate(HttpServletRequest request) {
            request.getSession();
            String before = request.getSession().getId();
            return "changed=" + !before.equals(request.changeSessionId()) + "\n";
        }

        /** The session ends while the request is being worked on, before the protected method is called. */
        @GetMapping("/{way}/expire/{run}")
        String expire(@PathVariable String run, HttpServletRequest request) {
            HttpSession session = request.getSession(false);
            if (session != null) {
                session.invalidate();
            }
            orders.read(run);
            return "ran=" + (orders.ran(run) ? "yes" : "no") + "\n";
        }

        /** An answer made on another thread of Spring MVC's. */
        @GetMapping("/{way}/callable/{run}")
        Callable<String> callable(@PathVariable String run, HttpServletRequest request) {
            return () -> {
                orders.read(run);
                return view(request) + "ran=" + (orders.ran(run) ? "yes" : "no") + "\n";
            };
        }

        /** The protected method is called on the request's thread, and the answer is written later. */
        @GetMapping("/{way}/later/{run}")
        Callable<String> later(@PathVariable String run, HttpServletRequest request) {
            orders.read(run);
            return () -> view(request) + "ran=" + (orders.ran(run) ? "yes" : "no") + "\n";
        }

        @GetMapping("/{way}/forward/{run}")
        void forward(@PathVariable String way, @PathVariable String run, HttpServletRequest request,
                     HttpServletResponse response) throws Exception {
            request.getRequestDispatcher("/" + way + "/secured/" + run).forward(request, response);
        }

        @GetMapping("/{way}/include/{run}")
        void include(@PathVariable String way, @PathVariable String run, HttpServletRequest request,
                     HttpServletResponse response) throws Exception {
            request.getRequestDispatcher("/" + way + "/secured/" + run).include(request, response);
        }

        /** The application fails after its protected work; the error page is a dispatch of the container's. */
        @GetMapping("/{way}/fails/{run}")
        String fails(@PathVariable String run) {
            orders.read(run);
            throw new IllegalStateException("the application's own failure");
        }

        static String view(HttpServletRequest request) {
            ContexaIdentity identity = ContexaIdentity.current(request);
            StringBuilder view = new StringBuilder();
            line(view, "user", ContexaIdentity.userId(request));
            line(view, "source", identity != null ? identity.getSource() : null);
            line(view, "outcome", identity != null ? identity.getOutcome() : null);
            line(view, "problems", identity != null ? join(identity.getProblems()) : null);
            Object signIn = request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
            line(view, "signInUser", signIn instanceof AuthenticationStamp stamp ? stamp.principalId() : null);
            line(view, "signInAuthorities", signIn instanceof AuthenticationStamp stamp ? join(stamp.authorities()) : null);
            Authentication application = SecurityContextHolder.getContext().getAuthentication();
            line(view, "granted", application != null
                    ? join(application.getAuthorities().stream().map(GrantedAuthority::getAuthority).toList()) : null);
            Object granted = request.getAttribute(BridgeRequestAttributes.AUTHORIZATION_STAMP);
            line(view, "authorities", granted instanceof AuthorizationStamp stamp ? join(stamp.effectiveAuthorities()) : null);
            line(view, "dispatch", request.getDispatcherType() == DispatcherType.REQUEST ? null : request.getDispatcherType());
            line(view, "failed", request.getAttribute(RequestDispatcher.ERROR_STATUS_CODE));
            return view.toString();
        }

        private static String join(Iterable<?> values) {
            List<String> texts = new ArrayList<>();
            values.forEach(value -> texts.add(String.valueOf(value)));
            return String.join(",", texts);
        }

        private static void line(StringBuilder view, String name, Object value) {
            if (value != null) {
                view.append(name).append('=').append(value).append('\n');
            }
        }
    }
}
