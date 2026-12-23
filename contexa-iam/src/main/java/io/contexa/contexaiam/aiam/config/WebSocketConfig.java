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

package io.contexa.contexaiam.aiam.config;

import io.contexa.contexacommon.security.ContexaConsolePaths;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.messaging.support.AbstractSubscribableChannel;
import org.springframework.scheduling.TaskScheduler;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.task.TaskExecutor;
import org.springframework.lang.NonNull;
import org.springframework.messaging.Message;
import org.springframework.messaging.MessageChannel;
import org.springframework.messaging.simp.config.ChannelRegistration;
import org.springframework.messaging.simp.config.MessageBrokerRegistry;
import org.springframework.messaging.support.ChannelInterceptor;
import org.springframework.util.CustomizableThreadCreator;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.socket.WebSocketHandler;
import org.springframework.web.socket.config.annotation.StompEndpointRegistry;
import org.springframework.web.socket.config.annotation.WebSocketMessageBrokerConfigurationSupport;
import org.springframework.web.socket.server.support.DefaultHandshakeHandler;
import org.springframework.http.server.ServerHttpRequest;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;

import java.security.Principal;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;

@Configuration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class WebSocketConfig extends WebSocketMessageBrokerConfigurationSupport {
    private static final Logger log = LoggerFactory.getLogger(WebSocketConfig.class);

    static class SessionPrincipal implements Principal {
        private final String name;
        SessionPrincipal(String name) { this.name = name; }
        @Override public String getName() { return name; }
    }

    private final DefaultHandshakeHandler handshakeHandler = new DefaultHandshakeHandler() {
        @Override
        protected Principal determineUser(@NonNull ServerHttpRequest request,
                                          @NonNull WebSocketHandler wsHandler,
                                          @NonNull Map<String, Object> attributes) {
            Object existing = attributes.get("ws.principal");
            if (existing instanceof Principal) return (Principal) existing;

            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.isAuthenticated() && auth.getPrincipal() instanceof Principal principal) {
                attributes.put("ws.principal", principal);
                return principal;
            }

            SessionPrincipal p = new SessionPrincipal("sess-" + UUID.randomUUID());
            attributes.put("ws.principal", p);
            return p;
        }
    };

    @Override
    public void configureMessageBroker(MessageBrokerRegistry config) {
        config.setApplicationDestinationPrefixes("/app"); 
        config.enableSimpleBroker("/topic", "/queue");    
        config.setUserDestinationPrefix("/user");         
            }

    @Override
    public void registerStompEndpoints(StompEndpointRegistry registry) {
        // Under the console's own API, so that only a signed-in administrator connects. The interceptor decides which pages may.
        registry.addEndpoint(ContexaConsolePaths.WEB_SOCKET)
                .setAllowedOriginPatterns("*")
                .addInterceptors(new SameHostHandshakeInterceptor())
                .setHandshakeHandler(handshakeHandler)
                .withSockJS();
    }

    @Override
    public void configureClientInboundChannel(ChannelRegistration registration) {
        registration.taskExecutor()
                .corePoolSize(Runtime.getRuntime().availableProcessors())
                .maxPoolSize(Math.max(8, Runtime.getRuntime().availableProcessors() * 2))
                .queueCapacity(10000)
                .keepAliveSeconds(60);
        registration.interceptors(new ChannelInterceptor() {
            @Override public Message<?> preSend(Message<?> message, MessageChannel channel) {
                return message;
            }
        });
    }

    @Override
    public void configureClientOutboundChannel(ChannelRegistration registration) {
        registration.taskExecutor()
                .corePoolSize(Runtime.getRuntime().availableProcessors())
                .maxPoolSize(Math.max(8, Runtime.getRuntime().availableProcessors() * 2))
                .queueCapacity(10000)
                .keepAliveSeconds(60);
        registration.interceptors(new ChannelInterceptor() {
            @Override public Message<?> preSend(Message<?> message, MessageChannel channel) {
                return message;
            }
        });
    }

    /*
     * The executors and the scheduler of the message broker are generic types (Executor, TaskExecutor, TaskScheduler). They are not
     * candidates for injection by type, so that an application's own executor, its default executor of Spring Boot and its @Scheduled
     * tasks never end up on the threads of Contexa's message broker. Spring's own wiring names them by qualifier.
     */
    @Bean(defaultCandidate = false)
    @Override
    public TaskExecutor clientInboundChannelExecutor() {
        return (TaskExecutor) contexaThreads(super.clientInboundChannelExecutor(), "contexa-client-inbound-channel-");
    }

    @Bean(defaultCandidate = false)
    @Override
    public TaskExecutor clientOutboundChannelExecutor() {
        return (TaskExecutor) contexaThreads(super.clientOutboundChannelExecutor(), "contexa-client-outbound-channel-");
    }

    @Bean(defaultCandidate = false)
    @Override
    public Executor brokerChannelExecutor(@Qualifier("clientInboundChannel") AbstractSubscribableChannel clientInboundChannel,
                                          @Qualifier("clientOutboundChannel") AbstractSubscribableChannel clientOutboundChannel) {
        return contexaThreads(super.brokerChannelExecutor(clientInboundChannel, clientOutboundChannel), "contexa-broker-channel-");
    }

    @Bean(name = {"messageBrokerTaskScheduler", "messageBrokerSockJsTaskScheduler"}, defaultCandidate = false)
    @Override
    public TaskScheduler messageBrokerTaskScheduler() {
        return contexaThreads(super.messageBrokerTaskScheduler(), "contexa-message-broker-");
    }

    /**
     * Spring names the threads of a broker the same for every application ("clientInboundChannel-1", "MessageBroker-1"), so in a thread
     * dump Contexa's broker would read as the application's. The prefix is set the way Spring sets its own; nothing else of the pool changes.
     */
    private static <T> T contexaThreads(T executor, String prefix) {
        if (executor instanceof CustomizableThreadCreator creator) {
            creator.setThreadNamePrefix(prefix);
        }
        return executor;
    }

    /** Spring asks for the scheduler by type here; the scheduler is not a candidate by type, so it is named. */
    @Bean
    @Override
    public HandlerMapping stompWebSocketHandlerMapping(
            @Qualifier("subProtocolWebSocketHandler") WebSocketHandler subProtocolWebSocketHandler,
            @Qualifier("messageBrokerTaskScheduler") TaskScheduler messageBrokerTaskScheduler,
            @Qualifier("clientInboundChannel") AbstractSubscribableChannel clientInboundChannel) {
        return super.stompWebSocketHandlerMapping(subProtocolWebSocketHandler, messageBrokerTaskScheduler, clientInboundChannel);
    }
}

