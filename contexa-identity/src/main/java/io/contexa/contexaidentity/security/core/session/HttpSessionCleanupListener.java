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
package io.contexa.contexaidentity.security.core.session;

import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.security.zerotrust.AbstractZeroTrustSecurityService;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import io.contexa.contexaidentity.security.statemachine.core.service.MfaStateMachineService;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import jakarta.servlet.http.HttpSessionIdListener;
import jakarta.servlet.http.HttpSessionListener;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.context.ApplicationContext;
import org.springframework.context.ApplicationContextAware;
import org.springframework.context.ApplicationListener;
import org.springframework.context.event.ContextClosedEvent;

/**
 * Releases the in-memory state tied to an HTTP session when the servlet container destroys the session or replaces
 * its id: the session's Zero Trust tracking and an MFA flow the user never finished. Both are reachable only through
 * that session, so nothing that is still in use is released.
 * <p>
 * The beans it calls are looked up once, when the application has started, and not at all once its application
 * context has started closing. Spring Boot destroys the application's beans before it stops the web server, so the
 * sessions the server expires at the close come after those beans are gone, and what they held goes with the
 * application. A lookup then made the bean factory try to create a destroyed bean again, and with Spring Framework
 * 7.1.0 that attempt can deadlock with another thread's bean lookup (spring-framework issue 37516). Before the
 * application has started (a listener used without a context) the beans are looked up at each event, as before.
 */
@Slf4j
public class HttpSessionCleanupListener implements HttpSessionListener, HttpSessionIdListener, SmartInitializingSingleton,
        ApplicationContextAware, ApplicationListener<ContextClosedEvent> {

    private final ObjectProvider<ZeroTrustSecurityService> zeroTrustSecurityService;
    private final ObjectProvider<MfaSessionRepository> mfaSessionRepository;
    private final ObjectProvider<MfaStateMachineService> mfaStateMachineService;
    private volatile Collaborators started;
    private volatile boolean closing;
    private ApplicationContext applicationContext;

    public HttpSessionCleanupListener(
            ObjectProvider<ZeroTrustSecurityService> zeroTrustSecurityService,
            ObjectProvider<MfaSessionRepository> mfaSessionRepository,
            ObjectProvider<MfaStateMachineService> mfaStateMachineService) {
        this.zeroTrustSecurityService = zeroTrustSecurityService;
        this.mfaSessionRepository = mfaSessionRepository;
        this.mfaStateMachineService = mfaStateMachineService;
    }

    @Override
    public void setApplicationContext(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
    }

    /** The beans the cleanup calls, looked up once the application's singletons all exist. */
    @Override
    public void afterSingletonsInstantiated() {
        started = lookUp();
    }

    /** From the close of its own application context on, no session cleanup touches a bean (a child's close does not count). */
    @Override
    public void onApplicationEvent(ContextClosedEvent event) {
        if (applicationContext == null || event.getApplicationContext() == applicationContext) {
            closing = true;
        }
    }

    @Override
    public void sessionDestroyed(HttpSessionEvent event) {
        if (closing) {
            return;
        }
        Collaborators collaborators = collaborators();
        HttpSession session = event.getSession();
        forgetZeroTrustSession(collaborators, session.getId());
        MfaSessionRepository repository = collaborators.mfaSessions();
        String mfaSessionId = repository == null ? null : repository.sessionIdOf(session);
        if (mfaSessionId == null) {
            return;
        }
        try {
            MfaStateMachineService stateMachines = collaborators.stateMachines();
            if (stateMachines != null) {
                stateMachines.releaseStateMachine(mfaSessionId);
            }
            repository.forgetSession(mfaSessionId);
        } catch (RuntimeException e) {
            log.error("[HttpSessionCleanup] Failed to release the MFA flow of a destroyed session", e);
        }
    }

    @Override
    public void sessionIdChanged(HttpSessionEvent event, String oldSessionId) {
        if (closing) {
            return;
        }
        forgetZeroTrustSession(collaborators(), oldSessionId);
    }

    private Collaborators collaborators() {
        Collaborators collaborators = started;
        return collaborators != null ? collaborators : lookUp();
    }

    private Collaborators lookUp() {
        return new Collaborators(zeroTrustSecurityService.getIfAvailable(), mfaSessionRepository.getIfAvailable(),
                mfaStateMachineService.getIfAvailable());
    }

    private static void forgetZeroTrustSession(Collaborators collaborators, String sessionId) {
        if (collaborators.zeroTrust() instanceof AbstractZeroTrustSecurityService service) {
            try {
                service.forgetSession(sessionId);
            } catch (RuntimeException e) {
                log.error("[HttpSessionCleanup] Failed to forget a destroyed session", e);
            }
        }
    }

    /** The beans the cleanup calls; any of them may be absent. */
    private record Collaborators(ZeroTrustSecurityService zeroTrust, MfaSessionRepository mfaSessions,
                                 MfaStateMachineService stateMachines) {
    }
}
