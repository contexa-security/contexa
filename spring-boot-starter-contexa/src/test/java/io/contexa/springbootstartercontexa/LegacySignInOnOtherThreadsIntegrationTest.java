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

import io.contexa.contexacommon.annotation.EnableAISecurity;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.concurrent.DelegatingSecurityContextCallable;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * Protected work on other threads than the request's. A user that reaches the thread is decided on there; where neither a
 * user nor a request does, the work is a batch's: it runs, and that it ran without a user is recorded.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInOnOtherThreadsIntegrationTest {

    @Test
    void theUserIsTheOneThatReachesTheThread() throws Exception {
        try (LegacySignInApplication application = LegacySignInApplication.start(WithThreads.class)) {
            application.mode(EnforcementMode.ENFORCE);
            assertThat(decidedOnAnotherThread(application, "form", "callable")).as("an answer of Spring MVC's").hasSize(1);
            assertThat(decidedOnAnotherThread(application, "session", "callable")).hasSize(1);
            assertThat(decidedOnAnotherThread(application, "form", "handed")).as("the security context handed on").hasSize(1);
            assertThat(ranWithoutUser(application)).isEmpty();
            assertThat(decidedOnAnotherThread(application, "form", "thread")).as("a plain thread gets nobody").isEmpty();
            assertThat(settled(() -> ranWithoutUser(application), found -> !found.isEmpty())).isNotEmpty();
            assertThat(decidedOnAnotherThread(application, "session", "thread")).isEmpty();
            assertThat(decidedOnAnotherThread(application, "session", "handed"))
                    .as("the user of a resolver is a request's: an application that hands work on declares a mapper").isEmpty();
        }
    }

    /** Spring Security's strategy that gives the user of a thread to the threads it starts, Contexa's own among them. */
    @Test
    void everyThreadInheritsTheUser() throws Exception {
        SecurityContextHolder.setStrategyName(SecurityContextHolder.MODE_INHERITABLETHREADLOCAL);
        try (LegacySignInApplication application = LegacySignInApplication.start(WithThreads.class)) {
            LegacySignInEnvironmentsIntegrationTest.bothSignIns(application);
            LegacySignInEnvironmentsIntegrationTest.manyUsersAtOnce(application);
            application.mode(EnforcementMode.ENFORCE);
            assertThat(decidedOnAnotherThread(application, "form", "thread")).as("a thread that inherits the user").hasSize(1);
        } finally {
            SecurityContextHolder.setStrategyName(SecurityContextHolder.MODE_THREADLOCAL);
        }
    }

    /** The application keeps its security context in a place of its own and says so with a bean alone, as Spring Security offers. */
    @Test
    void theUserIsInTheApplicationsOwnStrategy() throws Exception {
        SecurityContextHolderStrategy before = SecurityContextHolder.getContextHolderStrategy();
        try (LegacySignInApplication application = LegacySignInApplication.start(WithItsOwnStrategy.class)) {
            assertThat(SecurityContextHolder.getContextHolderStrategy()).isInstanceOf(OwnStrategy.class);
            LegacySignInEnvironmentsIntegrationTest.bothSignIns(application);
        }
        assertThat(SecurityContextHolder.getContextHolderStrategy()).isSameAs(before);
    }

    /** What was decided for a user who did nothing else. */
    private static List<String> decidedOnAnotherThread(LegacySignInApplication application, String way, String how)
            throws Exception {
        String user = how + "." + way;
        String run = UUID.randomUUID().toString();
        Answer answer = LegacySignInEnvironmentsIntegrationTest.signIn(application, way, user)
                .get("/" + way + "/on-a-" + how + "/" + run);
        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.body()).contains("ran=yes");
        return settled(() -> application.rows(
                "select user_id from ctxa_ai_security_decision_observation where user_id = ?", user), found -> !found.isEmpty());
    }

    private static List<String> ranWithoutUser(LegacySignInApplication application) throws Exception {
        return application.rows("select suppression_reason from ctxa_ai_security_llm_trigger_suppression"
                + " where suppression_reason = 'RAN_WITHOUT_USER' and user_id is null");
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class WithItsOwnStrategy extends LegacySignInEnvironmentsIntegrationTest.TwoSignIns {

        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        @Bean
        SecurityContextHolderStrategy ownStrategy() {
            return new OwnStrategy();
        }
    }

    private static final class OwnStrategy implements SecurityContextHolderStrategy {

        private final ThreadLocal<SecurityContext> held = new ThreadLocal<>();

        @Override
        public void clearContext() {
            held.remove();
        }

        @Override
        public SecurityContext getContext() {
            if (held.get() == null) {
                held.set(createEmptyContext());
            }
            return held.get();
        }

        @Override
        public void setContext(SecurityContext context) {
            held.set(context);
        }

        @Override
        public SecurityContext createEmptyContext() {
            return new SecurityContextImpl();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class WithThreads extends LegacySignInEnvironmentsIntegrationTest.TwoSignIns {

        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        /** Spring registers it by itself, as a component inside the application's configuration. */
        @RestController
        static class Work {

            private final Orders orders;

            Work(Orders orders) {
                this.orders = orders;
            }

            @GetMapping("/{way}/on-a-callable/{run}")
            Callable<String> callable(@PathVariable String run) {
                return () -> done(run);
            }

            @GetMapping("/{way}/on-a-thread/{run}")
            String thread(@PathVariable String run) throws Exception {
                return onAThread(() -> done(run));
            }

            @GetMapping("/{way}/on-a-handed/{run}")
            String handed(@PathVariable String run) throws Exception {
                return onAThread(new DelegatingSecurityContextCallable<>(() -> done(run), SecurityContextHolder.getContext()));
            }

            private String done(String run) {
                orders.export(run);
                return "ran=" + (orders.ran(run) ? "yes" : "no") + "\n";
            }

            private static String onAThread(Callable<String> work) throws InterruptedException {
                FutureTask<String> task = new FutureTask<>(work);
                new Thread(task, "legacy-worker").start();
                try {
                    return task.get();
                } catch (ExecutionException failed) {
                    return "failed=" + failed.getCause() + "\n";
                }
            }
        }
    }
}
