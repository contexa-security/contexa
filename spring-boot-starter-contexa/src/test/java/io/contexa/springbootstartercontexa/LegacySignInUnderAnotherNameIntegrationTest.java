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
import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacommon.security.bridge.subject.ContexaDelegation;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubject;
import io.contexa.contexacommon.security.bridge.subject.ContexaSubjectMapper;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties.EnforcementMode;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyCondition;
import io.contexa.contexaiam.domain.entity.policy.PolicyRule;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import io.contexa.contexaiam.repository.PolicyRepository;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Answer;
import io.contexa.springbootstartercontexa.LegacySignInApplication.Browser;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.ai.chat.model.ChatModel;
import org.springframework.ai.chat.model.ChatResponse;
import org.springframework.ai.chat.prompt.ChatOptions;
import org.springframework.ai.chat.prompt.Prompt;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.tomcat.servlet.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.servlet.ServletWebServerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;

import static io.contexa.springbootstartercontexa.LegacySignInApplication.settled;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * A user the application's Spring Security knows by one name and its mapper gives another id. Everything Contexa looks up for
 * that user is the same person's, whichever of the two names it is kept under: the failed sign-ins, the decision a policy
 * asks for and the person an agent acts for. Each is measured next to a user who has one name.
 */
@Timeout(900)
@EnabledIfEnvironmentVariable(named = "CONTEXA_TEST_DB_URL", matches = ".+")
class LegacySignInUnderAnotherNameIntegrationTest {

    private static final List<String> PROMPTS = new CopyOnWriteArrayList<>();

    private static LegacySignInApplication application;

    @BeforeAll
    static void start() throws Exception {
        application = LegacySignInApplication.start(Mapped.class);
        allowedByItsDecision("approve");
        application.mode(EnforcementMode.ENFORCE);
    }

    @AfterAll
    static void stop() throws Exception {
        application.close();
    }

    @ParameterizedTest
    @ValueSource(strings = {"plain", "mapped"})
    void theModelIsToldOfTheFailedSignIns(String kind) throws Exception {
        String user = kind + "-fails";
        Browser browser = application.browser();
        for (int attempt = 0; attempt < 3; attempt++) {
            assertThat(browser.post("/form/login", Map.of("username", user, "password", "wrong")).status()).isNotEqualTo(204);
        }
        signIn(browser, user);
        PROMPTS.clear();

        assertThat(browser.get("/form/sync/" + UUID.randomUUID()).value("user")).isEqualTo(idOf(user));

        assertThat(PROMPTS).isNotEmpty().anySatisfy(prompt -> assertThat(prompt).contains("FailedLogins: 3 in last"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"plain", "mapped"})
    void aPolicyReadsTheDecisionOfTheUser(String kind) throws Exception {
        String user = kind + "-policy";
        Browser browser = application.browser();
        signIn(browser, user);
        assertThat(browser.get("/form/approve/" + UUID.randomUUID()).status()).as("no decision yet").isEqualTo(403);
        application.released(idOf(user));
        browser.get("/form/sync/" + UUID.randomUUID());
        assertThat(settled(() -> application.actions().getCurrentAction(idOf(user)), action -> action == ZeroTrustAction.ALLOW))
                .isEqualTo(ZeroTrustAction.ALLOW);

        Answer approved = browser.get("/form/approve/" + UUID.randomUUID());

        assertThat(approved.status()).as(approved.body()).isEqualTo(200);
        assertThat(approved.body()).contains("approved");
    }

    /** The mapper says that an agent makes the request for the user: the request was evaluated as that very user. */
    @ParameterizedTest
    @ValueSource(strings = {"plain", "mapped"})
    void theAgentOfTheUserIsNotAskedForAnUnknownPerson(String kind) throws Exception {
        String user = kind + "-agent";
        Browser browser = application.browser();
        signIn(browser, user);

        Answer answer = browser.get("/form/sync/" + UUID.randomUUID());

        assertThat(answer.status()).as(answer.body()).isEqualTo(200);
        assertThat(answer.value("ran")).isEqualTo("yes");
    }

    private static void signIn(Browser browser, String user) throws Exception {
        assertThat(browser.post("/form/login", Map.of("username", user, "password", "pw")).status()).isEqualTo(204);
    }

    private static String idOf(String user) {
        return user.startsWith("mapped") ? "E." + user : user;
    }

    private static void allowedByItsDecision(String method) {
        Policy policy = new Policy();
        policy.setName("legacy " + method);
        policy.setDescription("legacy");
        policy.setEffect(Policy.Effect.ALLOW);
        policy.setPriority(100);
        policy.setApprovalStatus(Policy.ApprovalStatus.APPROVED);
        policy.setIsActive(true);
        PolicyTarget target = new PolicyTarget();
        target.setTargetType("METHOD");
        target.setTargetIdentifier(Approvals.class.getName() + "." + method + "(String)");
        policy.addTarget(target);
        PolicyCondition condition = new PolicyCondition();
        condition.setExpression("#ai.isAllowed()");
        PolicyRule rule = new PolicyRule();
        rule.addCondition(condition);
        policy.addRule(rule);
        application.bean(PolicyRepository.class).saveAndFlush(policy);
    }

    public static class Approvals {

        @Protectable(verificationRequired = false)
        public String approve(String run) {
            return "approved";
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAutoConfiguration
    @EnableAISecurity
    static class Mapped extends LegacySignInPages {

        /** Jetty is on the class path of these tests too. */
        @Bean
        ServletWebServerFactory tomcat() {
            return new TomcatServletWebServerFactory();
        }

        /** The staff table knows nobody by the ids the mapper gives. */
        @Bean
        UserDetailsService staff() {
            return name -> {
                if (name.startsWith("E.")) {
                    throw new UsernameNotFoundException(name);
                }
                return User.withUsername(name).password("{noop}pw").authorities("ROLE_SALES").build();
            };
        }

        @Bean
        ContexaSubjectMapper people() {
            return user -> {
                String id = idOf(user.getName());
                ContexaSubject.Builder subject = ContexaSubject.of(id, id + "@corp.example");
                if (user.getName().endsWith("-agent")) {
                    subject.delegation(ContexaDelegation.of("sales-assistant").objective("read orders")
                            .allowedOperations(List.of("READ")).build());
                }
                return Optional.of(subject.build());
            };
        }

        @Override
        @Bean
        ChatModel fixedChatModel() {
            ChatModel fixed = super.fixedChatModel();
            return new ChatModel() {
                @Override
                public ChatResponse call(Prompt prompt) {
                    PROMPTS.add(prompt.getContents());
                    return fixed.call(prompt);
                }

                @Override
                public ChatOptions getOptions() {
                    return fixed.getOptions();
                }
            };
        }

        @Bean
        Approvals approvals() {
            return new Approvals();
        }

        @Bean
        SecurityFilterChain formChain(HttpSecurity http) {
            return http.securityMatcher("/form/**").csrf(AbstractHttpConfigurer::disable)
                    .authorizeHttpRequests(requests -> requests.anyRequest().authenticated())
                    .formLogin(form -> form.loginProcessingUrl("/form/login")
                            .successHandler((request, response, user) -> response.setStatus(204))).build();
        }

        @RestController
        static class ApprovalPages {

            private final Approvals approvals;

            ApprovalPages(Approvals approvals) {
                this.approvals = approvals;
            }

            @GetMapping("/form/approve/{run}")
            String approve(@PathVariable String run) {
                return approvals.approve(run);
            }
        }
    }
}
