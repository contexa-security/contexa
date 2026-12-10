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
package io.contexa.autoconfigure;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.contexa.autoconfigure.ai.OwnershipStartupDiagnostics;
import io.contexa.autoconfigure.iam.admin.IamAgentRegistryAutoConfiguration;
import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationAuthorizer;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentNotices;
import io.contexa.contexacore.autonomous.agent.AgentRegistry;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentConfirmationStore;
import io.contexa.contexacore.autonomous.agent.SignedAgentConfirmationAuthorizer;
import io.contexa.contexacore.verification.evidence.EvidenceSigner;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.BeanFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.mock.env.MockEnvironment;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("Phase 0 autoconfigure regression tests (R-05 OSIV false positive, R-06 single lazy fallback HMAC signer)")
class Phase0AutoconfigureRegressionTest {

    @Test
    @DisplayName("R-05: CONTEXA_OWNED/FULL app does not emit Host JPA OSIV warning; HOST_OWNED app with OSIV=true does")
    void osivWarningEmittedOnlyWhenHostOwnsApplicationData() {
        Logger logger = (Logger) LoggerFactory.getLogger(OwnershipStartupDiagnostics.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            DefaultListableBeanFactory contexaOwnedBeans = new DefaultListableBeanFactory();
            contexaOwnedBeans.registerSingleton("entityManagerFactory", mock(EntityManagerFactory.class));
            contexaOwnedBeans.registerSingleton("environment", new MockEnvironment().withProperty("spring.jpa.open-in-view", "true"));
            ContexaOperatingProfile contexaOwned = new ContexaOperatingProfile(
                    SecurityMode.FULL, SecurityOwnershipMode.CONTEXA_OWNED, true, false);
            new OwnershipStartupDiagnostics(contexaOwnedBeans, contexaOwned, false).afterSingletonsInstantiated();

            assertThat(appender.list)
                    .extracting(ILoggingEvent::getFormattedMessage)
                    .noneMatch(msg -> msg.contains("Host JPA detected with spring.jpa.open-in-view=true"));

            appender.list.clear();

            DefaultListableBeanFactory hostOwnedBeans = new DefaultListableBeanFactory();
            hostOwnedBeans.registerSingleton("entityManagerFactory", mock(EntityManagerFactory.class));
            hostOwnedBeans.registerSingleton("environment", new MockEnvironment().withProperty("spring.jpa.open-in-view", "true"));
            ContexaOperatingProfile hostOwned = new ContexaOperatingProfile(
                    SecurityMode.SANDBOX, SecurityOwnershipMode.HOST_OWNED, false, false);
            new OwnershipStartupDiagnostics(hostOwnedBeans, hostOwned, false).afterSingletonsInstantiated();

            assertThat(appender.list)
                    .extracting(ILoggingEvent::getFormattedMessage)
                    .anyMatch(msg -> msg.contains("Host JPA detected with spring.jpa.open-in-view=true"));
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("R-06: When primary EvidenceSigner is absent, both agentConfirmationService and agentConfirmationAuthorizer share one lazy FallbackSignerHolder instance (never generating duplicate ephemeral keys)")
    void fallbackSignerIsLazyAndSharedAcrossBothWiringSites() throws Exception {
        // 1. Structural check: IamAgentRegistryAutoConfiguration must NOT hold an eager static EvidenceSigner field.
        for (Field field : IamAgentRegistryAutoConfiguration.class.getDeclaredFields()) {
            assertThat(EvidenceSigner.class.isAssignableFrom(field.getType()))
                    .as("Eager static EvidenceSigner field would generate an extra ephemeral key even when a primary EvidenceSigner bean exists: %s", field.getName())
                    .isFalse();
        }

        // 2. When no primary EvidenceSigner bean exists, invoking BOTH wiring sites must execute the fallback supplier
        //    and produce the exact same EvidenceSigner instance (at most 1 ephemeral key generated total).
        Logger signerLogger = (Logger) LoggerFactory.getLogger(HmacEvidenceSigner.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        signerLogger.addAppender(appender);
        try {
            ObjectProvider<EvidenceSigner> missingSignerProvider = mock(ObjectProvider.class);
            when(missingSignerProvider.getIfAvailable(any())).thenAnswer(inv -> {
                Supplier<EvidenceSigner> supplier = inv.getArgument(0);
                return supplier.get();
            });
            ObjectProvider authorizerProvider = mock(ObjectProvider.class);
            when(authorizerProvider.getIfAvailable(any())).thenAnswer(inv -> {
                Supplier<?> supplier = inv.getArgument(0);
                return supplier.get();
            });
            ObjectProvider auditProvider = mock(ObjectProvider.class);
            ObjectProvider propsProvider = mock(ObjectProvider.class);
            when(propsProvider.getIfAvailable(any())).thenAnswer(inv -> {
                Supplier<?> supplier = inv.getArgument(0);
                return supplier.get();
            });
            ObjectProvider containmentProvider = mock(ObjectProvider.class);
            ObjectProvider registryProvider = mock(ObjectProvider.class);

            IamAgentRegistryAutoConfiguration config = new IamAgentRegistryAutoConfiguration();
            AgentConfirmationService service = config.agentConfirmationService(
                    new InMemoryAgentConfirmationStore(),
                    authorizerProvider,
                    mock(AgentNotices.class),
                    mock(AgentRegistry.class),
                    auditProvider,
                    propsProvider,
                    missingSignerProvider,
                    containmentProvider);

            Class<?> nested = Class.forName(
                    IamAgentRegistryAutoConfiguration.class.getName() + "$AgentIdentityConfiguration");
            Constructor<?> nestedCtor = nested.getDeclaredConstructor();
            nestedCtor.setAccessible(true);
            Object nestedConfig = nestedCtor.newInstance();
            Method authorizerMethod = nested.getDeclaredMethod(
                    "agentConfirmationAuthorizer",
                    BeanFactory.class,
                    ObjectProvider.class,
                    ObjectProvider.class);
            authorizerMethod.setAccessible(true);
            AgentConfirmationAuthorizer secondAuthorizer = (AgentConfirmationAuthorizer) authorizerMethod.invoke(
                    nestedConfig, new DefaultListableBeanFactory(), registryProvider, missingSignerProvider);

            Field serviceAuthorizerField = AgentConfirmationService.class.getDeclaredField("authorizer");
            serviceAuthorizerField.setAccessible(true);
            Object firstAuthorizer = serviceAuthorizerField.get(service);

            assertThat(firstAuthorizer).isInstanceOf(SignedAgentConfirmationAuthorizer.class);
            assertThat(secondAuthorizer).isInstanceOf(SignedAgentConfirmationAuthorizer.class);

            Field signerField = SignedAgentConfirmationAuthorizer.class.getDeclaredField("signer");
            signerField.setAccessible(true);
            Object firstSigner = signerField.get(firstAuthorizer);
            Object secondSigner = signerField.get(secondAuthorizer);

            assertThat(firstSigner).isNotNull().isSameAs(secondSigner);

            long ephemeralLogs = appender.list.stream()
                    .map(ILoggingEvent::getFormattedMessage)
                    .filter(msg -> msg.contains("ephemeral"))
                    .count();
            assertThat(ephemeralLogs).isLessThanOrEqualTo(1L);

            // 3. When a primary signer IS present, passing it through skips the fallback signer entirely.
            String base64Key = Base64.getEncoder()
                    .encodeToString("test-secret-material-32-bytes-long".getBytes(StandardCharsets.UTF_8));
            EvidenceSigner primarySigner = HmacEvidenceSigner.of(Map.of("prod-key-1", base64Key), "prod-key-1");
            ObjectProvider<EvidenceSigner> presentSignerProvider = mock(ObjectProvider.class);
            when(presentSignerProvider.getIfAvailable(any())).thenReturn(primarySigner);

            AgentConfirmationService primaryService = config.agentConfirmationService(
                    new InMemoryAgentConfirmationStore(), authorizerProvider, mock(AgentNotices.class),
                    mock(AgentRegistry.class), auditProvider, propsProvider, presentSignerProvider, containmentProvider);
            Object primaryAuthorizer = serviceAuthorizerField.get(primaryService);
            assertThat(signerField.get(primaryAuthorizer)).isSameAs(primarySigner);
        } finally {
            signerLogger.detachAppender(appender);
        }
    }
}
