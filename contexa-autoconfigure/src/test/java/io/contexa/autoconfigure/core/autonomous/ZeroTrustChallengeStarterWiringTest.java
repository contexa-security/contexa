/* Copyright 2026 The Contexa Project */
package io.contexa.autoconfigure.core.autonomous;

import io.contexa.contexacore.autonomous.execution.ZeroTrustChallengeFlowStarter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * F-6 (D-48): the starter the exception handler is given passes both answers to the identity module's starter, so a
 * CHALLENGE decided in the request asks an agent's accountable person to confirm instead of answering as for a person.
 */
class ZeroTrustChallengeStarterWiringTest {

    private final MockHttpServletRequest request = new MockHttpServletRequest();
    private final MockHttpServletResponse response = new MockHttpServletResponse();

    @Test
    @DisplayName("The starter given to the handler passes an agent's CHALLENGE answer to the identity module's starter")
    void theAgentAnswerGoesToTheIdentityModulesStarter() {
        ZeroTrustChallengeFlowStarter identity = mock(ZeroTrustChallengeFlowStarter.class);
        when(identity.answerAgentChallenge(any(), any())).thenReturn(true);

        ZeroTrustChallengeFlowStarter starter = starterOver(identity);

        assertThat(starter.answerAgentChallenge(request, response)).isTrue();
        verify(identity).answerAgentChallenge(request, response);
    }

    @Test
    @DisplayName("The starter given to the handler passes a person's step-up flow to the identity module's starter")
    void thePersonsFlowGoesToTheIdentityModulesStarter() {
        ZeroTrustChallengeFlowStarter identity = mock(ZeroTrustChallengeFlowStarter.class);
        when(identity.start(any(), any())).thenReturn(Optional.of("/contexa/step-up"));

        assertThat(starterOver(identity).start(request, response)).contains("/contexa/step-up");
    }

    @Test
    @DisplayName("Without the identity module's starter no flow starts and no agent answer is written")
    void withoutTheIdentityModuleNothingIsAnswered() {
        ZeroTrustChallengeFlowStarter starter = new CoreAutonomousAutoConfiguration.LookedUpChallengeFlowStarter(
                new StaticListableBeanFactory().getBeanProvider(ZeroTrustChallengeFlowStarter.class));

        assertThat(starter.start(request, response)).isEmpty();
        assertThat(starter.answerAgentChallenge(request, response)).isFalse();
    }

    private static ZeroTrustChallengeFlowStarter starterOver(ZeroTrustChallengeFlowStarter identity) {
        StaticListableBeanFactory beans = new StaticListableBeanFactory();
        beans.addBean("zeroTrustChallengeFilter", identity);
        return new CoreAutonomousAutoConfiguration.LookedUpChallengeFlowStarter(
                beans.getBeanProvider(ZeroTrustChallengeFlowStarter.class));
    }
}
