package io.contexa.autoconfigure.core.autonomous;

import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.blocking.BlockedStateProbe;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class CoreAutonomousEventAutoConfigurationDecisionProbeTest {

    @Test
    @SuppressWarnings("unchecked")
    void invalidatesRequestCacheAndChecksDelegatorAndAgentBlocks() {
        ZeroTrustActionRepository repo = mock(ZeroTrustActionRepository.class);
        ObjectProvider<ZeroTrustActionRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(repo);
        when(repo.getCurrentAction("alice::agent::bot-1", null)).thenReturn(ZeroTrustAction.ALLOW);
        when(repo.getCurrentAction("alice", null)).thenReturn(ZeroTrustAction.ALLOW);
        when(repo.getCurrentAction("bot-1", null)).thenReturn(ZeroTrustAction.BLOCK);

        BlockedStateProbe probe = CoreAutonomousEventAutoConfiguration.decisionInForce(provider);

        assertThat(probe.isBlocked("alice::agent::bot-1")).isTrue();
        verify(repo).invalidateRequestCache();
        verify(repo).getCurrentAction("bot-1", null);
    }

    @Test
    @SuppressWarnings("unchecked")
    void detectsDelegatorBlockForDelegatedAgentKey() {
        ZeroTrustActionRepository repo = mock(ZeroTrustActionRepository.class);
        ObjectProvider<ZeroTrustActionRepository> provider = mock(ObjectProvider.class);
        when(provider.getIfAvailable()).thenReturn(repo);
        when(repo.getCurrentAction("alice::agent::bot-1", null)).thenReturn(ZeroTrustAction.ALLOW);
        when(repo.getCurrentAction("alice", null)).thenReturn(ZeroTrustAction.BLOCK);

        BlockedStateProbe probe = CoreAutonomousEventAutoConfiguration.decisionInForce(provider);

        assertThat(probe.isBlocked("alice::agent::bot-1")).isTrue();
    }
}
