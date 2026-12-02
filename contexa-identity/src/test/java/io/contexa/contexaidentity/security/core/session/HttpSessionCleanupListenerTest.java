package io.contexa.contexaidentity.security.core.session;

import io.contexa.contexacore.infra.session.MfaSessionRepository;
import io.contexa.contexacore.security.zerotrust.AbstractZeroTrustSecurityService;
import io.contexa.contexacore.security.zerotrust.ZeroTrustSecurityService;
import io.contexa.contexaidentity.security.statemachine.core.service.MfaStateMachineService;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpSessionEvent;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.support.StaticListableBeanFactory;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.support.GenericApplicationContext;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The listener releases a session's Zero Trust tracking and unfinished MFA flow. Spring Boot destroys the application's
 * beans before it stops the web server, so the sessions the server expires at the close come after those beans are gone;
 * looking a bean up then makes the bean factory try to create it again, and with Spring Framework 7.1.0 that attempt can
 * deadlock with another thread's bean lookup (spring-framework issue 37516). The beans are therefore looked up once when
 * the application has started, and not at all once its context has started closing.
 */
class HttpSessionCleanupListenerTest {

    private final AbstractZeroTrustSecurityService zeroTrust = mock(AbstractZeroTrustSecurityService.class);
    private final MfaSessionRepository mfaSessions = mock(MfaSessionRepository.class);
    private final MfaStateMachineService stateMachines = mock(MfaStateMachineService.class);
    private final HttpSession session = mock(HttpSession.class);

    @Test
    @DisplayName("a destroyed session releases its unfinished MFA flow and its Zero Trust tracking")
    void aDestroyedSessionReleasesItsUnfinishedMfaFlowAndItsZeroTrustTracking() {
        when(session.getId()).thenReturn("http-session-1");
        when(mfaSessions.sessionIdOf(session)).thenReturn("mfa-session-1");

        listener().sessionDestroyed(new HttpSessionEvent(session));

        verify(zeroTrust).forgetSession("http-session-1");
        verify(stateMachines).releaseStateMachine("mfa-session-1");
        verify(mfaSessions).forgetSession("mfa-session-1");
    }

    @Test
    @DisplayName("a session without an MFA flow only forgets the Zero Trust tracking")
    void aSessionWithoutAnMfaFlowOnlyForgetsTheZeroTrustTracking() {
        when(session.getId()).thenReturn("http-session-2");

        listener().sessionDestroyed(new HttpSessionEvent(session));

        verify(zeroTrust).forgetSession("http-session-2");
        verify(stateMachines, never()).releaseStateMachine(any());
    }

    @Test
    @DisplayName("a replaced session id is forgotten")
    void aReplacedSessionIdIsForgotten() {
        listener().sessionIdChanged(new HttpSessionEvent(session), "old-session-id");

        verify(zeroTrust).forgetSession("old-session-id");
    }

    @Test
    @DisplayName("once the application has started, the beans are looked up once and not at each session")
    @SuppressWarnings("unchecked")
    void theBeansAreLookedUpOnceWhenTheApplicationHasStarted() {
        ObjectProvider<ZeroTrustSecurityService> zeroTrustProvider = mock(ObjectProvider.class);
        ObjectProvider<MfaSessionRepository> mfaProvider = mock(ObjectProvider.class);
        ObjectProvider<MfaStateMachineService> stateMachineProvider = mock(ObjectProvider.class);
        when(zeroTrustProvider.getIfAvailable()).thenReturn(zeroTrust);
        when(mfaProvider.getIfAvailable()).thenReturn(mfaSessions);
        when(stateMachineProvider.getIfAvailable()).thenReturn(stateMachines);
        when(session.getId()).thenReturn("http-session-3");
        HttpSessionCleanupListener listener = new HttpSessionCleanupListener(zeroTrustProvider, mfaProvider, stateMachineProvider);

        listener.afterSingletonsInstantiated();
        listener.sessionDestroyed(new HttpSessionEvent(session));
        listener.sessionDestroyed(new HttpSessionEvent(session));
        listener.sessionIdChanged(new HttpSessionEvent(session), "old-session-id");

        verify(zeroTrustProvider, times(1)).getIfAvailable();
        verify(mfaProvider, times(1)).getIfAvailable();
        verify(stateMachineProvider, times(1)).getIfAvailable();
        verify(zeroTrust, times(2)).forgetSession("http-session-3");
        verify(zeroTrust).forgetSession("old-session-id");
    }

    @Test
    @DisplayName("once its application context has started closing, a destroyed session looks up and calls no bean")
    @SuppressWarnings("unchecked")
    void afterTheCloseOfItsContextNoBeanIsTouched() {
        ObjectProvider<ZeroTrustSecurityService> zeroTrustProvider = mock(ObjectProvider.class);
        ObjectProvider<MfaSessionRepository> mfaProvider = mock(ObjectProvider.class);
        ObjectProvider<MfaStateMachineService> stateMachineProvider = mock(ObjectProvider.class);
        HttpSessionCleanupListener listener = new HttpSessionCleanupListener(zeroTrustProvider, mfaProvider, stateMachineProvider);
        GenericApplicationContext context = new GenericApplicationContext();
        listener.setApplicationContext(context);

        listener.onApplicationEvent(new ContextClosedEvent(context));
        listener.sessionDestroyed(new HttpSessionEvent(session));
        listener.sessionIdChanged(new HttpSessionEvent(session), "old-session-id");

        verifyNoInteractions(zeroTrustProvider, mfaProvider, stateMachineProvider, session);
    }

    @Test
    @DisplayName("the close of another application context, a child context among them, leaves the cleanup on")
    void theCloseOfAnotherContextLeavesTheCleanupOn() {
        when(session.getId()).thenReturn("http-session-4");
        HttpSessionCleanupListener listener = listener();
        listener.setApplicationContext(new GenericApplicationContext());

        listener.onApplicationEvent(new ContextClosedEvent(new GenericApplicationContext()));
        listener.sessionDestroyed(new HttpSessionEvent(session));

        verify(zeroTrust).forgetSession("http-session-4");
    }

    private HttpSessionCleanupListener listener() {
        StaticListableBeanFactory beans = new StaticListableBeanFactory();
        beans.addBean("zeroTrust", zeroTrust);
        beans.addBean("mfaSessions", mfaSessions);
        beans.addBean("stateMachines", stateMachines);
        ObjectProvider<ZeroTrustSecurityService> zeroTrustProvider = beans.getBeanProvider(ZeroTrustSecurityService.class);
        ObjectProvider<MfaSessionRepository> mfaProvider = beans.getBeanProvider(MfaSessionRepository.class);
        ObjectProvider<MfaStateMachineService> stateMachineProvider = beans.getBeanProvider(MfaStateMachineService.class);
        return new HttpSessionCleanupListener(zeroTrustProvider, mfaProvider, stateMachineProvider);
    }
}
