/* Copyright 2026 The Contexa Project */
package io.contexa.autoconfigure.core.autonomous;

import io.contexa.contexacore.autonomous.execution.ZeroTrustEnforcementExceptionResolver;
import io.contexa.contexacore.autonomous.execution.ZeroTrustExceptionHandler;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.web.servlet.HandlerExceptionResolver;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/** The DispatcherServlet finds the resolver by type, an application's own lookup by type does not meet it. */
class ZeroTrustEnforcementResolverWiringTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withUserConfiguration(CoreAutonomousAutoConfiguration.EnforcementAnswerConfiguration.class)
            .withBean(ZeroTrustExceptionHandler.class, ZeroTrustExceptionHandler::new);

    @Test
    @DisplayName("The DispatcherServlet finds the Zero Trust enforcement resolver")
    void theDispatcherServletFindsTheResolver() {
        runner.run(context -> assertThat(context.getBeansOfType(HandlerExceptionResolver.class).values())
                .hasSize(1).first().isInstanceOf(ZeroTrustEnforcementExceptionResolver.class));
    }

    @Test
    @DisplayName("An application that looks for its resolver by type still finds its own")
    void anApplicationThatLooksForItsResolverByTypeStillFindsItsOwn() {
        HandlerExceptionResolver ownResolver = mock(HandlerExceptionResolver.class);

        runner.withBean("applicationResolver", HandlerExceptionResolver.class, () -> ownResolver)
                .run(context -> assertThat(context.getBeanProvider(HandlerExceptionResolver.class).getIfUnique())
                        .isSameAs(ownResolver));
    }

    @Test
    @DisplayName("An application without Spring MVC loads none of it")
    void anApplicationWithoutSpringMvcLoadsNoneOfIt() {
        runner.withClassLoader(new FilteredClassLoader(HandlerExceptionResolver.class))
                .run(context -> assertThat(context).hasNotFailed()
                        .doesNotHaveBean("contexaZeroTrustEnforcementExceptionResolver"));
    }
}
