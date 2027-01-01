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
package io.contexa.autoconfigure.ai;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/** The strategy an application declares as a bean only, and the holder Contexa reads the signed-in user from. */
@DisplayName("A SecurityContextHolderStrategy the application declares as a bean only")
class HostSecurityContextHolderStrategyTest {

    private final Authentication starting = UsernamePasswordAuthenticationToken.authenticated("starter", null, List.of());
    private SecurityContextHolderStrategy before;

    @BeforeEach
    void remember() {
        before = SecurityContextHolder.getContextHolderStrategy();
    }

    @AfterEach
    void clear() {
        assertThat(SecurityContextHolder.getContextHolderStrategy()).as("nothing stays behind").isSameAs(before);
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("becomes the holder's as soon as it exists, and the one before it comes back when the application stops")
    void theBeanBecomesTheHoldersStrategy() {
        SecurityContextHolder.setContext(new SecurityContextImpl(starting));
        try (AnnotationConfigApplicationContext application = new AnnotationConfigApplicationContext(WithOne.class)) {
            SecurityContextHolderStrategy own = application.getBean(SecurityContextHolderStrategy.class);

            assertThat(SecurityContextHolder.getContextHolderStrategy()).isSameAs(own);
            assertThat(application.getBean(SeenByAnotherBean.class).strategy()).isSameAs(own);
            own.setContext(new SecurityContextImpl(UsernamePasswordAuthenticationToken.authenticated("kim01", null, List.of())));
            assertThat(SecurityContextHolder.getContext().getAuthentication().getName()).isEqualTo("kim01");
        }
        assertThat(SecurityContextHolder.getContext().getAuthentication()).as("the starting thread's own").isSameAs(starting);
    }

    @Test
    @DisplayName("is left alone when it writes to the holder itself, as the one Spring Security offers for tests does")
    void aBeanThatWritesToTheHolderIsLeftAlone() {
        SecurityContextHolder.setContext(new SecurityContextImpl(starting));
        try (AnnotationConfigApplicationContext application = new AnnotationConfigApplicationContext(WithOneOfTheHolder.class)) {
            assertThat(application.getBean(SecurityContextHolderStrategy.class)).isNotSameAs(before);
            assertThat(SecurityContextHolder.getContextHolderStrategy()).isSameAs(before);
            assertThat(SecurityContextHolder.getContext().getAuthentication()).as("the starting thread's own").isSameAs(starting);
        }
    }

    @Test
    @DisplayName("is used where Spring Security uses it: two of them are none")
    void twoBeansAreNone() {
        try (AnnotationConfigApplicationContext application = new AnnotationConfigApplicationContext(WithTwo.class)) {
            assertThat(application.getBeansOfType(SecurityContextHolderStrategy.class)).hasSize(2);
            assertThat(SecurityContextHolder.getContextHolderStrategy()).isSameAs(before);
        }
    }

    @Test
    @DisplayName("is the holder's where it needs a request, which the start of the application has not")
    void aBeanThatNeedsARequestBecomesTheHoldersStrategy() {
        try (AnnotationConfigApplicationContext application = new AnnotationConfigApplicationContext(WithOneOfTheRequest.class)) {
            assertThat(SecurityContextHolder.getContextHolderStrategy())
                    .isSameAs(application.getBean(SecurityContextHolderStrategy.class));
        }
    }

    @Test
    @DisplayName("is not put back over a strategy somebody set after the start")
    void aLaterStrategyStays() {
        SecurityContextHolderStrategy later = new Own();
        AnnotationConfigApplicationContext application = new AnnotationConfigApplicationContext(WithOne.class);
        SecurityContextHolder.setContextHolderStrategy(later);

        application.close();

        assertThat(SecurityContextHolder.getContextHolderStrategy()).isSameAs(later);
        SecurityContextHolder.setContextHolderStrategy(before);
    }

    record SeenByAnotherBean(SecurityContextHolderStrategy strategy) {
    }

    abstract static class Contexa {

        @Bean
        static HostSecurityContextHolderStrategy hostStrategy(ConfigurableListableBeanFactory beanFactory) {
            return new HostSecurityContextHolderStrategy(beanFactory);
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class WithOne extends Contexa {

        @Bean
        SecurityContextHolderStrategy own() {
            return new Own();
        }

        /** As Contexa's filters do that keep the strategy they were made with. */
        @Bean
        SeenByAnotherBean seen() {
            return new SeenByAnotherBean(SecurityContextHolder.getContextHolderStrategy());
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class WithTwo extends Contexa {

        @Bean
        SecurityContextHolderStrategy one() {
            return new Own();
        }

        @Bean
        SecurityContextHolderStrategy two() {
            return new Own();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class WithOneOfTheHolder extends Contexa {

        @Bean
        SecurityContextHolderStrategy ofTheHolder() {
            return new Own() {
                @Override
                public void clearContext() {
                    SecurityContextHolder.clearContext();
                }

                @Override
                public SecurityContext getContext() {
                    return SecurityContextHolder.getContext();
                }

                @Override
                public void setContext(SecurityContext context) {
                    SecurityContextHolder.setContext(context);
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class WithOneOfTheRequest extends Contexa {

        @Bean
        SecurityContextHolderStrategy ofTheRequest() {
            return new Own() {
                @Override
                public SecurityContext getContext() {
                    throw new IllegalStateException("no request on this thread");
                }
            };
        }
    }

    private static class Own implements SecurityContextHolderStrategy {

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
}
