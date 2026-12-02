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
package io.contexa.contexacore.verification.capture;

import io.contexa.contexacommon.domain.context.DomainContext;
import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacommon.domain.SecurityEvent;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer1ContextualStrategy;
import io.contexa.contexacore.autonomous.tiered.strategy.Layer2ExpertStrategy;
import io.contexa.contexacore.std.components.prompt.PromptGenerationResult;
import io.contexa.contexacore.std.components.prompt.PromptGenerator;
import org.springframework.aop.Advisor;
import org.springframework.aop.AfterReturningAdvice;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.beans.factory.ObjectProvider;

import java.lang.reflect.Method;
import java.util.function.Consumer;
import java.util.function.Predicate;

/**
 * What the sealed evidence observes, as advisors of Contexa's own classes.
 * <p>
 * As {@code @Aspect} classes these needed {@code @EnableAspectJAutoProxy}, which turned aspect proxying on for the whole
 * application: an application that set {@code spring.aop.auto=false} got its own {@code @Aspect} classes applied anyway.
 * An advisor of the infrastructure role is applied by the proxy creator transactions already bring, and touches nothing
 * else.
 * <p>
 * Each advice looks its capture bean up the first time it runs and keeps it, instead of asking the bean factory at every
 * call: Contexa's analyses run these advices on threads of their own, also while the application closes, and with
 * Spring Framework 7.1.0 a bean lookup that meets the creation or destruction of a singleton on another thread can
 * deadlock (spring-framework issue 37516). An absent capture bean is looked up again at the next call.
 */
public final class SealedEvidenceAdvisors {

    private SealedEvidenceAdvisors() {
    }

    @SuppressWarnings("unchecked")
    public static Advisor promptCapture(ListableBeanFactory beans, ObjectProvider<SealedEvidencePromptCaptureAspect> aspect) {
        FoundOnce<SealedEvidencePromptCaptureAspect> capture = new FoundOnce<>(aspect);
        return advisor(beans, SealedEvidencePromptCaptureAspect.class, PromptGenerator.class,
                method -> "generatePrompt".equals(method.getName()) && method.getParameterCount() == 3
                        && AIRequest.class.isAssignableFrom(method.getParameterTypes()[0]),
                (returnValue, method, args, target) -> {
                    SealedEvidencePromptCaptureAspect found = capture.get();
                    if (found != null) {
                        found.capturePromptGenerationResult((AIRequest<? extends DomainContext>) args[0], (String) args[1],
                                (String) args[2], (PromptGenerationResult) returnValue);
                    }
                });
    }

    public static Advisor layer1Completion(ListableBeanFactory beans, ObjectProvider<SealedEvidenceLayer1CompletionAspect> aspect) {
        FoundOnce<SealedEvidenceLayer1CompletionAspect> completion = new FoundOnce<>(aspect);
        return evaluation(beans, SealedEvidenceLayer1CompletionAspect.class, Layer1ContextualStrategy.class, event -> {
            SealedEvidenceLayer1CompletionAspect found = completion.get();
            if (found != null) {
                found.completeAfterLayer1(event);
            }
        });
    }

    public static Advisor layer2Completion(ListableBeanFactory beans, ObjectProvider<SealedEvidenceLayer2CompletionAspect> aspect) {
        FoundOnce<SealedEvidenceLayer2CompletionAspect> completion = new FoundOnce<>(aspect);
        return evaluation(beans, SealedEvidenceLayer2CompletionAspect.class, Layer2ExpertStrategy.class, event -> {
            SealedEvidenceLayer2CompletionAspect found = completion.get();
            if (found != null) {
                found.completeAfterLayer2(event);
            }
        });
    }

    private static Advisor evaluation(ListableBeanFactory beans, Class<?> aspectType, Class<?> strategy,
                                      Consumer<SecurityEvent> completion) {
        return advisor(beans, aspectType, strategy,
                method -> "evaluate".equals(method.getName()) && method.getParameterCount() == 1
                        && SecurityEvent.class.equals(method.getParameterTypes()[0]),
                (returnValue, method, args, target) -> completion.accept((SecurityEvent) args[0]));
    }

    private static Advisor advisor(ListableBeanFactory beans, Class<?> aspectType, Class<?> target,
                                   Predicate<Method> observed, AfterReturningAdvice advice) {
        StaticMethodMatcherPointcut pointcut = new StaticMethodMatcherPointcut() {
            @Override
            public boolean matches(Method method, Class<?> targetClass) {
                return observed.test(method);
            }
        };
        // Asked when a bean is proxied, of the definitions: creating the aspect that early would take its store along.
        // Without the capture nothing is proxied, as before.
        pointcut.setClassFilter(type -> target.isAssignableFrom(type)
                && beans.getBeanNamesForType(aspectType, true, false).length > 0);
        return new DefaultPointcutAdvisor(pointcut, advice);
    }

    /**
     * A bean looked up until it is found, then kept: once found the bean factory is not asked again, while an absent bean
     * is looked up again at the next call. Spring's SingletonSupplier would keep an absent result as well.
     */
    private static final class FoundOnce<T> {

        private final ObjectProvider<T> provider;
        private volatile T found;

        FoundOnce(ObjectProvider<T> provider) {
            this.provider = provider;
        }

        T get() {
            T bean = found;
            if (bean == null) {
                bean = provider.getIfAvailable();
                found = bean;
            }
            return bean;
        }
    }
}
