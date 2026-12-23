/* Copyright 2026 The Contexa Project */
package io.contexa.contexaiam.resource.service;

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacore.autonomous.repository.ZeroTrustActionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.CompositePermissionEvaluator;
import io.contexa.contexaiam.security.xacml.pdp.evaluation.method.CustomMethodSecurityExpressionHandler;
import io.contexa.contexaiam.security.xacml.pip.context.AuthorizationContext;
import io.contexa.contexaiam.security.xacml.pip.context.ContextHandler;
import io.contexa.contexaiam.security.xacml.prp.PolicyRetrievalPoint;
import org.aopalliance.intercept.MethodInterceptor;
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.aop.framework.autoproxy.DefaultAdvisorAutoProxyCreator;
import org.springframework.aop.support.DefaultPointcutAdvisor;
import org.springframework.aop.support.Pointcuts;
import org.springframework.aop.support.annotation.AnnotationMatchingPointcut;
import org.springframework.beans.factory.config.BeanDefinition;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.context.support.GenericApplicationContext;
import org.springframework.security.access.hierarchicalroles.NullRoleHierarchy;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.stereotype.Controller;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The catalog against the enforcement itself: every bean here stands behind the advisor's pointcut, and the identifier a call is
 * looked up by comes from {@link CustomMethodSecurityExpressionHandler}.
 */
class ProtectableMethodCatalogTest {

    private static final String HERE = ProtectableMethodCatalogTest.class.getName() + "$";

    /** What the enforcement looked policies up by, call after call. */
    private final List<String> enforced = new ArrayList<>();
    private GenericApplicationContext context;

    @AfterEach
    void close() {
        if (context != null) {
            context.close();
        }
    }

    @Test
    @DisplayName("A method annotated itself is intercepted under its own name, one without the annotation is not")
    void aMethodAnnotatedItself() {
        ProtectableMethodCatalog catalog = start(true, Orders.class);

        context.getBean(Orders.class).cancel("1", 2L);
        context.getBean(Orders.class).ordinary();

        assertThat(enforced).containsExactly(HERE + "Orders.cancel(String,Long)");
        assertThat(catalog.isIntercepted(HERE + "Orders.cancel(String,Long)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "Orders.ordinary()")).isFalse();
    }

    @Test
    @DisplayName("A name no method has, a class no bean has and a text that is no method are not intercepted")
    void anUnknownNameIsNotIntercepted() {
        ProtectableMethodCatalog catalog = start(true, Orders.class);

        assertThat(catalog.isIntercepted(HERE + "Orders.cancel(String)")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "Orders.cancelled(String,Long)")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "Orders.cancel(java.lang.String,java.lang.Long)")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "NoSuchClass.cancel(String,Long)")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "NoBean.run()")).isFalse();
        assertThat(catalog.isIntercepted("/orders/**")).isFalse();
        assertThat(catalog.isIntercepted("cancel()")).isFalse();
        assertThat(catalog.isIntercepted("")).isFalse();
        assertThat(catalog.isIntercepted(null)).isFalse();
    }

    @Test
    @DisplayName("An inherited method is intercepted under the class that declares it, not under the bean's class")
    void anInheritedMethod() {
        ProtectableMethodCatalog catalog = start(true, ChildOfBase.class);

        context.getBean(ChildOfBase.class).inherited("x");

        assertThat(enforced).containsExactly(HERE + "Base.inherited(String)");
        assertThat(catalog.isIntercepted(HERE + "Base.inherited(String)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "ChildOfBase.inherited(String)")).isFalse();
    }

    @Test
    @DisplayName("An override without its own annotation is intercepted under the class that overrides")
    void anOverriddenMethod() {
        ProtectableMethodCatalog catalog = start(true, ChildOfBase.class);

        context.getBean(ChildOfBase.class).overridden();

        assertThat(enforced).containsExactly(HERE + "ChildOfBase.overridden()");
        assertThat(catalog.isIntercepted(HERE + "ChildOfBase.overridden()")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "Base.overridden()")).isFalse();
    }

    @Test
    @DisplayName("A generic method is intercepted under the types the overriding class gives it")
    void aGenericMethodBehindABridge() {
        ProtectableMethodCatalog catalog = start(true, TextStore.class);

        GenericStore<String> store = context.getBean(TextStore.class);
        store.save("x");
        store.remove("x");

        assertThat(enforced).containsExactly(HERE + "TextStore.save(String)", HERE + "GenericStore.remove(Object)");
        assertThat(catalog.isIntercepted(HERE + "TextStore.save(String)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "GenericStore.remove(Object)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "TextStore.save(Object)")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "GenericStore.save(Object)")).isFalse();
    }

    @Test
    @DisplayName("An annotation on an interface method is intercepted under the class, a default method under the interface")
    void anAnnotationOnAnInterface() {
        ProtectableMethodCatalog catalog = start(true, PaymentsImpl.class);

        context.getBean(PaymentsImpl.class).pay(3);
        context.getBean(PaymentsImpl.class).refund();

        assertThat(enforced).containsExactly(HERE + "PaymentsImpl.pay(int)", HERE + "Payments.refund()");
        assertThat(catalog.isIntercepted(HERE + "PaymentsImpl.pay(int)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "Payments.refund()")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "Payments.pay(int)")).isFalse();
    }

    @Test
    @DisplayName("Behind a proxy of its interfaces only what the interfaces declare is intercepted")
    void aProxyOfTheInterfaces() {
        ProtectableMethodCatalog catalog = start(false, PaymentsImpl.class);

        context.getBean(Payments.class).pay(3);

        assertThat(enforced).containsExactly(HERE + "PaymentsImpl.pay(int)");
        assertThat(catalog.isIntercepted(HERE + "PaymentsImpl.pay(int)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "PaymentsImpl.onlyInTheClass()")).isFalse();
    }

    @Test
    @DisplayName("Every method of a class protected as a whole is intercepted, inherited ones included, static and final ones not")
    void aClassProtectedAsAWhole() {
        ProtectableMethodCatalog catalog = start(true, Whole.class);

        context.getBean(Whole.class).read();
        context.getBean(Whole.class).plain();
        context.getBean(Whole.class).packageVisible();

        assertThat(enforced).containsExactly(HERE + "Whole.read()", HERE + "Plain.plain()", HERE + "Whole.packageVisible()");
        assertThat(enforced).allMatch(catalog::isIntercepted);
        assertThat(catalog.isIntercepted(HERE + "Whole.helper()")).isFalse();
        assertThat(catalog.isIntercepted(HERE + "Whole.sealedOff()")).isFalse();
        assertThat(catalog.isIntercepted("java.lang.Object.toString()")).isFalse();
    }

    @Test
    @DisplayName("A public method of a package-private superclass is intercepted under the name the enforcement gives it")
    void aVisibilityBridge() {
        ProtectableMethodCatalog catalog = start(true, OpenChild.class);

        context.getBean(OpenChild.class).visible();

        assertThat(enforced).hasSize(1).allMatch(catalog::isIntercepted);
    }

    @Test
    @DisplayName("A controller counts too: the console lists it by address, the advisor intercepts its methods")
    void aController() {
        ProtectableMethodCatalog catalog = start(true, Desk.class);

        context.getBean(Desk.class).open();

        assertThat(enforced).containsExactly(HERE + "Desk.open()");
        assertThat(catalog.isIntercepted(HERE + "Desk.open()")).isTrue();
    }

    @Test
    @DisplayName("Answers for a lazy and for a prototype bean without making them")
    void answersWithoutMakingBeans() {
        Orders.made = 0;
        context = new GenericApplicationContext();
        RootBeanDefinition lazy = new RootBeanDefinition(Orders.class);
        lazy.setLazyInit(true);
        context.registerBeanDefinition("lazy", lazy);
        context.registerBean("declaredByItsInterface", Payments.class, PaymentsImpl::new,
                definition -> definition.setScope(BeanDefinition.SCOPE_PROTOTYPE));
        context.refresh();
        ProtectableMethodCatalog catalog = new ProtectableMethodCatalog(context.getBeanFactory());

        assertThat(catalog.isIntercepted(HERE + "Orders.cancel(String,Long)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "PaymentsImpl.pay(int)")).isTrue();
        assertThat(catalog.isIntercepted(HERE + "PaymentsImpl.onlyOrdinary()")).isFalse();
        assertThat(Orders.made).isZero();
    }

    @Test
    @DisplayName("Is ready once every bean definition is known")
    void isReadyOnceEveryDefinitionIsKnown() {
        context = new GenericApplicationContext();
        ProtectableMethodCatalog catalog = new ProtectableMethodCatalog(context.getBeanFactory());
        assertThat(catalog.isReady()).isFalse();

        context.refresh();

        assertThat(catalog.isReady()).isTrue();
    }

    /** The beans behind an auto-proxy creator with the pointcut of the {@code @Protectable} advisor. */
    private ProtectableMethodCatalog start(boolean classProxies, Class<?>... beanClasses) {
        PolicyRetrievalPoint policies = mock(PolicyRetrievalPoint.class);
        when(policies.findMethodPolicies(anyString())).thenAnswer(call -> {
            enforced.add(call.getArgument(0));
            return List.of();
        });
        ContextHandler contexts = mock(ContextHandler.class);
        when(contexts.create(any(), any(MethodInvocation.class))).thenReturn(mock(AuthorizationContext.class));
        CustomMethodSecurityExpressionHandler handler = new CustomMethodSecurityExpressionHandler(
                new SecurityZeroTrustProperties(), mock(CompositePermissionEvaluator.class), new NullRoleHierarchy(),
                policies, contexts, mock(AuditLogRepository.class), mock(ZeroTrustActionRepository.class));
        MethodInterceptor enforcement = invocation -> {
            handler.createEvaluationContext(() -> new TestingAuthenticationToken("user", "n/a"), invocation);
            return invocation.proceed();
        };
        context = new GenericApplicationContext();
        context.registerBean("creator", DefaultAdvisorAutoProxyCreator.class, () -> {
            DefaultAdvisorAutoProxyCreator creator = new DefaultAdvisorAutoProxyCreator();
            creator.setProxyTargetClass(classProxies);
            return creator;
        });
        context.registerBean("advisor", DefaultPointcutAdvisor.class, () -> new DefaultPointcutAdvisor(Pointcuts.union(
                new AnnotationMatchingPointcut(null, Protectable.class, true),
                new AnnotationMatchingPointcut(Protectable.class, true)), enforcement));
        for (Class<?> beanClass : beanClasses) {
            context.registerBeanDefinition(beanClass.getSimpleName(), new RootBeanDefinition(beanClass));
        }
        context.refresh();
        return new ProtectableMethodCatalog(context.getBeanFactory());
    }

    static class Orders {
        static int made;

        Orders() {
            made++;
        }

        @Protectable
        public void cancel(String id, Long version) {
        }

        public void ordinary() {
        }
    }

    static class NoBean {
        @Protectable
        public void run() {
        }
    }

    static class Base {
        @Protectable
        public String inherited(String value) {
            return value;
        }

        @Protectable
        public void overridden() {
        }
    }

    static class ChildOfBase extends Base {
        @Override
        public void overridden() {
        }
    }

    static class GenericStore<T> {
        @Protectable
        public void save(T value) {
        }

        @Protectable
        public void remove(T value) {
        }
    }

    static class TextStore extends GenericStore<String> {
        @Override
        public void save(String value) {
        }
    }

    interface Payments {
        @Protectable
        void pay(int amount);

        @Protectable
        default void refund() {
        }
    }

    static class PaymentsImpl implements Payments {
        @Override
        public void pay(int amount) {
        }

        @Protectable
        public void onlyInTheClass() {
        }

        public void onlyOrdinary() {
        }
    }

    static class Plain {
        public void plain() {
        }
    }

    @Protectable
    static class Whole extends Plain {
        public void read() {
        }

        void packageVisible() {
        }

        public static void helper() {
        }

        public final void sealedOff() {
        }
    }

    static class HiddenBase {
        @Protectable
        public void visible() {
        }
    }

    public static class OpenChild extends HiddenBase {
    }

    @Controller
    static class Desk {
        @Protectable
        public void open() {
        }
    }
}
