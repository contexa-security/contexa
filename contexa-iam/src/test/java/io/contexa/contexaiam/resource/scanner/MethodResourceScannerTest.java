/* Copyright 2026 The Contexa Project */
package io.contexa.contexaiam.resource.scanner;

import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.swagger.v3.oas.annotations.Operation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class MethodResourceScannerTest {

    @Test
    @DisplayName("Scans @Protectable methods from the packages configured in the database")
    void scansProtectableMethodsFromConfiguredDatabasePackages() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"probe"});
        when(context.getBean("probe")).thenReturn(new ProbeService());
        when(settings.getResourceScannerBasePackages())
                .thenReturn(List.of("io.contexa.contexaiam.resource.scanner."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings);

        assertThat(scanner.scan()).singleElement()
                .satisfies(resource -> assertThat(resource.getResourceIdentifier()).contains("protectedOperation(String)"));
    }

    @Test
    @DisplayName("Excludes beans outside the packages configured in the database")
    void excludesBeansOutsideConfiguredDatabasePackages() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"probe"});
        when(context.getBean("probe")).thenReturn(new ProbeService());
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings);

        assertThat(scanner.scan()).isEmpty();
    }

    @Test
    @DisplayName("Does not make the application's beans outside the configured packages")
    void doesNotMakeTheApplicationsBeansOutsideTheConfiguredPackages() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"hostsLazyBean"});
        doReturn(ProbeService.class).when(context).getType("hostsLazyBean", false);
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings);

        assertThat(scanner.scan()).isEmpty();
        verify(context, never()).getBean("hostsLazyBean");
    }

    /** An application's methods were once not listed until someone wrote its package into the console. */
    @Test
    @DisplayName("Scans the application's own packages beside the configured ones")
    void scansTheApplicationsOwnPackagesBesideTheConfiguredOnes() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"probe"});
        when(context.getBean("probe")).thenReturn(new ProbeService());
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings,
                List.of("io.contexa.contexaiam.resource.scanner"));

        assertThat(scanner.scan()).singleElement()
                .satisfies(resource -> assertThat(resource.getResourceIdentifier()).contains("protectedOperation(String)"));
    }

    @Test
    @DisplayName("A package that only starts like the application's is not scanned")
    void aPackageThatOnlyStartsLikeTheApplicationsIsNotScanned() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"probe"});
        when(context.getBean("probe")).thenReturn(new ProbeService());
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings,
                List.of("io.contexa.contexaiam.resource.scan"));

        assertThat(scanner.scan()).isEmpty();
    }

    /** An application in the default package would otherwise turn the scan into a scan of every bean. */
    @Test
    @DisplayName("The default package is no package to scan")
    void theDefaultPackageIsNoPackageToScan() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"probe"});
        when(context.getBean("probe")).thenReturn(new ProbeService());
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings, List.of(""));

        assertThat(scanner.scan()).isEmpty();
    }

    /** The application's packages are scanned now, and a refresh must still not make its lazy and prototype beans. */
    @Test
    @DisplayName("Does not make the application's beans inside its packages either")
    void doesNotMakeTheApplicationsBeansInsideItsPackagesEither() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"hostsLazyBean"});
        doReturn(ProbeService.class).when(context).getType("hostsLazyBean", false);
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings,
                List.of("io.contexa.contexaiam.resource.scanner"));

        assertThat(scanner.scan()).singleElement()
                .satisfies(resource -> assertThat(resource.getResourceIdentifier()).contains("protectedOperation(String)"));
        verify(context, never()).getBean("hostsLazyBean");
    }

    /** The runtime protects every public method of a class annotated as a whole, so the console lists them too. */
    @Test
    @DisplayName("Lists the public methods of a class protected as a whole")
    void listsThePublicMethodsOfAClassProtectedAsAWhole() {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(new String[]{"whole"});
        doReturn(ProtectedAsAWhole.class).when(context).getType("whole", false);
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("io.contexa.contexaiam.resource.scanner."));

        MethodResourceScanner scanner = new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings);

        assertThat(scanner.scan()).singleElement()
                .satisfies(resource -> assertThat(resource.getResourceIdentifier()).contains("readEverything()"));
    }

    /** A METHOD policy is looked up by the class that declares the method, so the list names the method the same way. */
    @Test
    @DisplayName("Lists an inherited method once, under the class that declares it, and an override under its own class")
    void listsAnInheritedMethodUnderTheClassThatDeclaresIt() {
        List<ManagedResource> resources = scan(CardPayments.class, BankPayments.class);

        assertThat(resources).extracting(ManagedResource::getResourceIdentifier).containsExactlyInAnyOrder(
                Payments.class.getName() + ".refund(Long)",
                BankPayments.class.getName() + ".pay(Long)",
                CardPayments.class.getName() + ".pay(Long)");
        assertThat(resources).filteredOn(resource -> resource.getResourceIdentifier().contains("refund")).singleElement()
                .satisfies(resource -> {
                    assertThat(resource.getServiceOwner()).isEqualTo("Payments");
                    assertThat(resource.getSourceCodeLocation()).endsWith("MethodResourceScannerTest$Payments.java");
                });
    }

    @Test
    @DisplayName("Lists a method an interface protects once, without the bridge of its generic type")
    void listsAMethodAnInterfaceProtectsOnce() {
        assertThat(scan(OrderHandler.class)).extracting(ManagedResource::getResourceIdentifier)
                .containsExactly(OrderHandler.class.getName() + ".handle(String)");
    }

    @Test
    @DisplayName("Names a method with the developer's summary, or with its name as words")
    void namesAMethodWithTheWordsOfTheCode() {
        assertThat(scan(CardPayments.class))
                .extracting(ManagedResource::getFriendlyName, ManagedResource::getDescription)
                .containsExactlyInAnyOrder(tuple("Pay by card", "Charges the card at once"), tuple("Refund", null));
    }

    private static List<ManagedResource> scan(Class<?>... beanTypes) {
        ApplicationContext context = mock(ApplicationContext.class);
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(context.getBeanDefinitionNames()).thenReturn(Arrays.stream(beanTypes).map(Class::getName).toArray(String[]::new));
        for (Class<?> beanType : beanTypes) {
            doReturn(beanType).when(context).getType(beanType.getName(), false);
        }
        when(settings.getResourceScannerBasePackages()).thenReturn(List.of("io.contexa.contexaiam.resource.scanner."));
        return new MethodResourceScanner(context, ContexaJsonMappers.mapper(), settings).scan();
    }

    abstract static class Payments {
        @Protectable
        public abstract void pay(Long amount);

        @Protectable
        public void refund(Long amount) {
        }
    }

    static class CardPayments extends Payments {
        @Override
        @Protectable
        @Operation(summary = "Pay by card", description = "Charges the card at once")
        public void pay(Long amount) {
        }
    }

    static class BankPayments extends Payments {
        @Override
        @Protectable
        public void pay(Long amount) {
        }
    }

    interface Handler<T> {
        @Protectable
        void handle(T request);
    }

    static class OrderHandler implements Handler<String> {
        @Override
        public void handle(String request) {
        }
    }

    @Protectable
    static class ProtectedAsAWhole {
        public String readEverything() {
            return "everything";
        }

        public static String helper() {
            return "helper";
        }

        String notPublic() {
            return "not public";
        }
    }

    static class ProbeService {
        @Protectable
        public String protectedOperation(String value) {
            return value;
        }

        public String ordinaryOperation(String value) {
            return value;
        }
    }
}
