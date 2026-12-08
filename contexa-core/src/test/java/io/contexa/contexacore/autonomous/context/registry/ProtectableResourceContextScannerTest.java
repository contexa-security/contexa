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
package io.contexa.contexacore.autonomous.context.registry;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.contexa.contexacommon.annotation.Protectable;
import io.contexa.contexacommon.annotation.ResourceImportance;
import io.contexa.contexacore.autonomous.context.model.ResourceContextDescriptor;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;

import java.lang.reflect.Proxy;
import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import static org.assertj.core.api.Assertions.assertThat;

/** The startup scan puts every {@code @Protectable} method in the resource registry. */
class ProtectableResourceContextScannerTest {

    @Test
    @DisplayName("A protected method is registered with what its annotation declares")
    void aProtectedMethodIsRegisteredWithWhatItsAnnotationDeclares() {
        InMemoryResourceContextRegistry registry = scanned(new Operations());

        ResourceContextDescriptor export = registry.findByResourceId(Operations.class.getName() + "#exportDocuments")
                .orElseThrow();
        assertThat(export.resourceCategory()).isEqualTo("PROJECT_DOCUMENTS");
        assertThat(export.sensitivity()).isEqualTo("RESTRICTED");
        assertThat(export.allowedActionFamilies()).containsExactly("EXPORT");
        assertThat(export.privileged()).isNull();
        assertThat(export.exportSensitive()).isTrue();
    }

    @Test
    @DisplayName("A method that declares nothing is registered and states nothing")
    void aMethodThatDeclaresNothingIsRegisteredAndStatesNothing() {
        InMemoryResourceContextRegistry registry = scanned(new Operations());

        ResourceContextDescriptor read = registry.findByResourceId(Operations.class.getName() + "#readDocument")
                .orElseThrow();
        assertThat(read.resourceCategory()).isNull();
        assertThat(read.sensitivity()).isNull();
        assertThat(read.allowedActionFamilies()).isEmpty();
        assertThat(read.privileged()).isNull();
        assertThat(read.exportSensitive()).isNull();
        assertThat(registry.findByResourceId(Operations.class.getName() + "#health")).isEmpty();
    }

    @Test
    @DisplayName("A class level annotation protects every public method")
    void aClassLevelAnnotationProtectsEveryPublicMethod() {
        InMemoryResourceContextRegistry registry = scanned(new AdminOperations());

        assertThat(registry.findByResourceId(AdminOperations.class.getName() + "#grantRole").orElseThrow().privileged())
                .isTrue();
        assertThat(registry.findByResourceId(AdminOperations.class.getName() + "#revokeRole")).isPresent();
        assertThat(registry.findByResourceId(Object.class.getName() + "#toString")).isEmpty();
    }

    @Test
    @DisplayName("An interface proxy is registered under the interface method it calls")
    void anInterfaceProxyIsRegisteredUnderTheInterfaceMethodItCalls() {
        CustomerLookup proxy = (CustomerLookup) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {CustomerLookup.class}, (target, method, args) -> null);

        InMemoryResourceContextRegistry registry = scanned(proxy);

        assertThat(registry.findByResourceId(CustomerLookup.class.getName() + "#readCustomer").orElseThrow()
                .resourceCategory()).isEqualTo("CUSTOMER_RECORDS");
    }

    /** A method that says nothing about its importance is unspecified, and the annotation defaults so. */
    @Test
    @DisplayName("A method that declares no importance is unspecified")
    void aMethodThatDeclaresNoImportanceIsUnspecified() throws Exception {
        assertThat(Operations.class.getMethod("readDocument").getAnnotation(Protectable.class).importance())
                .isEqualTo(ResourceImportance.UNSPECIFIED);

        InMemoryResourceContextRegistry registry = scanned(new Operations());

        assertThat(registry.findByResourceId(Operations.class.getName() + "#readDocument").orElseThrow().importance())
                .isEqualTo(ResourceImportance.UNSPECIFIED);
        assertThat(registry.findByResourceId(Operations.class.getName() + "#exportDocuments").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.UNSPECIFIED);
    }

    /** The descriptor carries the importance the annotation declares, on a method, a class and a proxy. */
    @Test
    @DisplayName("The descriptor carries the importance the annotation declares")
    void theDescriptorCarriesTheImportanceTheAnnotationDeclares() {
        InMemoryResourceContextRegistry registry = scanned(new ImportanceOperations());

        assertThat(registry.findByResourceId(ImportanceOperations.class.getName() + "#listTitles").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.NON_SENSITIVE);
        assertThat(registry.findByResourceId(ImportanceOperations.class.getName() + "#exportAll").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.SENSITIVE);
        assertThat(registry.findByResourceId(ImportanceOperations.class.getName() + "#readRecord").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.SENSITIVE);

        InMemoryResourceContextRegistry classLevel = scanned(new SensitiveClass());
        assertThat(classLevel.findByResourceId(SensitiveClass.class.getName() + "#readRecord").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.SENSITIVE);
        // The method's own declaration is the one the publisher finds, so it wins over the class's.
        assertThat(classLevel.findByResourceId(SensitiveClass.class.getName() + "#listTitles").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.NON_SENSITIVE);

        SensitiveLookup proxy = (SensitiveLookup) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {SensitiveLookup.class}, (target, method, args) -> null);
        assertThat(scanned(proxy).findByResourceId(SensitiveLookup.class.getName() + "#readCustomer").orElseThrow()
                .importance()).isEqualTo(ResourceImportance.SENSITIVE);
    }

    /** A descriptor built the old way, without an importance, states none. */
    @Test
    @DisplayName("A descriptor built without an importance states none")
    void aDescriptorBuiltWithoutAnImportanceStatesNone() {
        ResourceContextDescriptor descriptor = new ResourceContextDescriptor("resource", null, null, "CATEGORY",
                "INTERNAL", List.of(), List.of("READ"), null, null);

        assertThat(descriptor.importance()).isEqualTo(ResourceImportance.UNSPECIFIED);
    }

    @Test
    @DisplayName("A descriptor the host defines replaces the scanned one")
    void aDescriptorTheHostDefinesReplacesTheScannedOne() {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("operations", new Operations());
        beanFactory.registerSingleton("exportDescriptor", new ResourceContextDescriptor(
                Operations.class.getName() + "#exportDocuments", "DOCUMENT", "Project export", "TRANSFER_PACKAGES",
                "CONFIDENTIAL", List.of(), List.of("EXPORT"), null, true));
        InMemoryResourceContextRegistry registry = new InMemoryResourceContextRegistry();

        new ProtectableResourceContextScanner(beanFactory, registry).afterSingletonsInstantiated();

        ResourceContextDescriptor export = registry.findByResourceId(Operations.class.getName() + "#exportDocuments")
                .orElseThrow();
        assertThat(export.resourceCategory()).isEqualTo("TRANSFER_PACKAGES");
        assertThat(export.businessLabel()).isEqualTo("Project export");
        // The other protected method of the bean is still the scanned one.
        assertThat(registry.findByResourceId(Operations.class.getName() + "#readDocument")).isPresent();
    }

    /** A call of a final method runs on the proxy itself: the application answered 500 and the start said nothing. */
    @Test
    @DisplayName("The start names a protected method that is final")
    void theStartNamesAProtectedMethodThatIsFinal() {
        List<String> warnings = warningsOf(new WithFinalMethods());

        assertThat(warnings).anySatisfy(warning -> assertThat(warning)
                .contains(WithFinalMethods.class.getName() + "#finalRead").contains("final"));
    }

    @Test
    @DisplayName("The start names a final method of a protected class that is not annotated itself")
    void theStartNamesAFinalMethodOfAProtectedClassThatIsNotAnnotatedItself() {
        List<String> warnings = warningsOf(new WithFinalMethods());

        assertThat(warnings).anySatisfy(warning -> assertThat(warning).contains("#finalHelper"));
    }

    @Test
    @DisplayName("The start names a final method of a class protected as a whole")
    void theStartNamesAFinalMethodOfAClassProtectedAsAWhole() {
        List<String> warnings = warningsOf(new ProtectedAsAWhole());

        assertThat(warnings).anySatisfy(warning -> assertThat(warning).contains("#finalEverything"));
    }

    @Test
    @DisplayName("The start names a final method the class inherits")
    void theStartNamesAFinalMethodTheClassInherits() {
        List<String> warnings = warningsOf(new InheritsAFinalMethod());

        assertThat(warnings).anySatisfy(warning -> assertThat(warning)
                .contains(FinalBase.class.getName() + "#inheritedFinal"));
    }

    @Test
    @DisplayName("What a proxy has no need to intercept is not named")
    void whatAProxyHasNoNeedToInterceptIsNotNamed() {
        List<String> warnings = warningsOf(new WithFinalMethods());

        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#finalPrivate"));
        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#finalStatic"));
        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#ordinaryRead"));
        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#getClass"));
    }

    @Test
    @DisplayName("A class without protection is not named")
    void aClassWithoutProtectionIsNotNamed() {
        assertThat(warningsOf(new NotProtected())).isEmpty();
    }

    /** A word outside the vocabulary was dropped without a word and the HTTP method gave the action family. */
    @Test
    @DisplayName("The start names an action outside the vocabulary")
    void theStartNamesAnActionOutsideTheVocabulary() {
        List<String> warnings = warningsOf(new WithActions());

        assertThat(warnings).anySatisfy(warning -> assertThat(warning)
                .contains(WithActions.class.getName() + "#changeOwner").contains("CHANGE")
                .contains("READ, WRITE, EXPORT, DELETE, ADMIN, EXECUTE"));
    }

    @Test
    @DisplayName("An action of the vocabulary is not named")
    void anActionOfTheVocabularyIsNotNamed() {
        List<String> warnings = warningsOf(new WithActions());

        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#exportDocuments"));
        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#updateDocument"));
        assertThat(warnings).noneSatisfy(warning -> assertThat(warning).contains("#readEverything"));
    }

    @Test
    @DisplayName("An action outside the vocabulary stays declared as it was written")
    void anActionOutsideTheVocabularyStaysDeclaredAsItWasWritten() {
        ResourceContextDescriptor change = scanned(new WithActions())
                .findByResourceId(WithActions.class.getName() + "#changeOwner").orElseThrow();

        assertThat(change.allowedActionFamilies()).containsExactly("CHANGE");
    }

    private static List<String> warningsOf(Object bean) {
        Logger logger = (Logger) LoggerFactory.getLogger(ProtectableResourceContextScanner.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            scanned(bean);
            return appender.list.stream()
                    .filter(event -> event.getLevel() == Level.WARN)
                    .map(ILoggingEvent::getFormattedMessage)
                    .toList();
        } finally {
            logger.detachAppender(appender);
        }
    }

    public static class WithActions {

        @Protectable(actions = "CHANGE")
        public void changeOwner() {
        }

        @Protectable(actions = "EXPORT")
        public void exportDocuments() {
        }

        @Protectable(actions = "update-document")
        public void updateDocument() {
        }

        @Protectable
        public void readEverything() {
        }
    }

    public static class WithFinalMethods {

        @Protectable
        public final void finalRead() {
        }

        @Protectable
        public void ordinaryRead() {
            finalPrivate();
        }

        public final void finalHelper() {
        }

        private final void finalPrivate() {
        }

        public static final void finalStatic() {
        }
    }

    @Protectable
    public static class ProtectedAsAWhole {

        public void everything() {
        }

        public final void finalEverything() {
        }
    }

    public static class FinalBase {

        public final void inheritedFinal() {
        }
    }

    public static class InheritsAFinalMethod extends FinalBase {

        @Protectable
        public void read() {
        }
    }

    public static class NotProtected {

        public final void finalButNotProtected() {
        }
    }

    @Test
    @DisplayName("Controller mappings are indexed so filter-layer controls see declared @Protectable actions")
    void controllerMappingsAreIndexedByHttpMethodAndPath() {
        InMemoryResourceContextRegistry registry = scanned(new ProtectedController());

        assertThat(registry.findByHttpRequest("GET", "/plm/drawing/download"))
                .isPresent()
                .get()
                .satisfies(descriptor -> {
                    assertThat(descriptor.allowedActionFamilies()).containsExactly("EXPORT");
                    assertThat(descriptor.exportSensitive()).isTrue();
                });
        assertThat(registry.findByHttpRequest("GET", "/plm/drawing/D-42/file"))
                .isPresent()
                .get()
                .satisfies(descriptor -> assertThat(descriptor.allowedActionFamilies()).containsExactly("EXPORT"));
        assertThat(registry.findByHttpRequest("POST", "/plm/drawing/download")).isEmpty();
        assertThat(registry.findByHttpRequest("GET", "/plm/drawing/unmapped")).isEmpty();
    }

    @RequestMapping("/plm/drawing")
    public static class ProtectedController {

        @GetMapping("/download")
        @Protectable(category = "PLM_DRAWING", actions = "EXPORT", exportSensitive = true)
        public void download() {
        }

        @GetMapping("/{id}/file")
        @Protectable(category = "PLM_DRAWING", actions = "EXPORT")
        public void file() {
        }
    }

    private static InMemoryResourceContextRegistry scanned(Object bean) {
        DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
        beanFactory.registerSingleton("bean", bean);
        InMemoryResourceContextRegistry registry = new InMemoryResourceContextRegistry();
        new ProtectableResourceContextScanner(beanFactory, registry).afterSingletonsInstantiated();
        return registry;
    }

    public static class Operations {

        @Protectable(category = "PROJECT_DOCUMENTS", sensitivity = "RESTRICTED", actions = "EXPORT",
                exportSensitive = true)
        public void exportDocuments() {
        }

        @Protectable
        public void readDocument() {
        }

        public void health() {
        }
    }

    @Protectable(privileged = true)
    public static class AdminOperations {

        public void grantRole() {
        }

        public void revokeRole() {
        }
    }

    public static class ImportanceOperations {

        @Protectable(importance = ResourceImportance.NON_SENSITIVE)
        public void listTitles() {
        }

        @Protectable(importance = ResourceImportance.SENSITIVE, actions = "EXPORT")
        public void exportAll() {
        }

        @Protectable(importance = ResourceImportance.SENSITIVE)
        public void readRecord() {
        }
    }

    @Protectable(importance = ResourceImportance.SENSITIVE)
    public static class SensitiveClass {

        public void readRecord() {
        }

        @Protectable(importance = ResourceImportance.NON_SENSITIVE)
        public void listTitles() {
        }
    }

    public interface SensitiveLookup {

        @Protectable(category = "CUSTOMER_RECORDS", importance = ResourceImportance.SENSITIVE)
        void readCustomer();
    }

    public interface CustomerLookup {

        @Protectable(category = "CUSTOMER_RECORDS")
        void readCustomer();
    }
}
