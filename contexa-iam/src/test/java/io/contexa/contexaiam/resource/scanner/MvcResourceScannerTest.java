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
package io.contexa.contexaiam.resource.scanner;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.contexa.contexaiam.properties.IamAdminProperties;
import io.swagger.v3.oas.annotations.Operation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationContext;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.pattern.PathPatternParser;

import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("MvcResourceScanner")
class MvcResourceScannerTest {

    @Test
    @DisplayName("should accept configured package prefixes")
    void acceptsConfiguredPackagePrefixes() {
        MvcResourceScanner scanner = new MvcResourceScanner(
                mock(ApplicationContext.class), new IamAdminProperties(), null);
        List<String> prefixes = SystemRuntimeSettingsService.normalizePackagePrefixes(
                "io.contexa.contexaiam.resource, io.contexa.contexaiamenterprise");

        assertThat(scanner.isConfiguredScannerPackage(MvcResourceScannerTest.class, prefixes)).isTrue();
    }

    /** The application's controllers were once not listed until someone wrote its package into the console. */
    @Test
    @DisplayName("should scan the application's own packages beside the configured ones")
    void scansTheApplicationsOwnPackages() {
        ApplicationContext context = mock(ApplicationContext.class);
        RequestMappingHandlerMapping handlerMapping = mock(RequestMappingHandlerMapping.class);
        when(context.getBeansOfType(RequestMappingHandlerMapping.class))
                .thenReturn(Map.of("requestMappingHandlerMapping", handlerMapping));
        RequestMappingInfo mapping = RequestMappingInfo.paths("/owners/{id}")
                .options(pathPatternOptions()).methods(RequestMethod.GET).build();
        when(handlerMapping.getHandlerMethods()).thenReturn(Map.of(mapping, handler()));
        SystemRuntimeSettingsService settings = mock(SystemRuntimeSettingsService.class);
        when(settings.getMvcResourceScannerBasePackages()).thenReturn(List.of("com.customer.other."));

        MvcResourceScanner scanner = new MvcResourceScanner(context, new IamAdminProperties(), settings,
                List.of("io.contexa.contexaiam.resource.scanner"));

        assertThat(scanner.scan()).singleElement()
                .satisfies(resource -> assertThat(resource.getResourceIdentifier()).isEqualTo("/owners/{id}"));
    }

    /** Spring MVC takes a class for a controller by an annotation that carries @Controller, the application's own included. */
    @Test
    @DisplayName("should list a controller the application marks with an annotation of its own")
    void listsAControllerWithAComposedAnnotation() throws Exception {
        assertThat(scan(new ComposedController(), "closeAccount")).singleElement().satisfies(resource -> {
            assertThat(resource.getResourceIdentifier()).isEqualTo("/owners/{id}");
            assertThat(resource.getFriendlyName()).isEqualTo("Close account");
            assertThat(resource.getDescription()).isEqualTo("URL: [GET] /owners/{id}");
        });
    }

    @Test
    @DisplayName("should name an address with the developer's summary and description")
    void namesAnAddressWithTheDevelopersWords() throws Exception {
        assertThat(scan(new ComposedController(), "documented")).singleElement().satisfies(resource -> {
            assertThat(resource.getFriendlyName()).isEqualTo("Read an owner");
            assertThat(resource.getDescription()).isEqualTo("With the pets");
        });
    }

    @Test
    @DisplayName("should leave a handler that is no controller out")
    void leavesAHandlerThatIsNoControllerOut() throws Exception {
        assertThat(scan(new NoController(), "handle")).isEmpty();
    }

    private static List<ManagedResource> scan(Object bean, String method) throws NoSuchMethodException {
        ApplicationContext context = mock(ApplicationContext.class);
        RequestMappingHandlerMapping handlerMapping = mock(RequestMappingHandlerMapping.class);
        when(context.getBeansOfType(RequestMappingHandlerMapping.class))
                .thenReturn(Map.of("requestMappingHandlerMapping", handlerMapping));
        RequestMappingInfo mapping = RequestMappingInfo.paths("/owners/{id}")
                .options(pathPatternOptions()).methods(RequestMethod.GET).build();
        when(handlerMapping.getHandlerMethods())
                .thenReturn(Map.of(mapping, new HandlerMethod(bean, bean.getClass().getMethod(method))));
        return new MvcResourceScanner(context, new IamAdminProperties(), null,
                List.of("io.contexa.contexaiam.resource.scanner")).scan();
    }

    @RestController
    @Retention(RetentionPolicy.RUNTIME)
    @interface AccountApi {
    }

    @AccountApi
    static class ComposedController {
        public String closeAccount() {
            return "closed";
        }

        @Operation(summary = "Read an owner", description = "With the pets")
        public String documented() {
            return "owner";
        }
    }

    static class NoController {
        public String handle() {
            return "handled";
        }
    }

    private static RequestMappingInfo.BuilderConfiguration pathPatternOptions() {
        RequestMappingInfo.BuilderConfiguration options = new RequestMappingInfo.BuilderConfiguration();
        options.setPatternParser(new PathPatternParser());
        return options;
    }

    private static HandlerMethod handler() {
        try {
            return new HandlerMethod(new ProbeController(), ProbeController.class.getMethod("owner"));
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
    }

    @RestController
    static class ProbeController {
        public String owner() {
            return "owner";
        }
    }

    @Test
    @DisplayName("should reject packages outside configured prefixes")
    void rejectsPackagesOutsideConfiguredPrefixes() {
        MvcResourceScanner scanner = new MvcResourceScanner(
                mock(ApplicationContext.class), new IamAdminProperties(), null);
        List<String> prefixes = SystemRuntimeSettingsService.normalizePackagePrefixes("io.contexa.contexaidentity");

        assertThat(scanner.isConfiguredScannerPackage(MvcResourceScannerTest.class, prefixes)).isFalse();
    }
}