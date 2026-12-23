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
package io.contexa.autoconfigure.identity;

import io.contexa.contexaidentity.security.filter.FormerAddressFilter;
import io.contexa.contexaidentity.security.filter.handler.MfaStateMachineIntegrator;
import io.contexa.contexaidentity.security.service.AuthUrlProvider;
import io.contexa.contexaidentity.security.service.MfaFlowUrlRegistry;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.http.converter.autoconfigure.HttpMessageConvertersAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.tomcat.autoconfigure.servlet.TomcatServletWebServerAutoConfiguration;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.boot.webmvc.autoconfigure.DispatcherServletAutoConfiguration;
import org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * On a real servlet container: the MFA configuration lies under Contexa's own path space, so an application that has
 * {@code /api/mfa/config} itself starts and answers there, and what runs behind (the security chains) sees that address as
 * the application's. Where the application has no handler there, the former address still answers as the present one.
 */
@DisplayName("The former address of the MFA configuration belongs to the application that has it, and answers for Contexa otherwise")
class FormerMfaConfigAddressTomcatTest {

    private static final String PRESENT = "/contexa/api/mfa/config";
    private static final String FORMER = "/api/mfa/config";

    @Test
    @DisplayName("An application without a handler there: the former address is the present one for everything behind, its query kept")
    void theFormerAddressAnswersAsThePresentOne() throws Exception {
        try (Running application = new Running(Base.class)) {
            HttpResponse<String> present = application.send("GET", PRESENT);
            HttpResponse<String> former = application.send("GET", FORMER);

            assertThat(present.statusCode()).as(present.body()).isEqualTo(200);
            assertThat(present.body()).contains("shared");
            assertThat(former.statusCode()).as(former.body()).isEqualTo(200);
            assertThat(former.body()).isEqualTo(present.body());
            assertThat(seen(former)).isEqualTo(PRESENT + " true");
            assertThat(application.send("GET", FORMER + "?flow=admin").body()).contains("admin");
            assertThat(application.send("GET", FORMER + "/more").statusCode()).as("nothing below the address").isEqualTo(404);
            assertThat(application.send("POST", FORMER).statusCode()).isEqualTo(405);
        }
    }

    @Test
    @DisplayName("Under a context path the address moves behind it")
    void underAContextPath() throws Exception {
        try (Running application = new Running(Base.class, "server.servlet.context-path=/shop")) {
            HttpResponse<String> former = application.send("GET", "/shop" + FORMER);

            assertThat(former.statusCode()).as(former.body()).isEqualTo(200);
            assertThat(seen(former)).isEqualTo("/shop" + PRESENT + " true");
        }
    }

    @ParameterizedTest
    @ValueSource(classes = {Exact.class, OfItsShape.class, ItsFolder.class, Routed.class, AnotherServlet.class})
    @DisplayName("An application with a handler there starts, answers itself, and the security chains see its address")
    void theApplicationsHandlerAnswers(Class<?> source) throws Exception {
        try (Running application = new Running(source)) {
            HttpResponse<String> former = application.send("GET", FORMER);

            assertThat(former.statusCode()).as(former.body()).isEqualTo(200);
            assertThat(former.body()).isEqualTo("the application's");
            assertThat(seen(former)).as("never the address that is open before sign-in").isEqualTo(FORMER + " false");
            assertThat(application.send("GET", PRESENT).body()).as("Contexa's own address beside it").contains("shared");
        }
    }

    @Test
    @DisplayName("An application that has the address for another method keeps it for every method")
    void anotherMethodIsTheApplicationsToo() throws Exception {
        try (Running application = new Running(Posted.class)) {
            assertThat(application.send("POST", FORMER).body()).isEqualTo("the application's");
            HttpResponse<String> get = application.send("GET", FORMER);
            assertThat(get.statusCode()).isEqualTo(405);
            assertThat(seen(get)).isEqualTo(FORMER + " false");
        }
    }

    @Test
    @DisplayName("The page a single-page application serves for whatever nothing else takes does not take the address")
    void aCatchAllPageIsNoHandlerOfTheAddress() throws Exception {
        try (Running application = new Running(SinglePage.class)) {
            assertThat(application.send("GET", "/orders").body()).isEqualTo("the page");
            assertThat(application.send("GET", FORMER).body()).contains("shared");
        }
    }

    @Test
    @DisplayName("Of an address whose folder moved, the address itself and whatever plain path lies below it goes on, and nothing beside it")
    void aFolderMovesWithWhatLiesBelowIt() throws Exception {
        try (Running application = new Running(Moved.class)) {
            HttpResponse<String> below = application.send("POST", "/api/orders/7/cancel?by=clerk");
            assertThat(below.body()).isEqualTo("7 clerk /contexa/api/orders/7/cancel");
            assertThat(seen(below)).isEqualTo("/contexa/api/orders/7/cancel false");
            assertThat(application.send("POST", "/api/orders").body()).isEqualTo("listed");
            for (String other : new String[] {"/api/ordersheet", "/api/orders/7%2Fcancel", "/api/orders/7;v=1/cancel"}) {
                HttpResponse<String> beside = application.send("POST", other);
                assertThat(seen(beside)).as(other).doesNotContain("/contexa/");
            }
        }
        try (Running application = new Running(Moved.class, "server.servlet.context-path=/shop")) {
            assertThat(application.send("POST", "/shop/api/orders/7/cancel?by=clerk").body())
                    .isEqualTo("7 clerk /shop/contexa/api/orders/7/cancel");
        }
    }

    @Test
    @DisplayName("An application that has an address below the folder keeps that one, the rest still goes on")
    void anAddressOfTheApplicationBelowTheFolderStaysItsOwn() throws Exception {
        try (Running application = new Running(MovedBesideTheApplications.class)) {
            HttpResponse<String> own = application.send("POST", "/api/orders/7/cancel");
            assertThat(own.body()).isEqualTo("the application's");
            assertThat(seen(own)).isEqualTo("/api/orders/7/cancel false");
            assertThat(application.send("POST", "/api/orders").body()).isEqualTo("listed");
        }
    }

    private static String seen(HttpResponse<String> answer) {
        return answer.headers().firstValue("X-Seen").orElse("");
    }

    private static final class Running implements AutoCloseable {

        private final ServletWebServerApplicationContext context;

        Running(Class<?> source, String... properties) {
            context = (ServletWebServerApplicationContext) new SpringApplicationBuilder(source, IdentityMfaServiceConfiguration.class)
                    .web(WebApplicationType.SERVLET)
                    .properties("server.port=0", "spring.main.banner-mode=off")
                    .properties(properties)
                    .run();
        }

        HttpResponse<String> send(String method, String path) throws Exception {
            HttpRequest request = HttpRequest.newBuilder(
                            URI.create("http://127.0.0.1:" + context.getWebServer().getPort() + path))
                    .method(method, HttpRequest.BodyPublishers.noBody()).build();
            return HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());
        }

        @Override
        public void close() {
            context.close();
        }
    }

    /**
     * Contexa is not switched on here; the endpoint's configuration is a source of its own, as Contexa's auto-configuration
     * filter leaves out every class of Contexa's from the auto-configuration import below.
     */
    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({TomcatServletWebServerAutoConfiguration.class, DispatcherServletAutoConfiguration.class,
            WebMvcAutoConfiguration.class, JacksonAutoConfiguration.class, HttpMessageConvertersAutoConfiguration.class})
    static class Base {

        @Bean
        AuthUrlProvider contexaAuthUrlProvider() {
            return announcing("shared");
        }

        @Bean
        MfaFlowUrlRegistry contexaMfaFlowUrlRegistry() {
            MfaFlowUrlRegistry registry = mock(MfaFlowUrlRegistry.class);
            AuthUrlProvider admin = announcing("admin");
            when(registry.getProvider("admin")).thenReturn(admin);
            return registry;
        }

        @Bean
        MfaStateMachineIntegrator stateMachineIntegrator() {
            return mock(MfaStateMachineIntegrator.class);
        }

        /** Where the security chains stand: the address they read, and whether it is the one open before sign-in. */
        @Bean
        FilterRegistrationBean<OncePerRequestFilter> chainPosition() {
            FilterRegistrationBean<OncePerRequestFilter> registration = new FilterRegistrationBean<>(new OncePerRequestFilter() {
                @Override
                protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                        throws ServletException, IOException {
                    boolean open = PathPatternRequestMatcher.withDefaults().matcher(PRESENT).matches(request);
                    response.setHeader("X-Seen", request.getRequestURI() + " " + open);
                    chain.doFilter(request, response);
                }
            });
            registration.setOrder(-100);
            return registration;
        }

        private static AuthUrlProvider announcing(String name) {
            AuthUrlProvider provider = mock(AuthUrlProvider.class);
            when(provider.getAllUiPageUrls(any())).thenReturn(Map.of("from", name));
            return provider;
        }
    }

    @RestController
    static class Exact extends Base {
        @GetMapping(FORMER)
        String config() {
            return "the application's";
        }
    }

    @RestController
    static class OfItsShape extends Base {
        @GetMapping("/api/{module}/config")
        String config() {
            return "the application's";
        }
    }

    @RestController
    static class ItsFolder extends Base {
        @GetMapping("/api/mfa/**")
        String mfa() {
            return "the application's";
        }
    }

    static class Routed extends Base {
        @Bean
        RouterFunction<ServerResponse> routes() {
            return RouterFunctions.route().GET(FORMER, request -> ServerResponse.ok().body("the application's")).build();
        }
    }

    static class AnotherServlet extends Base {
        @Bean
        ServletRegistrationBean<HttpServlet> api() {
            return new ServletRegistrationBean<>(new HttpServlet() {
                @Override
                protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
                    response.getWriter().write("the application's");
                }
            }, "/api/*");
        }
    }

    @RestController
    static class Posted extends Base {
        @PostMapping(FORMER)
        String config() {
            return "the application's";
        }
    }

    @RestController
    static class Moved extends Base {
        @Bean
        FilterRegistrationBean<FormerAddressFilter> formerOrders(ListableBeanFactory beanFactory) {
            FormerAddressFilter filter = new FormerAddressFilter(beanFactory, "/api/orders", "/contexa/api/orders", true);
            FilterRegistrationBean<FormerAddressFilter> registration = new FilterRegistrationBean<>(filter);
            registration.addUrlPatterns(filter.getUrlPattern());
            registration.setOrder(-104);
            return registration;
        }

        @PostMapping("/contexa/api/orders")
        String list() {
            return "listed";
        }

        @PostMapping("/contexa/api/orders/{id}/cancel")
        String cancelled(@PathVariable String id, @RequestParam String by, HttpServletRequest request) {
            return id + " " + by + " " + request.getRequestURI();
        }
    }

    @RestController
    static class MovedBesideTheApplications extends Moved {
        @PostMapping("/api/orders/{id}/cancel")
        String own() {
            return "the application's";
        }
    }

    @RestController
    static class SinglePage extends Base {
        @GetMapping("/{*path}")
        String page() {
            return "the page";
        }
    }
}
