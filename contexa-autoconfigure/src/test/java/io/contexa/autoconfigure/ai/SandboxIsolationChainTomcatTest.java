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

import jakarta.servlet.Filter;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterAutoConfiguration;
import org.springframework.boot.tomcat.autoconfigure.servlet.TomcatServletWebServerAutoConfiguration;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.SecurityFilterChain;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.Principal;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * On a real servlet container: the isolation chain Contexa puts in place of
 * Spring Boot's default one leaves the application's requests as they were before Contexa came. Its own {@code /logout}
 * reaches it, the container's sign-in stays readable from the request, and the session is still rewritten into URLs.
 */
@DisplayName("On a real Tomcat the SANDBOX isolation chain leaves the application's logout, container sign-in and URL sessions unchanged")
class SandboxIsolationChainTomcatTest {

    private static ServletWebServerApplicationContext context;

    @BeforeAll
    static void start() {
        context = (ServletWebServerApplicationContext) new SpringApplicationBuilder(Application.class,
                SandboxIsolationAutoConfiguration.class)
                .web(WebApplicationType.SERVLET)
                .properties("server.port=0", "spring.main.banner-mode=off", "contexa.ai.security.mode=SANDBOX")
                .run();
    }

    @AfterAll
    static void stop() {
        if (context != null) {
            context.close();
        }
    }

    @Test
    @DisplayName("The isolation chain stands")
    void theIsolationChainStands() {
        assertThat(context.containsBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN)).isTrue();
    }

    /** None of Spring Security's default filters stays on the isolation chain. */
    @Test
    @DisplayName("The isolation chain holds no Spring Security filter")
    void theIsolationChainHoldsNoFilter() {
        SecurityFilterChain chain = context.getBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN,
                SecurityFilterChain.class);

        assertThat(chain.getFilters()).isEmpty();
    }

    /**
     * An application that puts its user into the security context in a filter in front of
     * every chain reads that user in its servlet, as before Contexa came.
     */
    @Test
    @DisplayName("The application reads the user a filter in front of the chains put into the SecurityContextHolder as it was")
    void theUserAFilterInFrontOfTheChainsPutsStaysTheApplications() throws Exception {
        HttpResponse<String> answer = send("GET", "/holder");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("The application's own /logout reaches the application, not Spring's logout")
    void theApplicationsOwnLogoutReachesTheApplication() throws Exception {
        HttpResponse<String> answer = send("POST", "/logout");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("the application's logout");
    }

    @Test
    @DisplayName("The user the container signed in stays visible to the application's getRemoteUser() and getUserPrincipal()")
    void theContainersSignInStaysReadable() throws Exception {
        HttpResponse<String> answer = send("GET", "/whoami");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("bob|bob|true");
    }

    @Test
    @DisplayName("The session of a request without cookies is still written into URLs by the application's encodeURL")
    void theSessionIsStillRewrittenIntoUrls() throws Exception {
        HttpResponse<String> answer = send("GET", "/rewrite");

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).startsWith("/next;jsessionid=");
    }

    private static HttpResponse<String> send(String method, String path) throws IOException, InterruptedException {
        HttpRequest request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + context.getWebServer().getPort() + path))
                .method(method, HttpRequest.BodyPublishers.noBody()).build();
        return HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build()
                .send(request, HttpResponse.BodyHandlers.ofString());
    }

    /**
     * An application without a chain or users of its own, signed in by its container: the filter in front of every chain
     * stands for the container's authentication (a realm, SPNEGO, a client certificate). Contexa is not switched on here;
     * the isolation chain's configuration is a source of its own, as Contexa's auto-configuration filter leaves out every
     * class of Contexa's from the auto-configuration import below.
     */
    @Configuration(proxyBeanMethods = false)
    @ImportAutoConfiguration({TomcatServletWebServerAutoConfiguration.class, SecurityAutoConfiguration.class,
            ServletWebSecurityAutoConfiguration.class, SecurityFilterAutoConfiguration.class})
    static class Application {

        @Bean
        FilterRegistrationBean<Filter> containerSignIn() {
            FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>((request, response, chain) ->
                    chain.doFilter(new ContainerSignedIn((HttpServletRequest) request), response));
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE);
            return registration;
        }

        /** The application's own sign-in in a filter in front of every chain, kept to its path. */
        @Bean
        FilterRegistrationBean<Filter> holderInFrontOfTheChains() {
            FilterRegistrationBean<Filter> registration = new FilterRegistrationBean<>((request, response, chain) -> {
                SecurityContextHolder.getContext().setAuthentication(
                        UsernamePasswordAuthenticationToken.authenticated("kim01", null, List.of()));
                try {
                    chain.doFilter(request, response);
                } finally {
                    SecurityContextHolder.clearContext();
                }
            });
            registration.addUrlPatterns("/holder");
            registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 1);
            return registration;
        }

        @Bean
        ServletRegistrationBean<HttpServlet> applicationServlet() {
            HttpServlet servlet = new HttpServlet() {
                @Override
                protected void service(HttpServletRequest request, HttpServletResponse response) throws IOException {
                    String body = switch (request.getRequestURI()) {
                        case "/logout" -> "the application's logout";
                        case "/whoami" -> request.getRemoteUser() + "|"
                                + (request.getUserPrincipal() != null ? request.getUserPrincipal().getName() : null) + "|"
                                + request.isUserInRole("STAFF");
                        case "/rewrite" -> {
                            request.getSession(true);
                            yield response.encodeURL("/next");
                        }
                        case "/holder" -> {
                            Authentication user = SecurityContextHolder.getContext().getAuthentication();
                            yield user != null ? user.getName() : "nobody";
                        }
                        default -> "other";
                    };
                    response.getWriter().write(body);
                }
            };
            return new ServletRegistrationBean<>(servlet, "/*");
        }
    }

    static final class ContainerSignedIn extends HttpServletRequestWrapper {

        ContainerSignedIn(HttpServletRequest request) {
            super(request);
        }

        @Override
        public String getRemoteUser() {
            return "bob";
        }

        @Override
        public Principal getUserPrincipal() {
            return () -> "bob";
        }

        @Override
        public boolean isUserInRole(String role) {
            return "STAFF".equals(role);
        }
    }
}
