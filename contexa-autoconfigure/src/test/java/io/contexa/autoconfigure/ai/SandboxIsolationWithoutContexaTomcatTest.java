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

import io.contexa.contexacommon.annotation.AiSecurityImportSelector;
import io.contexa.contexacommon.annotation.EnableAISecurity;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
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
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.web.SecurityFilterChain;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A SANDBOX application that starts without Contexa, on a real servlet container. Contexa asks an application to declare
 * spring-boot-starter-security, and for a SANDBOX application with neither a chain nor users of its own it promises that
 * every request still passes as before Contexa came (the isolation chain of {@link SandboxIsolationAutoConfiguration}).
 * When Contexa's database cannot be used at start, the application starts without Contexa
 * ({@link AiSecurityImportSelector}); the promise holds there too, or Spring Boot's default chain would ask every request
 * of the legacy application for a sign-in nobody of it can complete.
 */
@DisplayName("On a real Tomcat a SANDBOX application that starts without Contexa, because Contexa's database cannot be used, passes requests as before Contexa")
class SandboxIsolationWithoutContexaTomcatTest {

    private static ServletWebServerApplicationContext context;

    @BeforeAll
    static void start() {
        context = (ServletWebServerApplicationContext) new SpringApplicationBuilder(Application.class)
                .web(WebApplicationType.SERVLET)
                .properties("server.port=0", "spring.main.banner-mode=off",
                        "contexa.datasource.url=jdbc:postgresql://127.0.0.1:1/contexa",
                        "contexa.datasource.username=contexa", "contexa.datasource.password=unused")
                .run();
    }

    @AfterAll
    static void stop() {
        if (context != null) {
            context.close();
        }
    }

    @Test
    @DisplayName("Contexa stays off when its database cannot be used")
    void contexaStaysOff() {
        assertThat(context.getEnvironment().getPropertySources().contains(AiSecurityImportSelector.ACTIVATION_SOURCE))
                .isFalse();
        assertThat(context.containsBean("io.contexa.autoconfigure.ai.AiSecurityConfiguration")).isFalse();
    }

    @Test
    @DisplayName("Without Contexa the isolation chain still stands, holding no filter")
    void theIsolationChainStandsWithoutContexa() {
        assertThat(context.containsBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN)).isTrue();
        SecurityFilterChain chain = context.getBean(SandboxIsolationAutoConfiguration.ISOLATION_CHAIN,
                SecurityFilterChain.class);
        assertThat(chain.getFilters()).isEmpty();
    }

    @Test
    @DisplayName("The application answers its requests without a sign-in, as before Contexa")
    void theApplicationsRequestPassesWithoutASignIn() throws Exception {
        HttpResponse<String> answer = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + context.getWebServer().getPort() + "/crm/defect/search"))
                        .GET().build(),
                HttpResponse.BodyHandlers.ofString());

        assertThat(answer.statusCode()).isEqualTo(200);
        assertThat(answer.body()).isEqualTo("the application's answer");
    }

    @Configuration(proxyBeanMethods = false)
    @EnableAISecurity
    @ImportAutoConfiguration({TomcatServletWebServerAutoConfiguration.class, SecurityAutoConfiguration.class,
            ServletWebSecurityAutoConfiguration.class, SecurityFilterAutoConfiguration.class})
    static class Application {

        @Bean
        ServletRegistrationBean<HttpServlet> legacyServlet() {
            return new ServletRegistrationBean<>(new HttpServlet() {
                @Override
                protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
                    response.setContentType("text/plain");
                    response.getWriter().write("the application's answer");
                }
            }, "/crm/*");
        }
    }
}
