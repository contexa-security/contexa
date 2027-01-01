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
package io.contexa.springbootstartercontexa;

import io.contexa.contexacommon.annotation.EnableAISecurity;
import io.contexa.contexacommon.operating.ContexaOperatingProfileException;
import org.apache.catalina.Context;
import org.apache.catalina.startup.Tomcat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Contexa runs on Spring Boot: a Spring application without it does not start, and is told why and what to do. */
class LegacySignInWithoutSpringBootTest {

    @Test
    void theApplicationDoesNotStart(@TempDir Path directory) throws Exception {
        Tomcat server = new Tomcat();
        server.setBaseDir(directory.toString());
        server.setPort(0);
        Context web = server.addContext("", directory.toString());
        server.getConnector();
        server.start();
        AnnotationConfigWebApplicationContext context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(web.getServletContext());
        context.register(WithoutSpringBoot.class);
        try {
            assertThatThrownBy(context::refresh).isInstanceOf(ContexaOperatingProfileException.class)
                    .hasMessageContaining("@EnableAISecurity needs Spring Boot's auto-configuration")
                    .hasMessageContaining("Start this application with Spring Boot");
        } finally {
            context.close();
            server.stop();
            server.destroy();
        }
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @EnableAISecurity
    static class WithoutSpringBoot {
    }
}
