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
package io.contexa.autoconfigure;

import io.contexa.autoconfigure.ai.SandboxSecurityChainDiagnostics;
import io.contexa.autoconfigure.core.CoreDataAutoConfiguration;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.OAuth2StateAdapter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.AutoConfigureBefore;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingClass;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.core.type.AnnotationMetadata;
import org.springframework.core.type.classreading.MetadataReaderFactory;
import org.springframework.core.type.classreading.SimpleMetadataReaderFactory;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.util.ClassUtils;

import java.io.IOException;
import java.lang.annotation.Annotation;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Contexa names Spring Boot classes in strings: the auto-configurations it orders itself before or after, the classes its
 * conditions look for, and the classes some of its checks compare a bean's origin with. The compiler does not see these,
 * and Spring Boot passes over a name it cannot find without a word, so an order, a condition or a check that names a
 * class Spring Boot no longer has quietly stops doing anything. Every such name has to be a class of the Spring Boot
 * this build runs on.
 */
class BootClassNamesOnTheClassPathTest {

    private static final String SPRING_BOOT = "org.springframework.boot.";
    private static final String CONTEXA = "io.contexa.";
    private static final List<Class<? extends Annotation>> NAMING_ANNOTATIONS = List.of(AutoConfiguration.class,
            AutoConfigureBefore.class, AutoConfigureAfter.class, ConditionalOnClass.class, ConditionalOnMissingClass.class);
    private static final List<String> NAMING_ATTRIBUTES = List.of("before", "beforeName", "after", "afterName", "value", "name");

    private final ClassLoader classLoader = getClass().getClassLoader();

    @Test
    @DisplayName("every Spring Boot class a Contexa auto-configuration orders itself against or conditions on is on the class path")
    void theSpringBootClassesNamedByContexasAutoConfigurationsExist() throws IOException {
        MetadataReaderFactory readers = new SimpleMetadataReaderFactory(classLoader);
        Set<String> named = new TreeSet<>();
        for (String candidate : ImportCandidates.load(AutoConfiguration.class, classLoader)) {
            if (candidate.startsWith(CONTEXA)) {
                collectSpringBootNames(readers, candidate, named);
            }
        }

        assertThat(named).as("Spring Boot classes Contexa's auto-configurations name").isNotEmpty();
        assertThat(missing(named)).as("named by Contexa's auto-configurations but not on the class path").isEmpty();
    }

    @Test
    @DisplayName("every Spring Boot class Contexa compares a bean's origin or a setting with is on the class path")
    @SuppressWarnings("unchecked")
    void theSpringBootClassesNamedInContexasChecksExist() throws ClassNotFoundException {
        Set<String> named = new TreeSet<>();
        named.add((String) ReflectionTestUtils.getField(OAuth2StateAdapter.class, "BOOT_GENERATED_KEYS"));
        named.add((String) ReflectionTestUtils.getField(hostHealthWithoutContexaMail(), "MAIL_HEALTH_OF_SPRING_BOOT"));
        named.addAll((List<String>) ReflectionTestUtils.getField(SandboxSecurityChainDiagnostics.class,
                "SPRING_BOOT_DEFAULT_CHAIN_SOURCES"));
        named.add(implicitNamingStrategyOfContexasDatabase());

        assertThat(named).allMatch(name -> name.startsWith(SPRING_BOOT));
        assertThat(missing(named)).as("named by Contexa's checks but not on the class path").isEmpty();
    }

    @Test
    @DisplayName("the Spring Boot package Contexa tells Spring Boot's mail sender by holds the configuration that declares it")
    void thePackageOfSpringBootsMailSenderHoldsItsConfiguration() throws ClassNotFoundException {
        String senders = (String) ReflectionTestUtils.getField(hostHealthWithoutContexaMail(), "SENDER_OF_SPRING_BOOT");

        assertThat(senders).startsWith(SPRING_BOOT).endsWith(".");
        assertThat(ClassUtils.isPresent(senders + "MailSenderPropertiesConfiguration", classLoader))
                .as("Spring Boot's mail sender is declared in " + senders + "MailSenderPropertiesConfiguration")
                .isTrue();
    }

    private void collectSpringBootNames(MetadataReaderFactory readers, String className, Set<String> named)
            throws IOException {
        AnnotationMetadata metadata = readers.getMetadataReader(className).getAnnotationMetadata();
        for (Class<? extends Annotation> annotation : NAMING_ANNOTATIONS) {
            Map<String, Object> attributes = metadata.getAnnotationAttributes(annotation.getName(), true);
            if (attributes == null) {
                continue;
            }
            for (String attribute : NAMING_ATTRIBUTES) {
                if (attributes.get(attribute) instanceof String[] names) {
                    for (String name : names) {
                        if (name.startsWith(SPRING_BOOT)) {
                            named.add(name);
                        }
                    }
                }
            }
        }
        for (String member : metadata.getMemberClassNames()) {
            collectSpringBootNames(readers, member, named);
        }
    }

    private List<String> missing(Set<String> named) {
        return named.stream().filter(name -> !ClassUtils.isPresent(name, classLoader)).toList();
    }

    private Class<?> hostHealthWithoutContexaMail() throws ClassNotFoundException {
        return ClassUtils.forName("io.contexa.autoconfigure.ai.HostHealthWithoutContexaMail", classLoader);
    }

    /** The naming strategy Contexa gives Hibernate for its own database when the application sets none. */
    private static String implicitNamingStrategyOfContexasDatabase() {
        CoreDataAutoConfiguration configuration = new CoreDataAutoConfiguration();
        configuration.setEnvironment(new MockEnvironment());
        Map<String, Object> properties = ReflectionTestUtils.invokeMethod(configuration, "jpaProperties");
        return (String) properties.get("hibernate.implicit_naming_strategy");
    }
}
