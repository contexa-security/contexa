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

import com.nimbusds.jose.jwk.source.JWKSource;
import io.contexa.autoconfigure.core.ContexaOwnBeans;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.properties.AuthContextProperties;
import io.contexa.contexacommon.security.HeldBean;
import io.contexa.contexacore.security.session.SessionIdResolver;
import io.contexa.contexaidentity.security.core.adapter.state.oauth2.OAuth2StateAdapter;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.token.service.OAuth2TokenService;
import io.contexa.contexaidentity.security.utils.AuthResponseWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.annotation.ImportCandidates;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.web.DefaultSecurityFilterChain;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.AnyRequestMatcher;
import org.springframework.util.ClassUtils;
import org.springframework.transaction.support.TransactionTemplate;
import tools.jackson.databind.json.JsonMapper;

import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Contexa's OAuth2 plane on the real auto-configuration: it is there where Contexa is the main security configuration (mode
 * FULL), whatever the ownership, and not in mode SANDBOX, where the application keeps its own sign-in and its own tokens.
 * In mode FULL its components of the types Spring Boot and Spring Security pick
 * by type for the application are beans of their type only where the application has none; elsewhere they are held
 * under the same names, and Contexa's code takes them by those names.
 */
@DisplayName("The OAuth2 plane: in FULL only, and the components the application looks up by type are offered by type only where it has none")
class OAuth2PlaneByModeTest {

    /** The components of the plane of the types Spring picks by type for the application, by Contexa's names. */
    private static final Map<String, Class<?>> SHARED = shared();

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(IdentityOAuth2AutoConfiguration.class))
            .withUserConfiguration(Surroundings.class);

    private static Map<String, Class<?>> shared() {
        Map<String, Class<?>> shared = new LinkedHashMap<>();
        shared.put(OAuth2StateAdapter.CONTEXA_JWT_DECODER, JwtDecoder.class);
        shared.put(OAuth2StateAdapter.CONTEXA_JWT_ENCODER, JwtEncoder.class);
        shared.put(OAuth2StateAdapter.CONTEXA_JWK_SOURCE, JWKSource.class);
        shared.put(OAuth2StateAdapter.CONTEXA_AUTHORIZATION_SERVICE, OAuth2AuthorizationService.class);
        shared.put(OAuth2StateAdapter.CONTEXA_SERVER_SETTINGS, AuthorizationServerSettings.class);
        shared.put("contexaClientRegistrationRepository", ClientRegistrationRepository.class);
        shared.put("contexaAuthorizedClientRepository", OAuth2AuthorizedClientRepository.class);
        shared.put("contexaAuthorizedClientManager", OAuth2AuthorizedClientManager.class);
        return shared;
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"HOST_OWNED", "CONTEXA_OWNED"})
    @DisplayName("In FULL, whatever the ownership, Contexa's authorization server components and token service are made and can be taken by name")
    void inFullThePlaneIsThereWhateverTheOwnership(String ownership) {
        runner.withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=FULL",
                ContexaOperatingProfile.PROP_OWNERSHIP + "=" + ownership).run(context -> {
            assertThat(context).hasNotFailed();
            for (Map.Entry<String, Class<?>> component : SHARED.entrySet()) {
                assertThat(ContexaOwnBeans.own(context, component.getKey(), component.getValue())).as(component.getKey())
                        .isInstanceOf(component.getValue());
            }
            assertThat(context.getBean("contexaOauth2TokenService")).isInstanceOf(OAuth2TokenService.class);
            assertThat(context).hasBean("contexaCompositeLogoutHandler").hasBean("contexaOauth2StateAdapter");
        });
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"HOST_OWNED", "CONTEXA_OWNED"})
    @DisplayName("In SANDBOX there is no OAuth2 plane of Contexa's, whatever the ownership")
    void inSandboxThereIsNoPlane(String ownership) {
        runner.withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=SANDBOX",
                ContexaOperatingProfile.PROP_OWNERSHIP + "=" + ownership).run(context -> {
            assertThat(context).hasNotFailed();
            for (Map.Entry<String, Class<?>> component : SHARED.entrySet()) {
                assertThat(context.containsBean(component.getKey())).as(component.getKey()).isFalse();
                assertThat(context.getBeanNamesForType(component.getValue())).as(component.getValue().getSimpleName()).isEmpty();
            }
            assertThat(context).doesNotHaveBean("contexaOauth2TokenService").doesNotHaveBean("contexaOauth2StateAdapter");
        });
    }

    @Test
    @DisplayName("In FULL, without one of the application's of the same type, Contexa's component is the bean of that type")
    void inFullWithoutTheApplicationsOwnContexasAreOfferedByType() {
        runner.withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=FULL").run(context -> {
            for (Map.Entry<String, Class<?>> component : SHARED.entrySet()) {
                assertThat(context.getBeanNamesForType(component.getValue())).as(component.getValue().getSimpleName())
                        .containsExactly(component.getKey());
            }
        });
    }

    @Test
    @DisplayName("In FULL, beside one of the application's of the same type, Contexa's is held and the application's is the only bean of that type")
    void inFullBesideTheApplicationsOwnContexasAreHeld() {
        runner.withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=FULL").withUserConfiguration(ApplicationsOwn.class)
                .run(context -> {
                    assertThat(context.getBean(OAuth2StateAdapter.CONTEXA_JWT_DECODER)).isInstanceOf(HeldBean.class);
                    assertThat(context.getBean("contexaClientRegistrationRepository")).isInstanceOf(HeldBean.class);
                    assertThat(context.getBeanNamesForType(JwtDecoder.class)).containsExactly("applicationDecoder");
                    assertThat(context.getBeanNamesForType(ClientRegistrationRepository.class))
                            .containsExactly("applicationRegistrations");
                    assertThat(context.getBean(JwtDecoder.class)).isSameAs(context.getBean("applicationDecoder"));
                    assertThat(ContexaOwnBeans.own(context, OAuth2StateAdapter.CONTEXA_JWT_DECODER, JwtDecoder.class))
                            .isNotSameAs(context.getBean("applicationDecoder"));
                });
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"SANDBOX", "FULL"})
    @DisplayName("Spring Boot makes the resource server decoder of the application's settings as it is, and Contexa's decoder is not seen when the application looks one up by type")
    void springBootMakesTheDecoderOfTheApplicationsProperties(String mode) {
        new WebApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(IdentityOAuth2AutoConfiguration.class,
                        resourceServerAutoConfiguration()))
                .withUserConfiguration(Surroundings.class, ApplicationsChain.class)
                .withPropertyValues(ContexaOperatingProfile.PROP_MODE + "=" + mode,
                        "spring.security.oauth2.resourceserver.jwt.jwk-set-uri=https://issuer.example.test/jwks")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBeanNamesForType(JwtDecoder.class)).hasSize(1)
                            .doesNotContain(OAuth2StateAdapter.CONTEXA_JWT_DECODER);
                });
    }

    /**
     * Spring Boot's servlet resource server auto-configuration, taken from the list of auto-configurations on the class
     * path: its package differs between the Spring Boot 4 lines the tests run on.
     */
    private static Class<?> resourceServerAutoConfiguration() {
        ClassLoader classLoader = OAuth2PlaneByModeTest.class.getClassLoader();
        String name = ImportCandidates.load(AutoConfiguration.class, classLoader).getCandidates().stream()
                .filter(candidate -> candidate.endsWith(".OAuth2ResourceServerAutoConfiguration"))
                .findFirst()
                .orElseThrow();
        return ClassUtils.resolveClassName(name, classLoader);
    }

    /**
     * What the plane is conditional on, and Contexa's client repository under its name: its own creation stores the internal
     * client in the database, which these contexts have not.
     */
    @Configuration(proxyBeanMethods = false)
    static class Surroundings {

        @Bean
        AuthContextProperties authContextProperties() {
            AuthContextProperties properties = new AuthContextProperties();
            properties.getOauth2().setClientSecret("plane-test-secret");
            return properties;
        }

        @Bean
        PlatformConfig platformConfig() {
            return mock(PlatformConfig.class);
        }

        @Bean(name = "contexaJdbcTemplate")
        JdbcTemplate contexaJdbcTemplate() {
            return mock(JdbcTemplate.class);
        }

        @Bean(name = "contexaTransactionTemplate")
        TransactionTemplate contexaTransactionTemplate() {
            return mock(TransactionTemplate.class);
        }

        @Bean(name = OAuth2StateAdapter.CONTEXA_REGISTERED_CLIENTS)
        RegisteredClientRepository contexaRegisteredClientRepository() {
            return mock(RegisteredClientRepository.class);
        }

        @Bean(name = "contexaObjectMapper")
        JsonMapper contexaObjectMapper() {
            return ContexaJsonMappers.mapper();
        }

        @Bean
        SessionIdResolver sessionIdResolver() {
            return mock(SessionIdResolver.class);
        }

        @Bean
        AuthResponseWriter authResponseWriter() {
            return mock(AuthResponseWriter.class);
        }
    }

    /** An application with a decoder and client registrations of its own. */
    @Configuration(proxyBeanMethods = false)
    static class ApplicationsOwn {

        @Bean
        JwtDecoder applicationDecoder() {
            return mock(JwtDecoder.class);
        }

        @Bean
        ClientRegistrationRepository applicationRegistrations() {
            return mock(ClientRegistrationRepository.class);
        }
    }

    /** A chain of the application's, so that Spring Boot's resource server adds no chain of its own. */
    @Configuration(proxyBeanMethods = false)
    static class ApplicationsChain {

        @Bean
        SecurityFilterChain applicationChain() {
            return new DefaultSecurityFilterChain(AnyRequestMatcher.INSTANCE);
        }
    }
}
