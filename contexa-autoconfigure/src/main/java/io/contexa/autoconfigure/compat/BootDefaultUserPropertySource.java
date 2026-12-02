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
package io.contexa.autoconfigure.compat;

import io.contexa.autoconfigure.core.ContexaAccountRequests;
import io.contexa.contexacommon.annotation.AiSecurityImportSelector;
import io.contexa.contexacommon.operating.OperatingBehaviour;
import io.contexa.contexacommon.security.bridge.SecurityMode;
import io.contexa.contexacommon.security.bridge.SecurityOwnershipMode;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.EnumerablePropertySource;
import org.springframework.core.env.Environment;
import org.springframework.core.env.PropertySource;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;

import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;

/**
 * Keeps the user Spring Boot makes for an application secured by Boot's defaults.
 *
 * <p>Boot gives that user up as soon as the OAuth2 client or resource server classes are on the class path, reading them
 * as the application's way of signing in. The starter brings those classes for what Contexa does once it is on, so an
 * application with only the dependency lost its user and nobody could sign in. Boot keeps the user when the application
 * names it. This source names it, with the name Boot itself defaults to: the password stays generated and Boot's line at
 * the start stays the same.</p>
 *
 * <p>It stays silent where the user is not the application's way of signing in: when Contexa signs the application's users in
 * with Contexa's own accounts (mode FULL with CONTEXA_OWNED), when SAML is on the class path (Contexa brings none, so the
 * SAML classes are the application's, and Boot alone makes no user there), and when the application's settings configure OAuth2 or SAML, which is what Boot's class check stands for. An
 * application that signs in through OAuth2 with beans of its own, and no such settings, keeps Boot's user, whose generated
 * password Boot writes at the start.</p>
 *
 * <p>The answer is read at each lookup, because environment post-processors run before {@code @EnableAISecurity} is
 * processed. Only the one name is answered, so a lookup of anything else costs nothing and a lookup cannot recurse.</p>
 *
 * <p>The source lists that one name, so Spring Boot's binder knows it holds nothing else. Spring Boot answers "unknown"
 * for every name under a source it cannot list, and binds then whatever property class it reaches; since Spring AI 2
 * some of those hold Anthropic SDK types that cannot be bound (the binder refuses their constructor parameter
 * {@code _json}), so an unlisted source failed the start of an application with the Anthropic auto-configuration. The
 * list is fixed and the value is still read at each lookup; the source holds the name only when it answers it.</p>
 */
public final class BootDefaultUserPropertySource extends EnumerablePropertySource<Object> {

    /** The name of this source among the environment's, which a reader of the application's own settings passes over. */
    public static final String SOURCE_NAME = "contexaBootDefaultUser";

    private static final String USER_NAME = "spring.security.user.name";
    private static final String[] NAMES = {USER_NAME};
    private static final String BOOT_DEFAULT_NAME = "user";
    private static final String HTTP_SECURITY = "org.springframework.security.config.annotation.web.builders.HttpSecurity";
    /** One of the classes of Boot's check; Contexa brings no SAML, so where it is present the application brought it. */
    private static final String SAML_REGISTRATIONS =
            "org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository";
    private static final List<String> OWN_SIGN_IN_PREFIXES = List.of("spring.security.oauth2.", "spring.security.saml2.");

    private volatile Environment environment;
    private final Predicate<String> classPresent;

    BootDefaultUserPropertySource(Environment environment) {
        this(environment, name -> ClassUtils.isPresent(name, BootDefaultUserPropertySource.class.getClassLoader()));
    }

    BootDefaultUserPropertySource(Environment environment, Predicate<String> classPresent) {
        super(SOURCE_NAME, new Object());
        this.environment = environment;
        this.classPresent = classPresent;
    }

    void bindTo(Environment environment) {
        this.environment = environment;
    }

    @Override
    public Object getProperty(String name) {
        return USER_NAME.equals(name) && bootsUserIsTheSignIn() ? BOOT_DEFAULT_NAME : null;
    }

    @Override
    public String[] getPropertyNames() {
        return NAMES.clone();
    }

    /** Only when the name is answered now: the listed name alone does not make the user the application's sign-in. */
    @Override
    public boolean containsProperty(String name) {
        return getProperty(name) != null;
    }

    private boolean bootsUserIsTheSignIn() {
        return classPresent.test(HTTP_SECURITY)
                && !classPresent.test(SAML_REGISTRATIONS)
                && environment instanceof ConfigurableEnvironment configurable
                && !contexaSignsTheApplicationsUsersIn(configurable)
                && !applicationNamesItsOwnSignIn(configurable);
    }

    /**
     * Whether Contexa signs the application's users in with Contexa's own accounts: mode FULL with CONTEXA_OWNED, read from
     * what {@code @EnableAISecurity} published once it switched Contexa on, and from nothing else, so that a setting of a
     * dormant Contexa changes nothing. The ownership alone decides no feature: kept apart (SANDBOX), the application
     * signs its users in itself with either ownership, and in mode FULL with HOST_OWNED Contexa's chain signs them in from
     * the application's own store.
     */
    private static boolean contexaSignsTheApplicationsUsersIn(ConfigurableEnvironment environment) {
        PropertySource<?> activation = environment.getPropertySources().get(AiSecurityImportSelector.ACTIVATION_SOURCE);
        if (activation == null) {
            return false;
        }
        SecurityMode mode = published(activation, AiSecurityImportSelector.PROP_MODE, SecurityMode.class);
        SecurityOwnershipMode ownership = published(activation, AiSecurityImportSelector.PROP_BRIDGE_OWNERSHIP,
                SecurityOwnershipMode.class);
        return mode != null && ownership != null
                && ContexaAccountRequests.applicationsUsersAreContexas(OperatingBehaviour.of(mode, ownership));
    }

    /** A value of the activation, which publishes the name of the constant itself. */
    @Nullable
    private static <E extends Enum<E>> E published(PropertySource<?> activation, String name, Class<E> type) {
        Object value = activation.getProperty(name);
        for (E constant : type.getEnumConstants()) {
            if (constant.name().equals(value)) {
                return constant;
            }
        }
        return null;
    }

    private static boolean applicationNamesItsOwnSignIn(ConfigurableEnvironment environment) {
        for (PropertySource<?> source : environment.getPropertySources()) {
            if (source instanceof EnumerablePropertySource<?> enumerable) {
                for (String name : enumerable.getPropertyNames()) {
                    if (namesOwnSignIn(name)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /** In the form of a key or of an environment variable. */
    private static boolean namesOwnSignIn(String name) {
        String key = name.toLowerCase(Locale.ROOT).replace('_', '.');
        return OWN_SIGN_IN_PREFIXES.stream().anyMatch(key::startsWith);
    }
}
