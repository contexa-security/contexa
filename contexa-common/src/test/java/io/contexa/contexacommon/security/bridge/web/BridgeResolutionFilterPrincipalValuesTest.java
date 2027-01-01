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
package io.contexa.contexacommon.security.bridge.web;

import io.contexa.contexacommon.operating.ContexaOperatingProfile;
import io.contexa.contexacommon.security.bridge.BridgeProperties;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.ContexaIdentity;
import io.contexa.contexacommon.security.bridge.coverage.BridgeCoverageEvaluator;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthenticationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.SecurityContextAuthorizationStampResolver;
import io.contexa.contexacommon.security.bridge.resolver.TokenDelegationStampResolver;
import io.contexa.contexacommon.security.bridge.runtime.BridgeRuntimeSupport;
import io.contexa.contexacommon.security.bridge.sensor.RequestContextCollector;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.AuthorizationStamp;
import io.contexa.contexacommon.security.bridge.sync.BridgeUserCopyFacts;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticatedPrincipal;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.params.provider.Arguments.arguments;

/**
 * What an application's own principal carries is the application's: an authority without a name, a value that is an
 * object of its own, a getter of a lazily loaded value whose session is closed. One value Contexa cannot read leaves
 * that value out; the user, the sign-in facts and the copy of the user stay.
 */
@DisplayName("A value of the application's principal that Contexa cannot read leaves only that value out")
class BridgeResolutionFilterPrincipalValuesTest {

    private final MockHttpServletRequest request = new MockHttpServletRequest("GET", "/orders");

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
    }

    /** Spring Security's contract lets an authority have no text, and nothing stops a list with an empty place in it. */
    static Stream<Arguments> authoritiesWithAHole() {
        GrantedAuthority role = new SimpleGrantedAuthority("ROLE_USER");
        GrantedAuthority withoutText = () -> null;
        return Stream.of(
                arguments("an authority without text", List.of(role, withoutText), List.of("ROLE_USER")),
                arguments("an empty place in the list", Arrays.asList(role, null), List.of("ROLE_USER")),
                arguments("no list at all", null, List.of()),
                arguments("many authorities", many(300), many(300).stream().map(GrantedAuthority::getAuthority).toList()));
    }

    private static List<GrantedAuthority> many(int count) {
        return Stream.iterate(1, number -> number + 1).limit(count)
                .<GrantedAuthority>map(number -> new SimpleGrantedAuthority("MENU_" + number)).toList();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("authoritiesWithAHole")
    @DisplayName("Authorities")
    void theAuthoritiesThatHaveANameStay(String what, Collection<GrantedAuthority> granted, List<String> expected) throws Exception {
        pass(new OwnToken(new User("kim01", "n/a", List.of()), granted));

        AuthenticationStamp stamp = stamp();
        assertThat(stamp.authorities()).as(what).isEqualTo(expected);
        AuthorizationStamp authorization = (AuthorizationStamp) request.getAttribute(BridgeRequestAttributes.AUTHORIZATION_STAMP);
        assertThat(authorization).as("the authorities of the request").isNotNull();
        assertThat(authorization.effectiveAuthorities()).as(what).isEqualTo(expected);
    }

    static Stream<Arguments> values() {
        Map<String, Object> cycle = new HashMap<>();
        cycle.put("unit", new HashMap<>(Map.of("parent", cycle)));
        return Stream.of(
                arguments("a text", "Sales", "Sales"),
                arguments("a list with one text, as SAML gives an attribute", List.of("Sales"), "Sales"),
                arguments("a list of several texts", List.of("Sales", "Audit"), "[Sales, Audit]"),
                arguments("an object of the application's own without a text", new Department("Sales"), null),
                arguments("a list of objects of the application's own without a text", List.of(new Department("Sales"), new Department("Audit")), null),
                arguments("maps that hold each other", cycle, null),
                arguments("a value that fails when it is read as text", new Unreadable(), null));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("values")
    @DisplayName("A value under a name Contexa reads")
    void aValueIsReadWhenItIsOneText(String what, Object value, String expected) throws Exception {
        pass(new OwnToken(new Member("kim01", () -> value), List.of(new SimpleGrantedAuthority("ROLE_USER"))));

        assertThat(BridgeUserCopyFacts.attribute(stamp().attributes(), "department", "team", "division")).as(what).isEqualTo(expected);
    }

    @Test
    @DisplayName("A getter that fails, as of a lazily loaded value whose session is closed")
    void aGetterThatFailsLeavesItsValueOut() throws Exception {
        pass(new OwnToken(new Member("kim01", () -> {
            throw new IllegalStateException("the persistence session is closed");
        }), List.of(new SimpleGrantedAuthority("ROLE_USER"))));

        assertThat(stamp().attributes()).doesNotContainKey("department");
    }

    @Test
    @DisplayName("Attributes under keys that are no text")
    void attributesUnderKeysThatAreNoTextAreLeftOut() throws Exception {
        Map<Object, Object> byNumber = new TreeMap<>(Map.of(1, "one"));
        OwnToken authentication = new OwnToken(new User("kim01", "n/a", List.of()),
                List.of(new SimpleGrantedAuthority("ROLE_USER")));
        authentication.setDetails(byNumber);
        pass(authentication);

        assertThat(stamp().principalId()).isEqualTo("kim01");
    }

    @Test
    @DisplayName("The mail address of a SAML assertion, a list with one address, is the mail address of the user")
    void theMailAddressOfASamlAssertionIsTheMailAddressOfTheUser() throws Exception {
        pass(new OwnToken(new AssertedPrincipal("kim01", Map.of("email", List.of("kim01@corp.example"))),
                List.of(new SimpleGrantedAuthority("ROLE_USER"))));

        assertThat(BridgeUserCopyFacts.attribute(stamp().attributes(), "email", "mail", "userEmail")).isEqualTo("kim01@corp.example");
    }

    private void pass(Authentication authentication) throws Exception {
        SecurityContextHolder.getContext().setAuthentication(authentication);
        BridgeProperties properties = new BridgeProperties();
        properties.setEnvironment(new MockEnvironment().withProperty(ContexaOperatingProfile.PROP_MODE, "SANDBOX"));
        new BridgeResolutionFilter(
                properties,
                new RequestContextCollector(),
                List.of(new SecurityContextAuthenticationStampResolver()),
                List.of(new SecurityContextAuthorizationStampResolver()),
                List.of(new TokenDelegationStampResolver()),
                new BridgeCoverageEvaluator(),
                null,
                new BridgeRuntimeSupport(properties, null),
                null).doFilter(request, new MockHttpServletResponse(), new MockFilterChain());
    }

    /** The sign-in facts of the request, which name the user whatever else the principal carries. */
    private AuthenticationStamp stamp() {
        assertThat(ContexaIdentity.current(request).getUserId()).as("the user of the request").isEqualTo("kim01");
        AuthenticationStamp stamp = (AuthenticationStamp) request.getAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP);
        assertThat(stamp).as("the sign-in facts of the request").isNotNull();
        assertThat(stamp.principalId()).isEqualTo("kim01");
        return stamp;
    }

    /** An authentication of the application's own, which gives its authorities as they are. */
    private static final class OwnToken extends AbstractAuthenticationToken {

        private final transient Object principal;
        private final transient Collection<GrantedAuthority> granted;

        OwnToken(Object principal, Collection<GrantedAuthority> granted) {
            super(List.of());
            this.principal = principal;
            this.granted = granted;
            setAuthenticated(true);
        }

        @Override
        public Collection<GrantedAuthority> getAuthorities() {
            return granted;
        }

        @Override
        public Object getCredentials() {
            return null;
        }

        @Override
        public Object getPrincipal() {
            return principal;
        }
    }

    /** The application's user details, with a getter of its own. */
    public static final class Member extends User {

        private final transient Supplier<Object> loaded;

        Member(String userId, Supplier<Object> loaded) {
            super(userId, "n/a", List.of());
            this.loaded = loaded;
        }

        public Object getDepartment() {
            return loaded.get();
        }
    }

    /** An entity of the application, whose text is its class name and its hash. */
    public static final class Department {

        private final String name;

        Department(String name) {
            this.name = name;
        }

        public String getName() {
            return name;
        }
    }

    /** A proxy that cannot load what it stands for any more. */
    public static final class Unreadable {

        @Override
        public String toString() {
            throw new IllegalStateException("the persistence session is closed");
        }
    }

    /** The principal of a SAML sign-in: every attribute is a list, as Spring Security keeps them. */
    public record AssertedPrincipal(String name, Map<String, List<Object>> attributes) implements AuthenticatedPrincipal {

        @Override
        public String getName() {
            return name;
        }

        public Map<String, List<Object>> getAttributes() {
            return attributes;
        }
    }
}
