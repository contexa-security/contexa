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
package io.contexa.contexaiam.security.xacml.pep;

import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.domain.entity.policy.PolicyTarget;
import org.springframework.http.HttpMethod;
import org.springframework.http.server.PathContainer;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

import java.util.Optional;
import java.util.Set;

/**
 * Matches URL policy targets. The URL enforcement point compiles a target into a request matcher,
 * and the policy simulator matches a path and HTTP method against the same target with the same
 * pattern parser and HTTP method rule, so both select the same policies. The rule is {@link #coversMethod}.
 */
public final class UrlPolicyTargetMatcher {

    private static final String URL_TARGET = "URL";
    private static final Set<String> HTTP_METHODS = Set.of(
            "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE");

    private UrlPolicyTargetMatcher() {
    }

    /** What is wrong with a URL target the enforcement point could not compile, or could never match. */
    public enum Violation {
        /** The address does not start with a slash. */
        NO_LEADING_SLASH("msg.policy.validation.target.url.slash"),
        /** The address is no pattern the enforcement point can parse. */
        UNREADABLE_PATTERN("msg.policy.validation.target.url.pattern"),
        /** The HTTP method is none a request is made with. */
        UNKNOWN_METHOD("msg.policy.validation.target.url.method");

        private final String messageKey;

        Violation(String messageKey) {
            this.messageKey = messageKey;
        }

        /** The message that names it; its argument is the address, or the method for an unknown method. */
        public String messageKey() {
            return messageKey;
        }
    }

    /**
     * What keeps a target of the given type, identifier and method from being enforced, empty when nothing does. Only
     * URL targets are compiled, so a target of another type has no violation.
     */
    public static Optional<Violation> findViolation(String targetType, String identifier, String httpMethod) {
        if (!URL_TARGET.equals(targetType)) {
            return Optional.empty();
        }
        if (identifier == null || !identifier.startsWith("/")) {
            return Optional.of(Violation.NO_LEADING_SLASH);
        }
        if (httpMethod != null && !isAnyMethod(httpMethod) && !HTTP_METHODS.contains(httpMethod)) {
            return Optional.of(Violation.UNKNOWN_METHOD);
        }
        try {
            PathPatternRequestMatcher.withDefaults().matcher(restrictedMethod(httpMethod), identifier);
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.of(Violation.UNREADABLE_PATTERN);
        }
    }

    /**
     * The first URL target of the policy whose address cannot be compiled, empty when every one can. A policy that has
     * one is not enforced as written: its other URL targets are denied, as those of a policy whose condition is rejected.
     */
    public static Optional<PolicyTarget> findUnreadableTarget(Policy policy) {
        return policy.getTargets().stream()
                .filter(target -> URL_TARGET.equals(target.getTargetType()))
                .filter(target -> !isReadable(target))
                .findFirst();
    }

    /** Whether the enforcement point can compile the target into a request matcher. */
    public static boolean isReadable(PolicyTarget target) {
        try {
            requestMatcher(target);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Compiles a URL target into the request matcher used by the enforcement point. A target without
     * an HTTP method, or with ANY or ALL, matches every method, and one of GET matches HEAD as well.
     */
    public static RequestMatcher requestMatcher(PolicyTarget target) {
        HttpMethod method = restrictedMethod(target.getHttpMethod());
        RequestMatcher matcher = PathPatternRequestMatcher.withDefaults().matcher(method, target.getTargetIdentifier());
        if (!HttpMethod.GET.equals(method)) {
            return matcher;
        }
        return new OrRequestMatcher(matcher,
                PathPatternRequestMatcher.withDefaults().matcher(HttpMethod.HEAD, target.getTargetIdentifier()));
    }

    /**
     * Whether a target limited to one HTTP method names a request of another: a target of any method names them all, and
     * one of GET names HEAD too, because the handler of a GET address answers its HEAD requests. The reverse does not
     * hold. Asked with ANY for the request, it tells whether the target is of any method itself.
     */
    public static boolean coversMethod(String targetMethod, String requestMethod) {
        return targetMethod == null || isAnyMethod(targetMethod) || targetMethod.equals(requestMethod)
                || HttpMethod.GET.name().equals(targetMethod) && HttpMethod.HEAD.name().equals(requestMethod);
    }

    /**
     * Returns whether a request with the given path within the application and HTTP method matches
     * the target as its compiled request matcher would. A target that cannot be compiled matches
     * nothing.
     */
    public static boolean matches(PolicyTarget target, String path, String httpMethod) {
        if (target == null || !URL_TARGET.equals(target.getTargetType()) || path == null) {
            return false;
        }
        return compile(target).filter(compiled -> compiled.matches(path, httpMethod)).isPresent();
    }

    /** Compiles a URL target to be asked about many requests, empty for a target that matches nothing. */
    public static Optional<CompiledTarget> compile(PolicyTarget target) {
        String identifier = target.getTargetIdentifier();
        if (!URL_TARGET.equals(target.getTargetType()) || identifier == null || !identifier.startsWith("/")) {
            return Optional.empty();
        }
        try {
            return Optional.of(new CompiledTarget(PathPatternParser.defaultInstance.parse(identifier),
                    restrictedMethod(target.getHttpMethod()), literalStart(identifier)));
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /** The text every path the pattern matches starts with: what precedes the segment of its first wildcard. */
    private static String literalStart(String identifier) {
        for (int index = 0; index < identifier.length(); index++) {
            if ("*?{\\".indexOf(identifier.charAt(index)) >= 0) {
                return identifier.substring(0, identifier.lastIndexOf('/', index));
            }
        }
        return identifier;
    }

    /** A URL target ready to be matched. */
    public static final class CompiledTarget {

        private final PathPattern pattern;
        private final HttpMethod method;
        private final String literalStart;

        private CompiledTarget(PathPattern pattern, HttpMethod method, String literalStart) {
            this.pattern = pattern;
            this.method = method;
            this.literalStart = literalStart;
        }

        /** As {@link UrlPolicyTargetMatcher#matches}. */
        public boolean matches(String path, String httpMethod) {
            return coversMethod(method != null ? method.name() : null, httpMethod) && matchesPath(path);
        }

        /** Whether the address matches, whatever the HTTP method. */
        public boolean matchesPath(String path) {
            // An encoded path or one with parameters is compared by the pattern alone, which decodes its segments.
            if (!path.startsWith(literalStart) && path.indexOf('%') < 0 && path.indexOf(';') < 0) {
                return false;
            }
            return pattern.matches(PathContainer.parsePath(path));
        }
    }

    private static HttpMethod restrictedMethod(String httpMethod) {
        if (httpMethod == null || isAnyMethod(httpMethod)) {
            return null;
        }
        return HttpMethod.valueOf(httpMethod);
    }

    private static boolean isAnyMethod(String httpMethod) {
        return "ANY".equals(httpMethod) || "ALL".equals(httpMethod);
    }
}
