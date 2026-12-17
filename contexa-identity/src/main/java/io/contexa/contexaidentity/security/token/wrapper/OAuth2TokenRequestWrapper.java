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
package io.contexa.contexaidentity.security.token.wrapper;

import io.contexa.contexaidentity.security.core.adapter.state.oauth2.grant.AuthenticatedUserGrantAuthenticationToken;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ServletRequestPathUtils;
import org.springframework.web.util.UrlPathHelper;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Presents the current request to the in-process Spring Authorization Server token endpoint as a
 * client-authenticated token request carrying only the given grant parameters.
 */
public class OAuth2TokenRequestWrapper extends HttpServletRequestWrapper {

    /**
     * Request attribute that is present only on token requests built by this wrapper. External HTTP
     * requests cannot set request attributes, so it marks a request as issued inside the process.
     */
    public static final String INTERNAL_REQUEST_ATTRIBUTE = OAuth2TokenRequestWrapper.class.getName() + ".INTERNAL";

    private static final String TOKEN_ENDPOINT = "/oauth2/token";
    /** The request attributes Spring caches a parsed request path under (ServletRequestPathUtils, UrlPathHelper). */
    private static final Set<String> PATH_ATTRIBUTES =
            Set.of(ServletRequestPathUtils.PATH_ATTRIBUTE, UrlPathHelper.PATH_ATTRIBUTE);

    private final Map<String, Object> paths = new HashMap<>();
    private final String clientId;
    private final String clientSecret;
    private final Map<String, String[]> oauth2Parameters;

    public OAuth2TokenRequestWrapper(
            HttpServletRequest request,
            String clientId,
            String clientSecret,
            Map<String, String[]> oauth2Parameters) {
        super(request);
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.oauth2Parameters = Collections.unmodifiableMap(new LinkedHashMap<>(oauth2Parameters));
    }

    public static OAuth2TokenRequestWrapper authenticatedUser(
            HttpServletRequest request,
            String username,
            String deviceId,
            String clientId,
            String clientSecret,
            Set<String> scopes) {
        return authenticatedUser(request, username, deviceId, Map.of(), clientId, clientSecret, scopes);
    }

    /**
     * The internal authenticated-user token request. The grant is only accepted from this wrapper (the internal
     * request attribute), so the login facts given here cannot come from a client.
     */
    public static OAuth2TokenRequestWrapper authenticatedUser(
            HttpServletRequest request,
            String username,
            String deviceId,
            Map<String, String> loginFacts,
            String clientId,
            String clientSecret,
            Set<String> scopes) {
        Map<String, String[]> params = new LinkedHashMap<>();
        params.put(OAuth2ParameterNames.GRANT_TYPE,
                new String[]{AuthenticatedUserGrantAuthenticationToken.AUTHENTICATED_USER.getValue()});
        params.put("username", new String[]{username});
        if (deviceId != null) {
            params.put("device_id", new String[]{deviceId});
        }
        loginFacts.forEach((name, value) -> params.put(name, new String[]{value}));
        if (scopes != null && !scopes.isEmpty()) {
            params.put(OAuth2ParameterNames.SCOPE, new String[]{String.join(" ", scopes)});
        }
        return new OAuth2TokenRequestWrapper(request, clientId, clientSecret, params);
    }

    public static OAuth2TokenRequestWrapper refreshToken(
            HttpServletRequest request,
            String refreshToken,
            String clientId,
            String clientSecret) {
        Map<String, String[]> params = new LinkedHashMap<>();
        params.put(OAuth2ParameterNames.GRANT_TYPE, new String[]{AuthorizationGrantType.REFRESH_TOKEN.getValue()});
        params.put(OAuth2ParameterNames.REFRESH_TOKEN, new String[]{refreshToken});
        return new OAuth2TokenRequestWrapper(request, clientId, clientSecret, params);
    }

    @Override
    public Object getAttribute(String name) {
        if (INTERNAL_REQUEST_ATTRIBUTE.equals(name)) {
            return Boolean.TRUE;
        }
        if (isIsolatedAttribute(name)) {
            return paths.get(name);
        }
        return super.getAttribute(name);
    }

    /**
     * The parsed request path and OncePerRequestFilter execution markers stay on this request: Spring Security 7
     * matches the token endpoint by a path pattern that reads the cached path, and invoking the token endpoint filter
     * from a handler that runs after it in the outer filter chain would otherwise be skipped by its ALREADY_FILTERED
     * marker (leaving the outer request untouched).
     */
    @Override
    public void setAttribute(String name, Object value) {
        if (isIsolatedAttribute(name)) {
            if (value == null) {
                paths.remove(name);
            } else {
                paths.put(name, value);
            }
            return;
        }
        super.setAttribute(name, value);
    }

    @Override
    public void removeAttribute(String name) {
        if (isIsolatedAttribute(name)) {
            paths.remove(name);
            return;
        }
        super.removeAttribute(name);
    }

    private static boolean isIsolatedAttribute(String name) {
        return name != null && (PATH_ATTRIBUTES.contains(name)
                || name.endsWith(OncePerRequestFilter.ALREADY_FILTERED_SUFFIX));
    }

    /** The token endpoint under the application's context path, as the servlet path and path info below make it. */
    @Override
    public String getRequestURI() {
        return getContextPath() + TOKEN_ENDPOINT;
    }

    @Override
    public StringBuffer getRequestURL() {
        StringBuffer url = new StringBuffer();
        url.append(getScheme())
           .append("://")
           .append(getServerName());
        int port = getServerPort();
        if (port != 80 && port != 443) {
            url.append(':').append(port);
        }
        url.append(getRequestURI());
        return url;
    }

    @Override
    public String getServletPath() {
        return TOKEN_ENDPOINT;
    }

    @Override
    public String getPathInfo() {
        return null;
    }

    /**
     * The token endpoint treats any parameter whose name appears in the query string as a query
     * parameter and ignores it, so the original query string must not leak into the token request.
     */
    @Override
    public String getQueryString() {
        return null;
    }

    @Override
    public String getParameter(String name) {
        String[] values = oauth2Parameters.get(name);
        return (values != null && values.length > 0) ? values[0] : null;
    }

    @Override
    public Map<String, String[]> getParameterMap() {
        return oauth2Parameters;
    }

    @Override
    public Enumeration<String> getParameterNames() {
        return Collections.enumeration(oauth2Parameters.keySet());
    }

    @Override
    public String[] getParameterValues(String name) {
        return oauth2Parameters.get(name);
    }

    @Override
    public String getHeader(String name) {
        if (HttpHeaders.AUTHORIZATION.equalsIgnoreCase(name)) {
            // RFC 6749 2.3.1: the client id and secret are form-encoded before Basic encoding, and Spring's client
            // secret converter decodes them, so a secret with '+' or '%' reaches the provider as it was configured.
            String credentials = URLEncoder.encode(clientId, StandardCharsets.UTF_8) + ":"
                    + URLEncoder.encode(clientSecret, StandardCharsets.UTF_8);
            String base64Credentials = Base64.getEncoder()
                    .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
            return "Basic " + base64Credentials;
        }
        return super.getHeader(name);
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
        if (HttpHeaders.AUTHORIZATION.equalsIgnoreCase(name)) {
            return Collections.enumeration(Collections.singletonList(getHeader(name)));
        }
        return super.getHeaders(name);
    }

    @Override
    public Enumeration<String> getHeaderNames() {
        Set<String> headerNames = new HashSet<>();
        Enumeration<String> originalHeaders = super.getHeaderNames();
        if (originalHeaders != null) {
            while (originalHeaders.hasMoreElements()) {
                headerNames.add(originalHeaders.nextElement());
            }
        }
        headerNames.add(HttpHeaders.AUTHORIZATION);
        return Collections.enumeration(headerNames);
    }

    @Override
    public String getMethod() {
        return "POST";
    }
}
