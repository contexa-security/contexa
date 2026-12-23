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
package io.contexa.contexaidentity.security.filter;

import io.contexa.contexacommon.security.RequestPaths;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.MappingMatch;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.ListableBeanFactory;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.http.server.RequestPath;
import org.springframework.lang.Nullable;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerExecutionChain;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.resource.DefaultServletHttpRequestHandler;
import org.springframework.web.servlet.resource.ResourceHttpRequestHandler;
import org.springframework.web.util.ServletRequestPathUtils;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Keeps the former address of an endpoint of Contexa's for the callers that still name it. The endpoint lies under Contexa's own
 * path space; a request for the former address goes on as a request for the present one, ahead of the security chains, so that
 * everything behind reads one address.
 * <p>
 * An application that has the former address itself keeps it untouched: its handler answers, and nothing Contexa has for its own
 * address applies to it. As a mapping of Contexa's the address stopped the start of such an application ("Ambiguous mapping").
 */
@Slf4j
public class FormerAddressFilter extends OncePerRequestFilter {

    private final ListableBeanFactory beanFactory;
    private final String former;
    private final String present;
    private final boolean below;
    private final String formerFolder;
    private final AtomicBoolean reported = new AtomicBoolean();
    private volatile List<HandlerMapping> handlerMappings;

    /**
     * @param former  the address before, without the context path
     * @param present the address now, without the context path
     * @param below   whether whatever lies below the former address moved with it; false for the one address alone
     */
    public FormerAddressFilter(ListableBeanFactory beanFactory, String former, String present, boolean below) {
        this.beanFactory = beanFactory;
        this.former = former;
        this.present = present;
        this.below = below;
        this.formerFolder = below ? former + "/" : former.substring(0, former.lastIndexOf('/') + 1);
    }

    /** The pattern to register the filter on. */
    public String getUrlPattern() {
        return below ? former + "/*" : former;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!isFormer(RequestPaths.of(request)) || !reachesSpringMvc(request) || isApplications(request)) {
            chain.doFilter(request, response);
            return;
        }
        if (reported.compareAndSet(false, true)) {
            log.info("A request came for {}, a former address of Contexa's. It is answered as long as the application has no "
                    + "handler there; let the caller use {}", former, present);
        }
        // A path parsed ahead of this filter is the former one
        RequestPath parsed = (RequestPath) request.getAttribute(ServletRequestPathUtils.PATH_ATTRIBUTE);
        request.removeAttribute(ServletRequestPathUtils.PATH_ATTRIBUTE);
        try {
            chain.doFilter(new PresentAddressRequest(request), response);
        } finally {
            ServletRequestPathUtils.setParsedRequestPath(parsed, request);
        }
    }

    /** Below the address only a plain path counts: of any other the container may serve another path than it spells. */
    private boolean isFormer(@Nullable String path) {
        return below ? RequestPaths.isWithin(path, former) : former.equals(path);
    }

    /** Whether the container gives the request to the servlet at "/", Spring MVC's, and not to another servlet of the application. */
    private static boolean reachesSpringMvc(HttpServletRequest request) {
        return request.getHttpServletMapping().getMappingMatch() == MappingMatch.DEFAULT;
    }

    /**
     * Whether a handler of the application has the address, asked as the dispatcher asks: a controller, a router function or
     * any other mapping. A pattern for whatever nothing else takes (the page of a single-page application at {@code /**}) is
     * not one: Contexa's endpoint always answered ahead of it. Files are none either.
     */
    private boolean isApplications(HttpServletRequest request) {
        ProbeRequest probe = new ProbeRequest(request);
        ServletRequestPathUtils.parseAndCache(probe);
        for (HandlerMapping mapping : handlerMappings()) {
            probe.removeAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
            try {
                HandlerExecutionChain found = mapping.getHandler(probe);
                if (found != null && !servesFiles(found.getHandler())) {
                    return !isCatchAll(probe.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE));
                }
            } catch (Exception refused) {
                // The application has the address for another method or media type: the refusal is its answer
                return true;
            }
        }
        return false;
    }

    private static boolean servesFiles(Object handler) {
        return handler instanceof ResourceHttpRequestHandler || handler instanceof DefaultServletHttpRequestHandler;
    }

    private boolean isCatchAll(@Nullable Object pattern) {
        return pattern instanceof String path && (path.endsWith("/**") || path.contains("{*")) && !path.startsWith(formerFolder);
    }

    /** The mappings of the dispatcher, found and sorted as it does. */
    private List<HandlerMapping> handlerMappings() {
        List<HandlerMapping> found = handlerMappings;
        if (found == null) {
            found = new ArrayList<>(BeanFactoryUtils.beansOfTypeIncludingAncestors(
                    beanFactory, HandlerMapping.class, true, false).values());
            AnnotationAwareOrderComparator.sort(found);
            handlerMappings = found;
        }
        return found;
    }

    /** The request under the present address; its query, method and headers stay. */
    private final class PresentAddressRequest extends HttpServletRequestWrapper {

        /** What stays: the path below the former address. */
        private final String rest;

        PresentAddressRequest(HttpServletRequest request) {
            super(request);
            this.rest = RequestPaths.of(request).substring(former.length());
        }

        @Override
        public String getRequestURI() {
            return presentOf(super.getRequestURI());
        }

        @Override
        public StringBuffer getRequestURL() {
            return new StringBuffer(presentOf(super.getRequestURL().toString()));
        }

        @Override
        public String getServletPath() {
            return present + rest;
        }

        private String presentOf(String address) {
            return address.substring(0, address.length() - former.length() - rest.length()) + present + rest;
        }
    }

    /** What the mappings note on the request while they are asked stays off the request itself. */
    private static final class ProbeRequest extends HttpServletRequestWrapper {

        private final Map<String, Object> attributes = new HashMap<>();

        ProbeRequest(HttpServletRequest request) {
            super(request);
        }

        @Override
        public Object getAttribute(String name) {
            return attributes.containsKey(name) ? attributes.get(name) : super.getAttribute(name);
        }

        @Override
        public void setAttribute(String name, Object value) {
            attributes.put(name, value);
        }

        @Override
        public void removeAttribute(String name) {
            attributes.put(name, null);
        }
    }
}
