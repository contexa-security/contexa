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
package io.contexa.contexacore.autonomous.context.registry;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;
import io.contexa.contexacommon.security.RequestPaths;
import io.contexa.contexacore.autonomous.context.model.ResourceContextDescriptor;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import org.springframework.http.server.PathContainer;
import org.springframework.lang.Nullable;
import org.springframework.web.util.pattern.PathPattern;
import org.springframework.web.util.pattern.PathPatternParser;

public class InMemoryResourceContextRegistry implements ResourceContextRegistry {

    private final Map<String, ResourceContextDescriptor> resources = new ConcurrentHashMap<>();
    private final List<HttpRouteBinding> httpBindings = new CopyOnWriteArrayList<>();

    private record HttpRouteBinding(Set<String> httpMethods, PathPattern pattern, String resourceId) {
        boolean matchesMethod(@Nullable String method) {
            if (httpMethods.isEmpty()) {
                return true;
            }
            return method != null && httpMethods.contains(method.trim().toUpperCase(Locale.ROOT));
        }
    }

    @Override
    public void register(ResourceContextDescriptor descriptor) {
        if (descriptor == null || descriptor.resourceId() == null || descriptor.resourceId().isBlank()) {
            return;
        }
        resources.put(descriptor.resourceId(), descriptor);
    }

    @Override
    public void registerHttpMapping(Set<String> httpMethods, Set<String> pathPatterns,
                                    ResourceContextDescriptor descriptor) {
        if (descriptor == null || descriptor.resourceId() == null || descriptor.resourceId().isBlank()
                || pathPatterns == null || pathPatterns.isEmpty()) {
            return;
        }
        Set<String> methods = httpMethods == null ? Set.of() : httpMethods.stream()
                .filter(m -> m != null && !m.isBlank())
                .map(m -> m.trim().toUpperCase(Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
        for (String rawPattern : pathPatterns) {
            if (rawPattern == null || rawPattern.isBlank()) {
                continue;
            }
            String normalized = rawPattern.startsWith("/") ? rawPattern : "/" + rawPattern;
            try {
                PathPattern parsed = PathPatternParser.defaultInstance.parse(normalized);
                httpBindings.add(new HttpRouteBinding(methods, parsed, descriptor.resourceId()));
            } catch (IllegalArgumentException ignored) {
                // Skip patterns PathPatternParser cannot parse rather than failing startup.
            }
        }
    }

    @Override
    public Optional<ResourceContextDescriptor> findByHttpRequest(@Nullable String httpMethod,
                                                                 @Nullable String requestPath) {
        if (requestPath == null || httpBindings.isEmpty()) {
            return Optional.empty();
        }
        String routed = RequestPaths.routed(requestPath);
        if (routed == null) {
            return Optional.empty();
        }
        PathContainer container;
        try {
            container = PathContainer.parsePath(routed);
        } catch (IllegalArgumentException ignored) {
            return Optional.empty();
        }
        ResourceContextDescriptor best = null;
        ActionFamily bestAction = null;
        for (HttpRouteBinding binding : httpBindings) {
            if (!binding.matchesMethod(httpMethod) || !binding.pattern().matches(container)) {
                continue;
            }
            ResourceContextDescriptor candidate = resources.get(binding.resourceId());
            if (candidate == null) {
                continue;
            }
            ActionFamily candidateAction = riskiestDeclaredAction(candidate);
            if (best == null) {
                best = candidate;
                bestAction = candidateAction;
            } else if (candidateAction != null
                    && ActionFamily.riskier(bestAction, candidateAction) == candidateAction
                    && candidateAction != bestAction) {
                best = candidate;
                bestAction = candidateAction;
            }
        }
        return Optional.ofNullable(best);
    }

    @Nullable
    private static ActionFamily riskiestDeclaredAction(ResourceContextDescriptor descriptor) {
        ActionFamily result = null;
        for (String action : descriptor.allowedActionFamilies()) {
            ActionFamily parsed = ActionFamily.of(action);
            if (parsed != null && parsed != ActionFamily.UNKNOWN) {
                result = ActionFamily.riskier(result, parsed);
            }
        }
        return result;
    }

    @Override
    public Optional<ResourceContextDescriptor> findByResourceId(String resourceId) {
        if (resourceId == null || resourceId.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(resources.get(resourceId));
    }
}
