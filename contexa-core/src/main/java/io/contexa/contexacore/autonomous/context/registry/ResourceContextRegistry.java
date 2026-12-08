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

import java.util.Optional;
import java.util.Set;
import io.contexa.contexacore.autonomous.context.model.ResourceContextDescriptor;
import io.contexa.contexacore.autonomous.context.CanonicalSecurityContext;
import org.springframework.lang.Nullable;

public interface ResourceContextRegistry {

    Optional<ResourceContextDescriptor> findByResourceId(String resourceId);

    /**
     * Records what the host declares about one resource; a registry that looks descriptors up elsewhere may ignore
     * it. The startup scan registers every {@code @Protectable} method here.
     */
    default void register(ResourceContextDescriptor descriptor) {
    }

    /**
     * Records the HTTP method and URL path patterns mapped to a protected controller method so filter-layer controls
     * (such as {@code AgentScopeService}) can see the {@code @Protectable} action family before method dispatch.
     */
    default void registerHttpMapping(Set<String> httpMethods, Set<String> pathPatterns,
                                     ResourceContextDescriptor descriptor) {
    }

    /**
     * Finds the registered descriptor matching the given HTTP method and request path, if any.
     */
    default Optional<ResourceContextDescriptor> findByHttpRequest(@Nullable String httpMethod,
                                                                  @Nullable String requestPath) {
        return Optional.empty();
    }

    default Optional<ResourceContextDescriptor> findByEvent(CanonicalSecurityContext canonicalContext) {
        if (canonicalContext == null || canonicalContext.getResource() == null) {
            return Optional.empty();
        }
        return findByResourceId(canonicalContext.getResource().getResourceId());
    }
}
