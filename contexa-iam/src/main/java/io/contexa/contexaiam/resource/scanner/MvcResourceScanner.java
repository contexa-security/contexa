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
package io.contexa.contexaiam.resource.scanner;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.contexa.contexaiam.properties.IamAdminProperties;
import io.contexa.contexaiam.resource.util.ResourceNamesInCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.ApplicationContext;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.mvc.condition.PathPatternsRequestCondition;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;
import org.springframework.web.util.pattern.PathPattern;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

@Slf4j
public class MvcResourceScanner implements ResourceScanner {

    private final ApplicationContext applicationContext;
    private final IamAdminProperties iamAdminProperties;
    @Nullable
    private final SystemRuntimeSettingsService runtimeSettingsService;
    private final List<String> applicationPackages;

    public MvcResourceScanner(ApplicationContext applicationContext, IamAdminProperties iamAdminProperties) {
        this(applicationContext, iamAdminProperties, null);
    }

    public MvcResourceScanner(
            ApplicationContext applicationContext,
            IamAdminProperties iamAdminProperties,
            @Nullable SystemRuntimeSettingsService runtimeSettingsService) {
        this(applicationContext, iamAdminProperties, runtimeSettingsService, List.of());
    }

    public MvcResourceScanner(
            ApplicationContext applicationContext,
            IamAdminProperties iamAdminProperties,
            @Nullable SystemRuntimeSettingsService runtimeSettingsService,
            List<String> applicationPackages) {
        this.applicationContext = applicationContext;
        this.iamAdminProperties = iamAdminProperties;
        this.runtimeSettingsService = runtimeSettingsService;
        this.applicationPackages = applicationPackages;
    }

    @Override
    public List<ManagedResource> scan() {
        Map<String, RequestMappingHandlerMapping> beansOfType = applicationContext.getBeansOfType(RequestMappingHandlerMapping.class);
        RequestMappingHandlerMapping handlerMapping = beansOfType.get("requestMappingHandlerMapping");
        final List<ManagedResource> resources = new ArrayList<>();
        final Map<RequestMappingInfo, HandlerMethod> handlerMethods = handlerMapping.getHandlerMethods();
        List<String> basePackages = scannerBasePackages();

        for (Map.Entry<RequestMappingInfo, HandlerMethod> entry : handlerMethods.entrySet()) {
            final RequestMappingInfo mappingInfo = entry.getKey();
            final HandlerMethod handlerMethod = entry.getValue();
            final Class<?> beanType = handlerMethod.getBeanType();

            if (!isConfiguredScannerPackage(beanType, basePackages)) continue;
            // as Spring MVC tells a controller: an annotation of the application's own that carries @Controller counts
            if (!AnnotatedElementUtils.hasAnnotation(beanType, Controller.class)) continue;

            PathPatternsRequestCondition pathPatternsCondition = mappingInfo.getPathPatternsCondition();
            if (pathPatternsCondition == null || pathPatternsCondition.getPatterns().isEmpty()) continue;

            final ManagedResource.HttpMethod httpMethod = httpMethodOf(mappingInfo);

            String friendlyName = ResourceNamesInCode.nameOf(handlerMethod.getMethod());
            String description = ResourceNamesInCode.descriptionOf(handlerMethod.getMethod());
            String docsAnchor = String.format("%s_%s", beanType.getSimpleName().toLowerCase(Locale.ROOT).replace("controller", ""), handlerMethod.getMethod().getName().toLowerCase(Locale.ROOT));
            String apiDocsUrl = String.format("%s#%s", iamAdminProperties.getRestDocsPath(), docsAnchor);

            // A handler of several addresses answers each of them: each is a resource.
            for (PathPattern pattern : pathPatternsCondition.getPatterns()) {
                String urlPattern = pattern.getPatternString();
                resources.add(ManagedResource.builder()
                        .resourceIdentifier(urlPattern)
                        .httpMethod(httpMethod)
                        .resourceType(ManagedResource.ResourceType.URL)
                        .friendlyName(friendlyName)
                        .description(description != null ? description : String.format("URL: [%s] %s", httpMethod, urlPattern))
                        .serviceOwner(beanType.getSimpleName())
                        .apiDocsUrl(apiDocsUrl)
                        .status(ManagedResource.Status.NEEDS_DEFINITION)
                        .build());
            }
        }
        return resources;
    }

    /** The HTTP method of a handler of exactly one; a handler of several, of all or of one a resource has no name for is of any. */
    private static ManagedResource.HttpMethod httpMethodOf(RequestMappingInfo mappingInfo) {
        Set<RequestMethod> methods = mappingInfo.getMethodsCondition().getMethods();
        if (methods.size() != 1) {
            return ManagedResource.HttpMethod.ANY;
        }
        try {
            return ManagedResource.HttpMethod.valueOf(methods.iterator().next().name());
        } catch (IllegalArgumentException e) {
            return ManagedResource.HttpMethod.ANY;
        }
    }

    private List<String> scannerBasePackages() {
        List<String> configured = runtimeSettingsService == null
                ? SystemRuntimeSettingsService.normalizePackagePrefixes(null)
                : runtimeSettingsService.getMvcResourceScannerBasePackages();
        return SystemRuntimeSettingsService.withApplicationPackages(configured, applicationPackages);
    }

    boolean isConfiguredScannerPackage(Class<?> beanType, List<String> basePackages) {
        if (beanType == null) {
            return false;
        }
        String packageName = beanType.getPackageName();
        return basePackages.stream().anyMatch(prefix -> {
            String basePackage = prefix.endsWith(".")
                    ? prefix.substring(0, prefix.length() - 1) : prefix;
            return packageName.equals(basePackage) || packageName.startsWith(prefix);
        });
    }
}