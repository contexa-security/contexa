/*
 * Copyright 2026 The Contexa Project
 * Licensed under the Apache License, Version 2.0.
 */
package io.contexa.contexaiam.resource.scanner;

import org.springframework.util.ClassUtils;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.ObjectMapper;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexaiam.admin.web.auth.service.SystemRuntimeSettingsService;
import io.contexa.contexaiam.resource.util.ProtectableMethods;
import io.contexa.contexaiam.resource.util.ResourceNamesInCode;
import lombok.extern.slf4j.Slf4j;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.context.ApplicationContext;
import org.springframework.core.annotation.AnnotationUtils;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.RestController;

import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Slf4j
public class MethodResourceScanner implements ResourceScanner {

    private final ApplicationContext applicationContext;
    private final ObjectMapper objectMapper;
    @Nullable
    private final SystemRuntimeSettingsService runtimeSettingsService;
    private final List<String> applicationPackages;

    public MethodResourceScanner(ApplicationContext applicationContext, ObjectMapper objectMapper) {
        this(applicationContext, objectMapper, null);
    }

    public MethodResourceScanner(ApplicationContext applicationContext, ObjectMapper objectMapper,
            @Nullable SystemRuntimeSettingsService runtimeSettingsService) {
        this(applicationContext, objectMapper, runtimeSettingsService, List.of());
    }

    public MethodResourceScanner(ApplicationContext applicationContext, ObjectMapper objectMapper,
            @Nullable SystemRuntimeSettingsService runtimeSettingsService, List<String> applicationPackages) {
        this.applicationContext = applicationContext;
        this.objectMapper = objectMapper;
        this.runtimeSettingsService = runtimeSettingsService;
        this.applicationPackages = applicationPackages;
    }

    /**
     * The methods the {@code @Protectable} advisor intercepts, under the identifiers it looks policies up by: a method two classes
     * inherit is one resource, named after the class that declares it.
     */
    @Override
    public List<ManagedResource> scan() {
        Map<String, ManagedResource> resources = new LinkedHashMap<>();
        List<String> basePackages = scannerBasePackages();
        for (String beanName : applicationContext.getBeanDefinitionNames()) {
            // Judged by the type of the definition, before any bean is made: asking for every bean of the application would create the
            // application's lazy and prototype beans just because an administrator refreshed Contexa's list.
            Class<?> declaredType;
            try {
                declaredType = applicationContext.getType(beanName, false);
            } catch (Exception ignored) {
                continue;
            }
            // a definition whose type is not known without making the bean is judged after it is made, as before
            boolean knownType = declaredType != null && !Proxy.isProxyClass(declaredType);
            if (knownType
                    && basePackages.stream().noneMatch(prefix -> matchesPackage(ClassUtils.getUserClass(declaredType).getPackageName(), prefix))) {
                continue;
            }
            Object bean = knownType ? null : beanOf(beanName);
            if (!knownType && bean == null) {
                continue;
            }
            Class<?> targetClass = knownType ? ClassUtils.getUserClass(declaredType) : AopProxyUtils.ultimateTargetClass(bean);
            if (basePackages.stream().noneMatch(prefix -> matchesPackage(targetClass.getPackageName(), prefix))) {
                continue;
            }
            if (AnnotationUtils.findAnnotation(targetClass, Controller.class) != null
                    || AnnotationUtils.findAnnotation(targetClass, RestController.class) != null) {
                continue;
            }

            try {
                for (Method method : bean != null && Proxy.isProxyClass(bean.getClass())
                        ? ProtectableMethods.of(targetClass, AopProxyUtils.proxiedUserInterfaces(bean))
                        : ProtectableMethods.of(targetClass)) {
                    String identifier = ProtectableMethods.identifierOf(method);
                    if (!Modifier.isPublic(method.getModifiers()) || resources.containsKey(identifier)) {
                        continue;
                    }
                    Class<?> declaringClass = method.getDeclaringClass();
                    String parameterTypesJson = "[]";
                    try {
                        List<String> names = Arrays.stream(method.getParameterTypes())
                                .map(Class::getName).toList();
                        if (!names.isEmpty()) {
                            parameterTypesJson = objectMapper.writeValueAsString(names);
                        }
                    } catch (JacksonException ex) {
                        log.error("Failed to convert method parameter types to JSON.", ex);
                    }
                    resources.put(identifier, ManagedResource.builder()
                            .resourceIdentifier(identifier)
                            .resourceType(ManagedResource.ResourceType.METHOD)
                            .friendlyName(ResourceNamesInCode.nameOf(method))
                            .description(ResourceNamesInCode.descriptionOf(method))
                            .serviceOwner(declaringClass.getSimpleName())
                            .parameterTypes(parameterTypesJson)
                            .returnType(method.getReturnType().getName())
                            .sourceCodeLocation(declaringClass.getName().replace('.', '/') + ".java")
                            .status(ManagedResource.Status.NEEDS_DEFINITION)
                            .build());
                }
            } catch (Exception ex) {
                log.warn("Error occurred while scanning methods of bean '{}': {}", beanName, ex.getMessage());
            }
        }
        return new ArrayList<>(resources.values());
    }

    /** A bean whose class only its instance can tell: an interface proxy of a singleton, or a type not known yet. */
    @Nullable
    private Object beanOf(String beanName) {
        try {
            return applicationContext.getBean(beanName);
        } catch (Exception ignored) {
            return null;
        }
    }

    private List<String> scannerBasePackages() {
        List<String> configured = runtimeSettingsService == null
                ? SystemRuntimeSettingsService.normalizePackagePrefixes(null)
                : runtimeSettingsService.getResourceScannerBasePackages();
        return SystemRuntimeSettingsService.withApplicationPackages(configured, applicationPackages);
    }

    private boolean matchesPackage(String packageName, String prefix) {
        String basePackage = prefix.endsWith(".")
                ? prefix.substring(0, prefix.length() - 1) : prefix;
        return packageName.equals(basePackage) || packageName.startsWith(prefix);
    }
}
