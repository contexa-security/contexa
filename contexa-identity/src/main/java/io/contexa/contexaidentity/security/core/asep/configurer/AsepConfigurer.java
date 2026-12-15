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
package io.contexa.contexaidentity.security.core.asep.configurer;

import io.contexa.contexaidentity.security.core.asep.dsl.BaseAsepAttributes;
import io.contexa.contexaidentity.security.core.asep.filter.ASEPFilter;
import io.contexa.contexaidentity.security.core.asep.handler.SecurityExceptionHandlerInvoker;
import io.contexa.contexaidentity.security.core.asep.handler.SecurityExceptionHandlerMethodRegistry;
import io.contexa.contexaidentity.security.core.asep.handler.argumentresolver.SecurityHandlerMethodArgumentResolver;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.SecurityHandlerMethodReturnValueHandler;
import io.contexa.contexaidentity.security.core.bootstrap.configurer.SecurityConfigurer;
import io.contexa.contexaidentity.security.core.config.AuthenticationFlowConfig;
import io.contexa.contexaidentity.security.core.config.AuthenticationStepConfig;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import io.contexa.contexaidentity.security.core.context.FlowContext;
import io.contexa.contexaidentity.security.core.context.PlatformContext;
import io.contexa.contexaidentity.security.core.dsl.option.FormOptions;
import io.contexa.contexaidentity.security.core.dsl.option.OttOptions;
import io.contexa.contexaidentity.security.core.dsl.option.PasskeyOptions;
import io.contexa.contexaidentity.security.core.dsl.option.RestOptions;
import io.contexa.contexaidentity.security.core.mfa.util.MfaFlowTypeUtils;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.access.ExceptionTranslationFilter;

import java.util.*;

@Slf4j
public final class AsepConfigurer implements SecurityConfigurer {

    private final SecurityExceptionHandlerMethodRegistry methodRegistry;
    private final List<SecurityHandlerMethodArgumentResolver> defaultArgumentResolvers;
    private final List<SecurityHandlerMethodReturnValueHandler> defaultReturnValueHandlers;
    private final List<HttpMessageConverter<?>> messageConverters;
    private final Map<String, Class<? extends BaseAsepAttributes>> dslAttributesMapping;
    private int order;

    public AsepConfigurer(
            SecurityExceptionHandlerMethodRegistry methodRegistry,
            List<SecurityHandlerMethodArgumentResolver> defaultArgumentResolvers,
            List<SecurityHandlerMethodReturnValueHandler> defaultReturnValueHandlers,
            List<HttpMessageConverter<?>> messageConverters,
            Map<String, Class<? extends BaseAsepAttributes>> dslAttributesMapping) {

        this.methodRegistry = Objects.requireNonNull(methodRegistry, "SecurityExceptionHandlerMethodRegistry cannot be null");
        this.defaultArgumentResolvers = defaultArgumentResolvers != null ? List.copyOf(defaultArgumentResolvers) : Collections.emptyList();
        this.defaultReturnValueHandlers = defaultReturnValueHandlers != null ? List.copyOf(defaultReturnValueHandlers) : Collections.emptyList();
        this.messageConverters = Objects.requireNonNull(messageConverters, "HttpMessageConverters cannot be null");
        this.dslAttributesMapping = dslAttributesMapping != null ? Map.copyOf(dslAttributesMapping) : Collections.emptyMap();
        this.order = Ordered.LOWEST_PRECEDENCE - 1000;

        if (this.messageConverters.isEmpty()) {
            log.warn("ASEP: HttpMessageConverter list is empty in AsepConfigurer. Body processing for ASEP responses may not work as expected.");
        }
        if (this.dslAttributesMapping.isEmpty()) {
            log.warn("ASEP: dslAttributesMapping is empty. DSL-specific ASEP settings might not load correctly if HttpSecurity shared objects are used for attributes.");
        }
    }

    public AsepConfigurer order(int order) {
        this.order = order;
        return this;
    }

    @Override
    public void init(PlatformContext platformContext, PlatformConfig platformConfig) {

        if (this.methodRegistry == null || !this.methodRegistry.hasAnyMappings()) {
            log.debug("ASEP Init: SecurityExceptionHandlerMethodRegistry is null or has no mappings. " +
                    "@SecurityExceptionHandler methods may not be discovered or effective. Ensure @SecurityControllerAdvice beans with @SecurityExceptionHandler methods are correctly configured.");
        }
        if (this.messageConverters.isEmpty()) {
            log.warn("ASEP Init: No HttpMessageConverters available. Response body generation for ASEP might fail. " +
                    "Ensure HttpMessageConverters are correctly configured in the Spring context (e.g., via HttpMessageConvertersAutoConfiguration).");
        }
    }

    @Override
    public void configure(FlowContext flowCtx) throws Exception {
        Objects.requireNonNull(flowCtx, "FlowContext cannot be null");
        HttpSecurity http = Objects.requireNonNull(flowCtx.http(), "HttpSecurity from FlowContext cannot be null");
        AuthenticationFlowConfig flowConfig = Objects.requireNonNull(flowCtx.flow(), "AuthenticationFlowConfig from FlowContext cannot be null");
        String flowTypeName = Objects.requireNonNull(flowConfig.getTypeName(), "Flow typeName cannot be null").toLowerCase(Locale.ROOT);

        List<SecurityHandlerMethodArgumentResolver> collectedCustomArgumentResolvers = new ArrayList<>();
        List<SecurityHandlerMethodReturnValueHandler> collectedCustomReturnValueHandlers = new ArrayList<>();

        BaseAsepAttributes flowSpecificAsepAttributes = null;

        if (MfaFlowTypeUtils.isMfaFlow(flowTypeName)) {
            flowSpecificAsepAttributes = flowConfig.getMfaAsepAttributes();
        } else if (!flowConfig.getStepConfigs().isEmpty()) {
            AuthenticationStepConfig mainStep = flowConfig.getStepConfigs().get(0);
            Object optionsObject = mainStep.getOptions().get(AuthenticationStepConfig.OPTIONS_KEY);

            if (optionsObject instanceof FormOptions fo) flowSpecificAsepAttributes = fo.getAsepAttributes();
            else if (optionsObject instanceof RestOptions ro) flowSpecificAsepAttributes = ro.getAsepAttributes();
            else if (optionsObject instanceof OttOptions oo) flowSpecificAsepAttributes = oo.getAsepAttributes();
            else if (optionsObject instanceof PasskeyOptions po) flowSpecificAsepAttributes = po.getAsepAttributes();
        }

        if (flowSpecificAsepAttributes != null) {
            collectedCustomArgumentResolvers.addAll(flowSpecificAsepAttributes.getCustomArgumentResolvers());
            collectedCustomReturnValueHandlers.addAll(flowSpecificAsepAttributes.getCustomReturnValueHandlers());
        }

        List<SecurityHandlerMethodArgumentResolver> finalArgumentResolvers = new ArrayList<>(this.defaultArgumentResolvers);
        collectedCustomArgumentResolvers.forEach(customRes -> {
            finalArgumentResolvers.removeIf(defaultRes -> defaultRes.getClass().equals(customRes.getClass()));
            finalArgumentResolvers.add(customRes);
        });
        AnnotationAwareOrderComparator.sort(finalArgumentResolvers);

        List<SecurityHandlerMethodReturnValueHandler> finalReturnValueHandlers = new ArrayList<>(this.defaultReturnValueHandlers);
        collectedCustomReturnValueHandlers.forEach(customHandler -> {
            finalReturnValueHandlers.removeIf(defaultHandler -> defaultHandler.getClass().equals(customHandler.getClass()));
            finalReturnValueHandlers.add(customHandler);
        });
        AnnotationAwareOrderComparator.sort(finalReturnValueHandlers);

        boolean hasCustomAsep = !collectedCustomArgumentResolvers.isEmpty() || !collectedCustomReturnValueHandlers.isEmpty();
        boolean hasMappings = this.methodRegistry.hasAnyMappings();
        if (!hasCustomAsep && !hasMappings) {
            return;
        }

        SecurityExceptionHandlerInvoker handlerInvoker = new SecurityExceptionHandlerInvoker(finalArgumentResolvers, finalReturnValueHandlers);
        ASEPFilter asepFilter = new ASEPFilter(this.methodRegistry, handlerInvoker, this.messageConverters);
        http.addFilterAfter(asepFilter, ExceptionTranslationFilter.class);

    }

    @Override
    public int getOrder() {
        return this.order;
    }
}
