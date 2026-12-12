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
package io.contexa.autoconfigure.core.scope;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.aop.framework.AopProxyUtils;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.ResolvableType;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.AbstractJacksonHttpMessageConverter;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.HttpMessageConverters;
import org.springframework.http.converter.json.JacksonJsonHttpMessageConverter;
import org.springframework.http.converter.json.ProblemDetailJacksonMixin;
import org.springframework.lang.Nullable;
import org.springframework.util.ClassUtils;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import tools.jackson.databind.MapperFeature;
import tools.jackson.databind.SerializationFeature;
import tools.jackson.databind.json.JsonMapper;

import java.util.List;

/**
 * Isolates Contexa's own Spring MVC JSON endpoints from host-application {@link JsonMapper} customizations
 * (for example a global {@code SNAKE_CASE} naming strategy, custom date format, or strict unknown-property settings),
 * while leaving every host controller, host {@code @ControllerAdvice}, and host response converter completely untouched.
 */
@AutoConfiguration(afterName = "org.springframework.boot.webmvc.autoconfigure.WebMvcAutoConfiguration")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({WebMvcConfigurer.class, JacksonJsonHttpMessageConverter.class, JsonMapper.class})
public class ContexaScopedMvcJsonAutoConfiguration {

    private static final String CONTEXA_PACKAGE_PREFIX = "io.contexa.";
    private static final String CAPABILITY_PACKAGE_PREFIX = "io.contexa.autoconfigure.capability.";

    @Bean(name = "contexaScopedMvcJsonConfigurer")
    WebMvcConfigurer contexaScopedMvcJsonConfigurer() {
        ContexaScopedJacksonJsonHttpMessageConverter converter = new ContexaScopedJacksonJsonHttpMessageConverter();
        return new WebMvcConfigurer() {
            @Override
            public void configureMessageConverters(HttpMessageConverters.ServerBuilder builder) {
                builder.configureMessageConvertersList(converters -> insertBeforeFirstJsonConverter(converters, converter));
            }
        };
    }

    static void insertBeforeFirstJsonConverter(
            List<HttpMessageConverter<?>> converters,
            HttpMessageConverter<?> contexaConverter) {
        if (converters.stream().anyMatch(c -> c instanceof ContexaScopedJacksonJsonHttpMessageConverter)) {
            return;
        }
        int insertIndex = converters.size();
        for (int i = 0; i < converters.size(); i++) {
            if (converters.get(i) instanceof AbstractJacksonHttpMessageConverter<?>) {
                insertIndex = i;
                break;
            }
        }
        converters.add(insertIndex, contexaConverter);
    }

    static JsonMapper contexaMvcJsonMapper() {
        return JsonMapper.builder()
                .addMixIn(ProblemDetail.class, ProblemDetailJacksonMixin.class)
                .disable(SerializationFeature.FAIL_ON_EMPTY_BEANS)
                .enable(MapperFeature.DETECT_PARAMETER_NAMES)
                .build();
    }

    /**
     * Scoped JSON HTTP converter that activates strictly for Contexa's own MVC controllers ({@code io.contexa.*})
     * and Contexa capability diagnostics responses, deferring every host request and raw {@link CharSequence} /
     * {@code byte[]} payload to Spring MVC's existing converters.
     */
    static final class ContexaScopedJacksonJsonHttpMessageConverter extends JacksonJsonHttpMessageConverter {

        ContexaScopedJacksonJsonHttpMessageConverter() {
            super(contexaMvcJsonMapper());
        }

        @Override
        public boolean canRead(ResolvableType type, @Nullable MediaType mediaType) {
            if (!isContexaHandlerRequest() || isRawStringOrBytes(type.resolve())) {
                return false;
            }
            return super.canRead(type, mediaType);
        }

        @Override
        public boolean canWrite(
                @Nullable ResolvableType targetType,
                Class<?> valueClass,
                @Nullable MediaType mediaType) {
            if (isRawStringOrBytes(valueClass)) {
                return false;
            }
            if (!isContexaHandlerRequest() && !isContexaCapabilityValue(valueClass)) {
                return false;
            }
            return super.canWrite(targetType, valueClass, mediaType);
        }

        private static boolean isContexaHandlerRequest() {
            RequestAttributes attributes = RequestContextHolder.getRequestAttributes();
            if (!(attributes instanceof ServletRequestAttributes servletAttributes)) {
                return false;
            }
            HttpServletRequest request = servletAttributes.getRequest();
            Object handler = request.getAttribute(HandlerMapping.BEST_MATCHING_HANDLER_ATTRIBUTE);
            if (handler instanceof HandlerMethod handlerMethod) {
                Object bean = handlerMethod.getBean();
                Class<?> targetType = (bean != null && !(bean instanceof String))
                        ? AopProxyUtils.ultimateTargetClass(bean)
                        : ClassUtils.getUserClass(handlerMethod.getBeanType());
                return targetType.getName().startsWith(CONTEXA_PACKAGE_PREFIX);
            }
            return false;
        }

        private static boolean isContexaCapabilityValue(@Nullable Class<?> valueClass) {
            return valueClass != null && valueClass.getName().startsWith(CAPABILITY_PACKAGE_PREFIX);
        }

        private static boolean isRawStringOrBytes(@Nullable Class<?> rawClass) {
            return rawClass != null
                    && (CharSequence.class.isAssignableFrom(rawClass) || byte[].class.equals(rawClass));
        }
    }
}
