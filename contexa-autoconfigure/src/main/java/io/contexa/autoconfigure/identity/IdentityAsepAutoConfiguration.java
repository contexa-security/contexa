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
package io.contexa.autoconfigure.identity;

import io.contexa.contexaidentity.security.core.asep.configurer.AsepConfigurer;
import io.contexa.contexaidentity.security.core.asep.dsl.*;
import io.contexa.contexaidentity.security.core.asep.handler.SecurityExceptionHandlerMethodRegistry;
import io.contexa.contexaidentity.security.core.asep.handler.argumentresolver.*;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.RedirectReturnValueHandler;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.ResponseEntityReturnValueHandler;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.SecurityHandlerMethodReturnValueHandler;
import io.contexa.contexaidentity.security.core.asep.handler.returnvaluehandler.SecurityResponseBodyReturnValueHandler;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigureAfter;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import io.contexa.contexaidentity.security.core.config.PlatformConfig;
import org.springframework.boot.http.converter.autoconfigure.ServerHttpMessageConvertersCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.AnnotationAwareOrderComparator;
import org.springframework.core.convert.ConversionService;
import org.springframework.format.support.FormattingConversionService;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.HttpMessageConverters;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;

import java.util.*;

@AutoConfiguration
@AutoConfigureAfter(IdentitySecurityCoreAutoConfiguration.class)
@ConditionalOnBean(PlatformConfig.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({ HttpSecurity.class })
@Slf4j
public class IdentityAsepAutoConfiguration {

    private final List<HttpMessageConverter<?>> messageConverters;
    private final ConversionService conversionService;

    public IdentityAsepAutoConfiguration(ObjectProvider<ServerHttpMessageConvertersCustomizer> serverConvertersCustomizers,
            ObjectProvider<ConversionService> conversionServiceProvider) {
        this.messageConverters = serverMessageConverters(serverConvertersCustomizers);
        this.conversionService = conversionServiceProvider.getIfAvailable(FormattingConversionService::new);
    }

    /**
     * The message converters of the application's Spring MVC: Spring Boot gives them to MVC through its server converter
     * customizers, applied in their order to the builder MVC starts from. Without any customizer, the defaults of that
     * builder, as MVC has them without Spring Boot.
     */
    static List<HttpMessageConverter<?>> serverMessageConverters(
            ObjectProvider<ServerHttpMessageConvertersCustomizer> serverConvertersCustomizers) {
        HttpMessageConverters.ServerBuilder builder = HttpMessageConverters.forServer();
        List<ServerHttpMessageConvertersCustomizer> customizers = serverConvertersCustomizers.orderedStream().toList();
        if (customizers.isEmpty()) {
            builder.registerDefaults();
        } else {
            customizers.forEach(customizer -> customizer.customize(builder));
        }
        List<HttpMessageConverter<?>> converters = new ArrayList<>();
        builder.build().forEach(converters::add);
        return Collections.unmodifiableList(converters);
    }

    @Bean(name = "contexaSecurityExceptionHandlerMethodRegistry")
    @ConditionalOnMissingBean
    public SecurityExceptionHandlerMethodRegistry securityExceptionHandlerMethodRegistry() {
        return new SecurityExceptionHandlerMethodRegistry();
    }

    @Bean(name = "contexaAsepDefaultArgumentResolvers")
    @ConditionalOnMissingBean(name = "contexaAsepDefaultArgumentResolvers")
    public List<SecurityHandlerMethodArgumentResolver> asepDefaultArgumentResolvers() {
        List<SecurityHandlerMethodArgumentResolver> resolvers = new ArrayList<>();
        resolvers.add(new CaughtExceptionArgumentResolver());
        resolvers.add(new AuthenticationObjectArgumentResolver());
        resolvers.add(new HttpServletRequestArgumentResolver());
        resolvers.add(new HttpServletResponseArgumentResolver());
        resolvers.add(new SecurityPrincipalArgumentResolver());
        resolvers.add(new SecurityRequestHeaderArgumentResolver(this.conversionService));
        resolvers.add(new SecurityCookieValueArgumentResolver(this.conversionService));
        resolvers.add(new SecurityRequestAttributeArgumentResolver());
        resolvers.add(new SecuritySessionAttributeArgumentResolver());

        if (!this.messageConverters.isEmpty()) {
            resolvers.add(new SecurityRequestBodyArgumentResolver(this.messageConverters));
        } else {
            log.warn(
                    "ASEP: HttpMessageConverters bean not available or empty. SecurityRequestBodyArgumentResolver will not be fully functional.");
            resolvers.add(new SecurityRequestBodyArgumentResolver(Collections.emptyList()));
        }
        AnnotationAwareOrderComparator.sort(resolvers);
        return Collections.unmodifiableList(resolvers);
    }

    @Bean(name = "contexaAsepDefaultReturnValueHandlers")
    @ConditionalOnMissingBean(name = "contexaAsepDefaultReturnValueHandlers")
    public List<SecurityHandlerMethodReturnValueHandler> asepDefaultReturnValueHandlers() {
        List<SecurityHandlerMethodReturnValueHandler> handlers = new ArrayList<>();
        if (!this.messageConverters.isEmpty()) {
            handlers.add(new ResponseEntityReturnValueHandler(this.messageConverters));
            handlers.add(new SecurityResponseBodyReturnValueHandler(this.messageConverters));
        } else {
            log.warn(
                    "ASEP: HttpMessageConverters bean not available or empty. ResponseEntityReturnValueHandler and SecurityResponseBodyReturnValueHandler will not be fully functional.");
            handlers.add(new ResponseEntityReturnValueHandler(Collections.emptyList()));
            handlers.add(new SecurityResponseBodyReturnValueHandler(Collections.emptyList()));
        }
        handlers.add(new RedirectReturnValueHandler());
        AnnotationAwareOrderComparator.sort(handlers);
        return Collections.unmodifiableList(handlers);
    }

    @Bean(name = "contexaAsepDslAttributesMapping")
    @ConditionalOnMissingBean(name = "contexaAsepDslAttributesMapping")
    public Map<String, Class<? extends BaseAsepAttributes>> asepDslAttributesMapping() {
        Map<String, Class<? extends BaseAsepAttributes>> mapping = new HashMap<>();

        mapping.put("form", FormAsepAttributes.class);
        mapping.put("rest", RestAsepAttributes.class);
        mapping.put("ott", OttAsepAttributes.class);
        mapping.put("passkey", PasskeyAsepAttributes.class);
        mapping.put("mfa", MfaAsepAttributes.class);

        return Collections.unmodifiableMap(mapping);
    }

    @Bean(name = "contexaAsepConfigurer")
    @ConditionalOnMissingBean
    public AsepConfigurer asepConfigurer(
            SecurityExceptionHandlerMethodRegistry methodRegistry,
            @Qualifier("contexaAsepDefaultArgumentResolvers") List<SecurityHandlerMethodArgumentResolver> defaultArgumentResolvers,
            @Qualifier("contexaAsepDefaultReturnValueHandlers") List<SecurityHandlerMethodReturnValueHandler> defaultReturnValueHandlers,
            @Qualifier("contexaAsepDslAttributesMapping") Map<String, Class<? extends BaseAsepAttributes>> dslAttributesMapping) {
        AsepConfigurer configurer = new AsepConfigurer(
                methodRegistry,
                defaultArgumentResolvers,
                defaultReturnValueHandlers,
                this.messageConverters,
                dslAttributesMapping);
        return configurer;
    }
}
