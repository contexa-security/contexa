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
package io.contexa.contexaiam.security.xacml.pap.controller;

import io.contexa.contexaiam.domain.dto.PolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.modelmapper.ModelMapper;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.spring6.view.ThymeleafViewResolver;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import java.time.LocalDateTime;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The drawn details screen of a policy: what its form sends back is the state of the policy it was opened with. */
class PolicyDetailsScreenTest {

    private static final Pattern STATE = Pattern.compile("<input type=\"hidden\" name=\"updatedAt\" value=\"([^\"]*)\"");
    private static final LocalDateTime CREATED = LocalDateTime.of(2026, 12, 1, 9, 0);

    private final PolicyService policies = mock(PolicyService.class);
    private MockMvc mvc;

    @BeforeEach
    void aConsole() {
        ThymeleafViewResolver views = new ThymeleafViewResolver();
        views.setTemplateEngine(engine());
        views.setCharacterEncoding("UTF-8");
        mvc = MockMvcBuilders.standaloneSetup(new PolicyController(policies, mock(ModelMapper.class), messages()))
                .setViewResolvers(views).build();
    }

    @Test
    @DisplayName("the form carries the time of the last change to the microsecond, and the server reads the same time back")
    void theFormCarriesTheStateItWasOpenedWith() throws Exception {
        LocalDateTime changed = LocalDateTime.of(2026, 12, 23, 10, 0, 0, 654321000);

        assertThat(sentBack(changed)).isEqualTo(changed);
    }

    @Test
    @DisplayName("a policy that was never changed is known by the time it was created")
    void aPolicyNeverChangedIsKnownByItsCreation() throws Exception {
        assertThat(sentBack(null)).isEqualTo(CREATED);
    }

    private LocalDateTime sentBack(LocalDateTime changed) throws Exception {
        when(policies.findPolicy(8L)).thenReturn(Optional.of(Policy.builder().id(8L).name("orders")
                .effect(Policy.Effect.ALLOW).createdAt(CREATED).updatedAt(changed).build()));
        String page = mvc.perform(get("/contexa/admin/policies/8").locale(Locale.ENGLISH)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        Matcher state = STATE.matcher(page);
        assertThat(state.find()).as("the hidden state of the form").isTrue();

        mvc.perform(post("/contexa/admin/policies/8/edit").param("name", "orders").param("updatedAt", state.group(1)));

        ArgumentCaptor<PolicyDto> asked = ArgumentCaptor.forClass(PolicyDto.class);
        verify(policies).updatePolicy(asked.capture());
        return asked.getValue().getUpdatedAt();
    }

    private static ResourceBundleMessageSource messages() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        return messages;
    }

    private static SpringTemplateEngine engine() {
        ClassLoaderTemplateResolver fragments = resolver("test-templates/", 1);
        fragments.setResolvablePatterns(Set.of("contexa/fragments/*"));
        SpringTemplateEngine engine = new SpringTemplateEngine();
        engine.setTemplateResolvers(Set.of(fragments, resolver("templates/", 2)));
        engine.setTemplateEngineMessageSource(messages());
        return engine;
    }

    private static ClassLoaderTemplateResolver resolver(String prefix, int order) {
        ClassLoaderTemplateResolver resolver = new ClassLoaderTemplateResolver();
        resolver.setPrefix(prefix);
        resolver.setSuffix(".html");
        resolver.setTemplateMode(TemplateMode.HTML);
        resolver.setCharacterEncoding("UTF-8");
        resolver.setCheckExistence(true);
        resolver.setOrder(order);
        return resolver;
    }
}
