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
package io.contexa.contexaiam.admin.web.center;

import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyMissingResource;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceName;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceRefreshResponse;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterAnalysisService;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterCommandService;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterPageService;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterQueryService;
import io.contexa.contexaiam.admin.web.center.service.PolicyCenterResourceNamingService;
import io.contexa.contexaiam.resource.service.ResourceRegistryService;
import io.contexa.contexaiam.security.xacml.pap.service.PolicyService;
import io.contexa.contexaiam.security.xacml.pdp.combining.CombiningAlgorithm;
import io.contexa.contexaiam.security.xacml.pdp.combining.PolicyCombiningProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.data.web.PageableHandlerMethodArgumentResolver;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.spring6.view.ThymeleafViewResolver;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;

import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.flash;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** The resource list as it is drawn, and what loading the resources and naming them answer the page's script. */
class PolicyCenterResourcesScreenTest {

    private final ResourceRegistryService resources = mock(ResourceRegistryService.class);
    private final PolicyCenterCommandService commands = mock(PolicyCenterCommandService.class);
    private final PolicyCenterResourceNamingService naming = mock(PolicyCenterResourceNamingService.class);
    private MockMvc mvc;

    @BeforeEach
    void aConsole() {
        PolicyService policies = mock(PolicyService.class);
        PolicyCombiningProperties combining = mock(PolicyCombiningProperties.class);
        when(combining.getCombiningAlgorithm()).thenReturn(CombiningAlgorithm.FIRST_APPLICABLE);
        when(resources.getAllServiceOwners()).thenReturn(Set.of());
        when(resources.findResources(any(), any())).thenReturn(Page.empty());
        when(policies.searchPolicies(any(), any(), any(), any(Pageable.class))).thenReturn(Page.empty());
        ThymeleafViewResolver views = new ThymeleafViewResolver();
        views.setTemplateEngine(engine());
        views.setCharacterEncoding("UTF-8");
        mvc = MockMvcBuilders.standaloneSetup(
                        new PolicyCenterController(messages(), new PolicyCenterPageService(resources, policies, combining),
                                mock(PolicyCenterQueryService.class), commands, mock(PolicyCenterAnalysisService.class)),
                        new PolicyCenterResourceController(naming))
                .setViewResolvers(views).setCustomArgumentResolvers(new PageableHandlerMethodArgumentResolver()).build();
    }

    @Test
    @DisplayName("a resource the code no longer has is marked, and its policy is told to guard nothing")
    void aResourceTheCodeNoLongerHasIsMarked() throws Exception {
        ManagedResource there = resource(1L, ManagedResource.ResourceType.METHOD, "com.example.Orders.there()",
                ManagedResource.Status.POLICY_CONNECTED);
        ManagedResource gone = resource(2L, ManagedResource.ResourceType.METHOD, "com.example.Orders.gone()",
                ManagedResource.Status.POLICY_CONNECTED);
        ManagedResource goneAddress = resource(3L, ManagedResource.ResourceType.URL, "/api/gone", ManagedResource.Status.POLICY_CONNECTED);
        ManagedResource undefined = resource(4L, ManagedResource.ResourceType.URL, "/api/undefined",
                ManagedResource.Status.NEEDS_DEFINITION);
        when(resources.findResources(any(), any())).thenReturn(new PageImpl<>(List.of(there, gone, goneAddress, undefined)));
        when(resources.notInCode(anyList())).thenReturn(List.of(gone, goneAddress, undefined));

        String korean = page(Locale.KOREAN);

        assertThat(row(korean, 1L)).doesNotContain("코드에 없음");
        assertThat(row(korean, 2L)).contains("코드에 없음",
                "이 정책은 이제 아무것도 지키지 않습니다. 새 이름의 리소스에 정책을 다시 연결하세요");
        assertThat(row(korean, 3L)).contains("코드에 없음", "마지막 불러오기에서 이 주소를 처리하는 코드를 찾지 못했습니다")
                .doesNotContain("아무것도 지키지 않습니다");
        assertThat(row(korean, 4L)).contains("코드에 없음").doesNotContain("다시 연결하세요");
        assertThat(row(page(Locale.ENGLISH), 2L)).contains("Not in code", "Its policy guards nothing any more.");
    }

    @Test
    @DisplayName("the window of the load shows no made-up progress and says nothing of AI, and names have a window of their own")
    void theLoadShowsNoMadeUpProgress() throws Exception {
        String korean = page(Locale.KOREAN);

        assertThat(korean).contains("코드에서 리소스를 찾고 있습니다", "id=\"resource-names-modal\"", "id=\"missing-resources-modal\"",
                        "AI 이름 제안")
                .doesNotContain("loading-progress", "정책 설명을 분석");
        assertThat(page(Locale.ENGLISH)).contains("Looking for the resources in the code", "Suggest Names with AI");
    }

    @Test
    @DisplayName("the script gets what the load found, a form the redirect with its message as before")
    void theScriptGetsWhatTheLoadFound() throws Exception {
        when(commands.refreshResources()).thenReturn(new PolicyResourceRefreshResponse(true, "found", 3L, 1,
                List.of(new PolicyMissingResource(2L, "METHOD", "com.example.Orders.gone()", "Gone", true))));

        mvc.perform(post("/contexa/admin/policy-center/refresh-resources").header("X-Requested-With", "XMLHttpRequest"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.success").value(true)).andExpect(jsonPath("$.message").value("found"))
                .andExpect(jsonPath("$.added").value(3)).andExpect(jsonPath("$.missing").value(1))
                .andExpect(jsonPath("$.missingResources[0].resourceIdentifier").value("com.example.Orders.gone()"))
                .andExpect(jsonPath("$.missingResources[0].policyConnected").value(true));
        mvc.perform(post("/contexa/admin/policy-center/refresh-resources").locale(Locale.KOREAN))
                .andExpect(redirectedUrl("/contexa/admin/policy-center?tab=resources"))
                .andExpect(flash().attributeExists("message"));
    }

    @Test
    @DisplayName("the script gets the reason of a load that failed, with an error status")
    void theScriptGetsTheReasonOfAFailure() throws Exception {
        when(commands.refreshResources()).thenThrow(new IllegalStateException("The list is being written"));

        mvc.perform(post("/contexa/admin/policy-center/refresh-resources").header("X-Requested-With", "XMLHttpRequest")
                        .locale(Locale.ENGLISH))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.success").value(false))
                .andExpect(jsonPath("$.message").value("Refresh failed: The list is being written"))
                .andExpect(jsonPath("$.added").doesNotExist());
    }

    @Test
    @DisplayName("names are suggested for a list of ids and stored as sent")
    void namesAreSuggestedAndStored() throws Exception {
        when(naming.suggest(List.of(1L, 2L))).thenReturn(List.of(new PolicyResourceName(1L, "Orders", "All orders", null),
                PolicyResourceName.failed(2L, "busy")));
        when(naming.apply(List.of(new PolicyResourceName(1L, "Orders", "All orders", null))))
                .thenReturn(List.of(new PolicyResourceName(1L, "Orders", "All orders", null)));

        mvc.perform(post("/contexa/admin/policy-center/api/resources/name-suggestions").contentType(MediaType.APPLICATION_JSON)
                        .content("[1,2]"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].friendlyName").value("Orders")).andExpect(jsonPath("$[0].failureReason").doesNotExist())
                .andExpect(jsonPath("$[1].resourceId").value(2)).andExpect(jsonPath("$[1].failureReason").value("busy"));
        mvc.perform(post("/contexa/admin/policy-center/api/resources/names").contentType(MediaType.APPLICATION_JSON)
                        .content("[{\"resourceId\":1,\"friendlyName\":\"Orders\",\"description\":\"All orders\"}]"))
                .andExpect(status().isOk()).andExpect(jsonPath("$[0].friendlyName").value("Orders"));
    }

    private static String row(String page, long id) {
        int start = page.indexOf("data-res-id=\"" + id + "\"");
        assertThat(start).as("the row of resource " + id).isPositive();
        return page.substring(start, page.indexOf("</tr>", start));
    }

    private String page(Locale locale) throws Exception {
        return mvc.perform(get("/contexa/admin/policy-center?tab=resources").locale(locale)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private static ManagedResource resource(Long id, ManagedResource.ResourceType type, String identifier,
                                            ManagedResource.Status status) {
        return ManagedResource.builder().id(id).resourceType(type).resourceIdentifier(identifier).friendlyName("Name " + id)
                .status(status).build();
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
