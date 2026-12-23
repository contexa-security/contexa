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

import io.contexa.contexaiam.domain.dto.BusinessPolicyDto;
import io.contexa.contexaiam.domain.entity.policy.Policy;
import io.contexa.contexaiam.security.xacml.pap.service.BusinessPolicyService;
import io.contexa.contexaiam.testsupport.I18nTestSupport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.ArgumentCaptor;
import org.modelmapper.ModelMapper;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/** A policy whose body cannot be read was refused without a reason: the page could only say that saving failed. */
class PolicyApiControllerTest {

    private static final String URL = "/contexa/admin/api/policies/build-from-business-rule";

    private final BusinessPolicyService policies = mock(BusinessPolicyService.class);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(
            new PolicyApiController(policies, new ModelMapper(), I18nTestSupport.englishMessageSource())).build();

    @ParameterizedTest
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
            "{\"policyName\":\"Items\",\"effect\":\"BLOCK\"}|The effect has to be ALLOW or DENY.",
            "{\"policyName\":\"Items\",\"roleIds\":[1,\"finance\"]}|The value of roleIds cannot be read. Check it and save again.",
            "{\"policyName\":|The policy that was sent cannot be read. Reload the page and try again."})
    @DisplayName("a body that cannot be read is refused with what to correct")
    void aBodyThatCannotBeRead(String body, String reason) throws Exception {
        mvc.perform(post(URL).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value(reason));
        verifyNoInteractions(policies);
    }

    @Test
    @DisplayName("the request in words reaches the service that saves the policy")
    void theRequestInWords() throws Exception {
        when(policies.createPolicyFromBusinessRule(any())).thenReturn(Policy.builder().id(3L).name("Items").effect(Policy.Effect.DENY).build());

        mvc.perform(post(URL).contentType(MediaType.APPLICATION_JSON).content(
                        "{\"policyName\":\"Items\",\"effect\":\"DENY\",\"sourceRequest\":\"Nobody may delete this\"}"))
                .andExpect(status().isOk()).andExpect(jsonPath("$.id").value(3));

        ArgumentCaptor<BusinessPolicyDto> saved = ArgumentCaptor.forClass(BusinessPolicyDto.class);
        verify(policies).createPolicyFromBusinessRule(saved.capture());
        assertThat(saved.getValue().getSourceRequest()).isEqualTo("Nobody may delete this");
    }
}
