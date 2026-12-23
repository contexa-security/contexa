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
package io.contexa.contexaiam.aiam.web;

import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacore.exception.StrategicOperationConflictException;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexacore.std.streaming.StandardStreamingService;
import io.contexa.contexaiam.aiam.interpretation.Installation;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.http.MediaType;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.client.ResourceAccessException;
import reactor.core.publisher.Mono;

import java.net.ConnectException;
import java.util.List;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.asyncDispatch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DisplayName("The API that reads a policy request")
class PolicyInterpretationControllerTest {

    private static final String URL = "/contexa/admin/api/ai/policies/interpret";

    @SuppressWarnings("unchecked")
    private final AICoreOperations<PolicyContext> processor = mock(AICoreOperations.class);
    private final StandardStreamingService streaming = mock(StandardStreamingService.class);
    private final MockMvc mvc = MockMvcBuilders.standaloneSetup(new PolicyInterpretationController(processor, streaming,
            new Installation().service, Installation.messages())).build();

    private ResultActions send(String url, String body) throws Exception {
        ResultActions sent = mvc.perform(post(url).contentType(MediaType.APPLICATION_JSON).content(body).header("Accept-Language", "ko"));
        MvcResult result = sent.andReturn();
        return result.getRequest().isAsyncStarted() ? mvc.perform(asyncDispatch(result)) : sent;
    }

    private static String body(String requirement, String more) {
        return "{\"requirement\":\"" + requirement + "\",\"target\":{\"permissionId\":12}" + more + "}";
    }

    private void theModelAnswers(Mono<PolicyInterpretationResponse> answer) {
        when(streaming.process(any(), eq(processor), eq(PolicyInterpretationResponse.class))).thenReturn(answer);
    }

    private static PolicyInterpretationResponse reading(String who) {
        return new PolicyInterpretationResponse(List.of(new PolicyReading.Clause(List.of(who), List.of(), "조회할 수 있게", "allow")));
    }

    @Test
    @DisplayName("a request the model read comes back as a draft with its preview, in the shape the page was told")
    @SuppressWarnings({"unchecked", "rawtypes"})
    void aRequest() throws Exception {
        theModelAnswers(Mono.just(reading("재무팀")));

        send(URL, body("재무팀만 조회할 수 있게 해줘", ",\"reading\":null,\"answers\":{}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.requirement").value("재무팀만 조회할 수 있게 해줘"))
                .andExpect(jsonPath("$.reading.clauses[0].who[0]").value("재무팀"))
                .andExpect(jsonPath("$.target.type").value("URL"))
                .andExpect(jsonPath("$.target.identifier").value("/app/items"))
                .andExpect(jsonPath("$.target.permissionId").value(12))
                .andExpect(jsonPath("$.rows[0].part").value("EFFECT"))
                .andExpect(jsonPath("$.rows[1].meaning").value("ROLE_FINANCE (재무팀 역할 - 회계 및 재무 데이터 관리)"))
                .andExpect(jsonPath("$.questions").isEmpty())
                .andExpect(jsonPath("$.impossible").isEmpty())
                .andExpect(jsonPath("$.draft.effect").value("ALLOW"))
                .andExpect(jsonPath("$.draft.roles[0].id").value(4))
                .andExpect(jsonPath("$.draft.everyone").value(false))
                .andExpect(jsonPath("$.draft.crudPermissions[0]").value("READ"))
                .andExpect(jsonPath("$.complete").value(true))
                .andExpect(jsonPath("$.preview.expression").value("(hasAuthority('ROLE_FINANCE')) and (hasAuthority('READ'))"))
                .andExpect(jsonPath("$.preview.situational").value(false))
                .andExpect(jsonPath("$.preview.decisions.length()").value(5))
                .andExpect(jsonPath("$.preview.decisions[3].role").value("ROLE_FINANCE"))
                .andExpect(jsonPath("$.preview.decisions[3].whenMet").value(true))
                .andExpect(jsonPath("$.preview.decisions[0].whenMet").value(false))
                .andExpect(jsonPath("$.preview.decisions[0].whenNotMet").value((Object) null))
                .andExpect(jsonPath("$.preview.policy.roleIds[0]").value(4))
                .andExpect(jsonPath("$.preview.policy.permissionIds[0]").value(12))
                .andExpect(jsonPath("$.preview.policy.source").value("AI_GENERATED"))
                .andExpect(jsonPath("$.preview.policy.sourceRequest").value("재무팀만 조회할 수 있게 해줘"));

        ArgumentCaptor<AIRequest> request = ArgumentCaptor.forClass(AIRequest.class);
        verify(streaming).process(request.capture(), eq(processor), eq(PolicyInterpretationResponse.class));
        assertThat(request.getValue().getParameters()).containsEntry("pipelineFailurePolicy", "PROPAGATE_ERROR");
        assertThat(request.getValue().getNaturalLanguageQuery()).isEqualTo("재무팀만 조회할 수 있게 해줘");
    }

    @Test
    @DisplayName("an answer to a question carries the reading along, and no model is asked again")
    void anAnswer() throws Exception {
        String reading = "{\"clauses\":[{\"who\":[\"인프라팀\"],\"limits\":[],\"action\":\"보지 못하게\",\"mode\":\"block\"}]}";

        send(URL, body("인프라팀은 보지 못하게 해줘", ",\"reading\":" + reading))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.questions[0].key").value("heirs"))
                .andExpect(jsonPath("$.questions[0].options[0].value").value("ONLY"))
                .andExpect(jsonPath("$.complete").value(false))
                .andExpect(jsonPath("$.preview").value((Object) null));
        send(URL, body("인프라팀은 보지 못하게 해줘", ",\"reading\":" + reading + ",\"answers\":{\"heirs\":\"ONLY\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.complete").value(true))
                .andExpect(jsonPath("$.preview.decisions[2].whenMet").value(false))
                .andExpect(jsonPath("$.preview.decisions[0].whenMet").value(true));
        verifyNoInteractions(streaming);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', value = {
            "refused|503|AI_MODEL_UNREACHABLE", "timeout|504|AI_MODEL_TIMEOUT", "running|409|AI_GENERATION_RUNNING",
            "fault|500|AI_GENERATION_FAILED", "unread|502|AI_NO_POLICY_GENERATED", "nothing|502|AI_NO_POLICY_GENERATED"})
    @DisplayName("a failure is answered with its status, its code and a reason in the language of the page")
    void failures(String what, int status, String code) throws Exception {
        theModelAnswers(switch (what) {
            case "refused" -> Mono.error(new IllegalStateException("Pipeline failed", new ResourceAccessException("I/O error", new ConnectException("Connection refused"))));
            case "timeout" -> Mono.error(new IllegalStateException("Pipeline failed", new TimeoutException("LLM provider call exceeded timeout")));
            case "running" -> Mono.error(mock(StrategicOperationConflictException.class));
            case "fault" -> Mono.error(new IllegalStateException("secret detail"));
            case "unread" -> Mono.just(new PolicyInterpretationResponse(null));
            default -> Mono.empty();
        });

        send(URL, body("재무팀만 조회할 수 있게 해줘", "")).andExpect(status().is(status)).andExpect(jsonPath("$.code").value(code))
                .andExpect(result -> assertThat(result.getResponse().getContentAsString()).containsPattern("\"detail\":\"[^\"]*[가-힣]")
                        .doesNotContain("secret detail", "aiPolicy."));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource(delimiter = '|', quoteCharacter = '`', value = {
            "{\"requirement\":\" \",\"target\":{\"permissionId\":12}}|400|VALIDATION_ERROR",
            "{\"target\":{\"permissionId\":12}}|400|VALIDATION_ERROR",
            "{\"requirement\":|400|VALIDATION_ERROR",
            "{\"requirement\":\"재무팀만 조회\",\"target\":{\"permissionId\":99}}|400|INVALID_TARGET",
            "{\"requirement\":\"재무팀만 조회\"}|400|INVALID_TARGET"})
    @DisplayName("a request that cannot be made is refused before a model is asked")
    void refusedRequests(String body, int status, String code) throws Exception {
        send(URL, body).andExpect(status().is(status)).andExpect(jsonPath("$.code").value(code)).andExpect(jsonPath("$.detail").isNotEmpty());
        verifyNoInteractions(streaming);
    }

    @ParameterizedTest
    @ValueSource(strings = {URL, URL + "/preview"})
    @DisplayName("a request longer than its limit is refused")
    void tooLong(String url) throws Exception {
        send(url, body("가".repeat(1001), "")).andExpect(status().isBadRequest()).andExpect(jsonPath("$.code").value("VALIDATION_ERROR"))
                .andExpect(jsonPath("$.detail").value("요구문은 1000자까지 적을 수 있습니다."));
    }

    @Test
    @DisplayName("an edited draft is worked out again without a model, from as little as the page has to send")
    void anEditedDraft() throws Exception {
        send(URL + "/preview", body("재무팀만 조회할 수 있게 해줘", ",\"draft\":{\"policyName\":\"항목 조회 - 재무팀\",\"effect\":\"ALLOW\","
                + "\"roles\":[{\"id\":4},{\"id\":2}],\"crudPermissions\":[\"READ\"],\"conditions\":[{\"templateId\":1},{\"label\":\"본사 망\","
                + "\"expression\":\"hasIpAddress('10.0.0.0/8')\"}]}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.draft.roles[1].name").value("ROLE_DEVELOPER"))
                .andExpect(jsonPath("$.draft.conditions[0].expression").value("#isBusinessHours()"))
                .andExpect(jsonPath("$.draft.conditions[1].label").value("본사 망"))
                .andExpect(jsonPath("$.draft.conditions[1].situational").value(true))
                .andExpect(jsonPath("$.preview.situational").value(true))
                .andExpect(jsonPath("$.preview.policy.customConditionSpel").value("hasIpAddress('10.0.0.0/8')"));
        verifyNoInteractions(streaming);
    }

    @Test
    @DisplayName("an edited draft that makes no policy is refused with its reason")
    void aRefusedDraft() throws Exception {
        send(URL + "/preview", body("재무팀만 조회할 수 있게 해줘", ",\"draft\":{\"policyName\":\"x\",\"effect\":\"BLOCK\",\"roles\":[{\"id\":4}]}"))
                .andExpect(status().is(422)).andExpect(jsonPath("$.code").value("POLICY_DRAFT_REFUSED"))
                .andExpect(jsonPath("$.detail").value("허용과 거부 가운데 하나를 고르세요."));
        send(URL + "/preview", body("재무팀만 조회할 수 있게 해줘", "")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_ERROR"));
    }

    @Test
    @DisplayName("only an administrator may ask, as for every other API of the AI policies")
    void onlyAnAdministrator() {
        assertThat(PolicyInterpretationController.class.getAnnotation(PreAuthorize.class).value())
                .isEqualTo(AiApiController.class.getAnnotation(PreAuthorize.class).value());
    }
}
