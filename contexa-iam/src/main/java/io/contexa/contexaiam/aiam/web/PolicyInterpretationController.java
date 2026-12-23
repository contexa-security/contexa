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

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.contexa.contexacore.exception.StrategicOperationConflictException;
import io.contexa.contexacore.std.llm.gate.ModelServerSignals;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexacore.std.pipeline.PipelineFailurePolicy;
import io.contexa.contexacore.std.streaming.StandardStreamingService;
import io.contexa.contexaiam.aiam.interpretation.PolicyDraftRefusedException;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.ConditionItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Draft;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.RoleItem;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretation.Target;
import io.contexa.contexaiam.aiam.interpretation.PolicyInterpretationService;
import io.contexa.contexaiam.aiam.interpretation.PolicyReading;
import io.contexa.contexaiam.aiam.interpretation.PolicyTargetChoice;
import io.contexa.contexaiam.aiam.interpretation.PolicyTargetChoice.InvalidTargetException;
import io.contexa.contexaiam.aiam.protocol.context.PolicyContext;
import io.contexa.contexaiam.aiam.protocol.request.PolicyInterpretationRequest;
import io.contexa.contexaiam.aiam.protocol.response.PolicyInterpretationResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Makes a policy draft out of a request in words. The model only copies the words of the request; what they mean is
 * worked out on the server, and what they leave open is asked back. An answer to a question carries the words along, so
 * no model is asked twice for one request.
 */
@RestController
@RequestMapping("/contexa/admin/api/ai/policies/interpret")
@Slf4j
@RequiredArgsConstructor
@PreAuthorize("hasAuthority('ROLE_ADMIN')")
public class PolicyInterpretationController {

    private static final int REQUIREMENT_MAX = 1000;
    private static final String VALIDATION_ERROR = "VALIDATION_ERROR";
    private static final String INVALID_TARGET = "INVALID_TARGET";
    private static final String DRAFT_REFUSED = "POLICY_DRAFT_REFUSED";
    private static final String ALREADY_RUNNING = "AI_GENERATION_RUNNING";

    private final AICoreOperations<PolicyContext> aiNativeProcessor;
    private final StandardStreamingService streamingService;
    private final PolicyInterpretationService interpretationService;
    private final MessageSource messageSource;

    /**
     * @param reading what the model copied, sent back with the answers; null to have the request read
     * @param answers the answers given so far, by the key of the question
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record InterpretCommand(String requirement, PolicyTargetChoice target, PolicyReading reading, Map<String, String> answers) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record PreviewCommand(String requirement, PolicyTargetChoice target, EditedDraft draft) {
    }

    /** The draft as it was edited on the page. Only its choices are read; the rest comes from the database. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record EditedDraft(String policyName, String description, String effect, List<EditedRole> roles, Boolean everyone,
                              List<String> crudPermissions, List<EditedCondition> conditions) {

        private Draft draft() {
            return new Draft(policyName, description, effect,
                    withoutNulls(roles).stream().map(role -> new RoleItem(role.id(), null, null)).toList(),
                    Boolean.TRUE.equals(everyone), withoutNulls(crudPermissions),
                    withoutNulls(conditions).stream().map(condition -> new ConditionItem(condition.label(), condition.expression(),
                            condition.templateId(), false)).toList());
        }

        private static <T> List<T> withoutNulls(List<T> items) {
            return items == null ? List.of() : items.stream().filter(Objects::nonNull).toList();
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record EditedRole(Long id) {
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record EditedCondition(String label, String expression, Long templateId) {
    }

    @PostMapping
    public Mono<ResponseEntity<Object>> interpret(@RequestBody InterpretCommand command) {
        Locale locale = LocaleContextHolder.getLocale();
        ResponseEntity<Object> refused = refusedRequirement(command.requirement(), locale);
        if (refused != null) {
            return Mono.just(refused);
        }
        String requirement = command.requirement().strip();
        return Mono.defer(() -> {
            // Checked first, so that nobody waits for a model to be told that the resource is gone.
            Target target = interpretationService.target(command.target(), locale);
            Mono<PolicyReading> reading = command.reading() != null ? Mono.just(command.reading())
                    : read(requirement).publishOn(Schedulers.boundedElastic());
            return reading.<ResponseEntity<Object>>map(words -> ResponseEntity.ok(
                    interpretationService.interpret(requirement, target, words, command.answers(), locale)));
        }).switchIfEmpty(Mono.fromSupplier(() -> {
            log.warn("The model answered without a reading of the policy request");
            return failure(HttpStatus.BAD_GATEWAY, AiApiController.NO_POLICY, locale);
        })).onErrorResume(error -> Mono.just(failure(error, locale)));
    }

    /** The words the model copies from the request; empty when its answer has none that can be read. */
    private Mono<PolicyReading> read(String requirement) {
        PolicyInterpretationRequest request = new PolicyInterpretationRequest(new PolicyContext.Builder().build(), requirement);
        request.withParameter("pipelineFailurePolicy", PipelineFailurePolicy.PROPAGATE_ERROR.name());
        return streamingService.process(request, aiNativeProcessor, PolicyInterpretationResponse.class)
                .doOnNext(response -> {
                    if (response.getErrorMessage() != null && !response.getErrorMessage().isBlank()) {
                        throw new IllegalStateException(response.getErrorMessage());
                    }
                })
                .filter(response -> response.getClauses() != null)
                .map(PolicyInterpretationResponse::reading);
    }

    /** Works out again what an edited draft is saved as and whom it lets through. No model is asked. */
    @PostMapping("/preview")
    public ResponseEntity<Object> preview(@RequestBody PreviewCommand command) {
        Locale locale = LocaleContextHolder.getLocale();
        ResponseEntity<Object> refused = refusedRequirement(command.requirement(), locale);
        if (refused != null) {
            return refused;
        }
        if (command.draft() == null) {
            return problem(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, text("policy.interpret.draft.missing", locale));
        }
        try {
            return ResponseEntity.ok(interpretationService.preview(command.requirement().strip(), command.target(),
                    command.draft().draft(), locale));
        } catch (RuntimeException error) {
            return failure(error, locale);
        }
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<Object> unreadable(HttpMessageNotReadableException error) {
        log.warn("The body of a policy request cannot be read: {}", error.getMessage());
        return failure(HttpStatus.BAD_REQUEST, "INVALID_REQUEST", VALIDATION_ERROR, LocaleContextHolder.getLocale());
    }

    private ResponseEntity<Object> refusedRequirement(String requirement, Locale locale) {
        if (requirement == null || requirement.isBlank()) {
            return failure(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, locale);
        }
        return requirement.strip().length() <= REQUIREMENT_MAX ? null
                : problem(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, text("policy.interpret.requirement.long", locale, String.valueOf(REQUIREMENT_MAX)));
    }

    private ResponseEntity<Object> failure(Throwable error, Locale locale) {
        if (error instanceof InvalidTargetException) {
            return problem(HttpStatus.BAD_REQUEST, INVALID_TARGET, error.getMessage());
        }
        if (error instanceof PolicyDraftRefusedException) {
            return problem(HttpStatus.UNPROCESSABLE_ENTITY, DRAFT_REFUSED, error.getMessage());
        }
        if (error instanceof StrategicOperationConflictException) {
            log.warn("Policy interpretation refused: an identical request is already running");
            return failure(HttpStatus.CONFLICT, ALREADY_RUNNING, locale);
        }
        log.error("Policy interpretation failed", error);
        if (ModelServerSignals.isUnreachable(error)) {
            return failure(HttpStatus.SERVICE_UNAVAILABLE, AiApiController.MODEL_UNREACHABLE, locale);
        }
        if (ModelServerSignals.isTimeLimit(error)) {
            return failure(HttpStatus.GATEWAY_TIMEOUT, AiApiController.MODEL_TIMEOUT, locale);
        }
        return failure(HttpStatus.INTERNAL_SERVER_ERROR, AiApiController.GENERATION_FAILED, locale);
    }

    private ResponseEntity<Object> failure(HttpStatus status, String code, Locale locale) {
        return failure(status, code, code, locale);
    }

    private ResponseEntity<Object> failure(HttpStatus status, String message, String code, Locale locale) {
        return problem(status, code, text(PolicyStreamErrors.MESSAGE_PREFIX + message, locale));
    }

    private static ResponseEntity<Object> problem(HttpStatus status, String code, String reason) {
        ProblemDetail problem = ProblemDetail.forStatusAndDetail(status, reason);
        problem.setProperty("code", code);
        return ResponseEntity.status(status).body(problem);
    }

    private String text(String key, Locale locale, Object... arguments) {
        return messageSource.getMessage(key, arguments, locale);
    }
}
