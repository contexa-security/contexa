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
package io.contexa.contexaiam.admin.web.center.service;

import io.contexa.contexacommon.domain.DiagnosisType;
import io.contexa.contexacommon.domain.TemplateType;
import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacommon.enums.AuditEventCategory;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.exception.StrategicOperationConflictException;
import io.contexa.contexacore.std.llm.gate.ModelCallTimer;
import io.contexa.contexacore.std.llm.gate.ModelServerBusyException;
import io.contexa.contexacore.std.llm.gate.ModelServerSignals;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexacore.std.pipeline.PipelineFailurePolicy;
import io.contexa.contexaiam.admin.web.auth.service.AdminChangeAudit;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceName;
import io.contexa.contexaiam.aiam.protocol.context.ResourceNamingContext;
import io.contexa.contexaiam.aiam.protocol.request.ResourceNameSuggestion;
import io.contexa.contexaiam.aiam.protocol.request.ResourceNamingSuggestionRequest;
import io.contexa.contexaiam.aiam.protocol.response.ResourceNamingSuggestionResponse;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.MessageSource;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Names for the resources an administrator chose, suggested by the model and stored only as the administrator leaves them.
 * <p>
 * The model server also answers the security decisions, so a suggestion stands behind them: one request at a time on this
 * server, in line behind every decision that waits, and without a slot within a few seconds it ends and says so.
 */
@RequiredArgsConstructor
@Slf4j
public class PolicyCenterResourceNamingService {

    /**
     * Resources the model names in one request. The answer repeats every identifier with its name and description, about 30 to
     * 65 tokens a resource, so five answer well within the provider call limit and the screen fills as they come.
     */
    public static final int MAX_RESOURCES = 5;

    /** How long a suggestion waits for another one on this server, and then for a slot of the model server. */
    private static final long WAIT_MS = 5_000L;
    private static final long CALL_LIMIT_MS = 120_000L;
    private static final int NAME_MAX = 255;
    private static final int DESCRIPTION_MAX = 1024;

    /**
     * The request parameter that turns a local Ollama model's thinking off for the naming call: the answer is the JSON of the
     * names alone, and a thinking model would spend its time on thoughts nobody reads. Other providers do not read it.
     */
    static final String DISABLE_OLLAMA_THINKING = "disableOllamaThinking";

    private final ManagedResourceRepository managedResourceRepository;
    private final AICoreOperations<ResourceNamingContext> aiNativeProcessor;
    private final MessageSource messageSource;
    private final Semaphore oneAtATime = new Semaphore(1, true);

    /** A name stored is audited; without the facade nothing is recorded. */
    private AdminChangeAudit audit = AdminChangeAudit.NONE;

    public void setCentralAuditFacade(CentralAuditFacade centralAuditFacade) {
        this.audit = AdminChangeAudit.of(centralAuditFacade);
    }

    /**
     * A name and a description for each resource in the language of the screen, or the reason there is none. Nothing is stored.
     *
     * @throws IllegalArgumentException for more than {@link #MAX_RESOURCES} resources
     */
    public List<PolicyResourceName> suggest(List<Long> resourceIds) {
        List<Long> ids = resourceIds == null ? List.of() : resourceIds.stream().filter(Objects::nonNull).distinct().toList();
        if (ids.size() > MAX_RESOURCES) {
            throw new IllegalArgumentException(msg("msg.resource.naming.too.many", MAX_RESOURCES));
        }
        Map<Long, ManagedResource> resources = resourcesOf(ids);
        Map<String, ResourceNameSuggestion> suggestions = Map.of();
        String failure = msg("msg.resource.naming.no.answer");
        if (!resources.isEmpty()) {
            try {
                suggestions = askTheModel(List.copyOf(resources.values()));
            } catch (Exception e) {
                failure = reasonOf(e);
            }
        }
        List<PolicyResourceName> answer = new ArrayList<>();
        for (Long id : ids) {
            ManagedResource resource = resources.get(id);
            ResourceNameSuggestion suggestion = resource != null ? suggestions.get(resource.getResourceIdentifier()) : null;
            answer.add(resource == null ? PolicyResourceName.failed(id, msg("msg.resource.not.found.id", String.valueOf(id)))
                    : suggestion == null || !hasText(suggestion.friendlyName()) ? PolicyResourceName.failed(id, failure)
                    : new PolicyResourceName(id, cut(suggestion.friendlyName(), NAME_MAX),
                            cut(suggestion.description(), DESCRIPTION_MAX), null));
        }
        return answer;
    }

    /** Stores the names as given; one that cannot be stored is answered with its reason and takes no other with it. */
    @Transactional(transactionManager = "contexaTransactionManager")
    public List<PolicyResourceName> apply(List<PolicyResourceName> names) {
        List<PolicyResourceName> given = names == null ? List.of()
                : names.stream().filter(name -> name != null && name.resourceId() != null).toList();
        Map<Long, ManagedResource> resources = resourcesOf(given.stream().map(PolicyResourceName::resourceId).distinct().toList());
        List<PolicyResourceName> answer = new ArrayList<>();
        for (PolicyResourceName name : given) {
            ManagedResource resource = resources.get(name.resourceId());
            if (resource == null) {
                answer.add(PolicyResourceName.failed(name.resourceId(),
                        msg("msg.resource.not.found.id", String.valueOf(name.resourceId()))));
            } else if (!hasText(name.friendlyName()) || name.friendlyName().trim().length() > NAME_MAX
                    || name.description() != null && name.description().trim().length() > DESCRIPTION_MAX) {
                answer.add(PolicyResourceName.failed(name.resourceId(), msg("msg.resource.naming.invalid", NAME_MAX, DESCRIPTION_MAX)));
            } else {
                answer.add(store(resource, name.friendlyName().trim(), hasText(name.description()) ? name.description().trim() : null));
            }
        }
        return answer;
    }

    private PolicyResourceName store(ManagedResource resource, String friendlyName, String description) {
        Map<String, Object> details = new LinkedHashMap<>();
        details.put("resourceId", resource.getId());
        details.put("friendlyNameBefore", resource.getFriendlyName());
        details.put("friendlyName", friendlyName);
        resource.setFriendlyName(friendlyName);
        resource.setDescription(description);
        // The permission made for the resource carries its name, as when the resource is defined
        Permission permission = resource.getPermission();
        if (permission != null && permission.isAutoCreated()) {
            permission.setFriendlyName(friendlyName);
            permission.setDescription(description);
        }
        managedResourceRepository.save(resource);
        audit.record(AuditEventCategory.RESOURCE_MANAGEMENT_CHANGED, "RESOURCE_RENAMED", resource.getResourceIdentifier(), details);
        return new PolicyResourceName(resource.getId(), friendlyName, description, null);
    }

    private Map<Long, ManagedResource> resourcesOf(List<Long> ids) {
        return ids.isEmpty() ? Map.of() : managedResourceRepository.findAllById(ids).stream()
                .collect(Collectors.toMap(ManagedResource::getId, Function.identity(), (first, same) -> first, LinkedHashMap::new));
    }

    /** The suggestions by identifier; one for a resource that was not asked for is simply never read. */
    private Map<String, ResourceNameSuggestion> askTheModel(List<ManagedResource> resources) throws Exception {
        if (!oneAtATime.tryAcquire(WAIT_MS, TimeUnit.MILLISECONDS)) {
            throw new StrategicOperationConflictException("Another resource naming request is running on this server");
        }
        try {
            ModelCallTimer timer = ModelCallTimer.start(CALL_LIMIT_MS).behindDecisions(true)
                    .withDeadline(System.currentTimeMillis() + WAIT_MS);
            ResourceNamingSuggestionResponse response = timer.bind(() ->
                    aiNativeProcessor.process(requestFor(resources), ResourceNamingSuggestionResponse.class).block()).call();
            Map<String, ResourceNameSuggestion> suggestions = response != null ? response.toResourceNameSuggestionMap() : Map.of();
            List<String> unnamed = resources.stream().map(ManagedResource::getResourceIdentifier)
                    .filter(identifier -> !suggestions.containsKey(identifier)).toList();
            if (!unnamed.isEmpty()) {
                log.warn("The model left out the names of {} of {} resources: {}", unnamed.size(), resources.size(), unnamed);
            }
            return suggestions;
        } finally {
            oneAtATime.release();
        }
    }

    private AIRequest<ResourceNamingContext> requestFor(List<ManagedResource> resources) {
        List<Map<String, String>> batch = resources.stream().map(PolicyCenterResourceNamingService::toNamingInput).toList();
        ResourceNamingContext context = new ResourceNamingContext.Builder()
                .withResourceBatch(batch)
                .withKoreanNames(Locale.KOREAN.getLanguage().equals(LocaleContextHolder.getLocale().getLanguage()))
                .build();
        ResourceNamingSuggestionRequest request = new ResourceNamingSuggestionRequest(
                context, new TemplateType("ResourceNaming"), new DiagnosisType("ResourceNaming"));
        request.setResources(batch.stream().map(ResourceNamingSuggestionRequest.ResourceItem::fromMap).toList());
        request.withParameter("resources", batch);
        request.withParameter("identifiers", batch.stream().map(resource -> resource.get("identifier")).toList());
        request.withParameter(DISABLE_OLLAMA_THINKING, true);
        // The administrator is told why there is no name, instead of an answer without names
        request.withParameter("pipelineFailurePolicy", PipelineFailurePolicy.PROPAGATE_ERROR.name());
        return request;
    }

    private static Map<String, String> toNamingInput(ManagedResource resource) {
        Map<String, String> input = new LinkedHashMap<>();
        putIfPresent(input, "identifier", resource.getResourceIdentifier());
        putIfPresent(input, "owner", resource.getServiceOwner() != null ? resource.getServiceOwner() : "Unknown");
        putIfPresent(input, "resourceType", resource.getResourceType() != null ? resource.getResourceType().name() : null);
        putIfPresent(input, "httpMethod", resource.getHttpMethod() != null ? resource.getHttpMethod().name() : null);
        putIfPresent(input, "serviceOwner", resource.getServiceOwner());
        putIfPresent(input, "scannerFriendlyNameHint", resource.getFriendlyName());
        putIfPresent(input, "scannerDescriptionHint", resource.getDescription());
        putIfPresent(input, "parameterTypes", resource.getParameterTypes());
        putIfPresent(input, "returnType", resource.getReturnType());
        putIfPresent(input, "apiDocsUrl", resource.getApiDocsUrl());
        putIfPresent(input, "sourceCodeLocation", resource.getSourceCodeLocation());
        return input;
    }

    private static void putIfPresent(Map<String, String> target, String key, String value) {
        if (hasText(value)) {
            target.put(key, value);
        }
    }

    private String reasonOf(Exception failure) {
        if (failure instanceof InterruptedException) {
            Thread.currentThread().interrupt();
        }
        String reason = isBusy(failure) ? "msg.resource.naming.busy"
                : failure instanceof StrategicOperationConflictException ? "msg.resource.naming.running"
                : ModelServerSignals.isUnreachable(failure) ? "msg.resource.naming.unreachable"
                : ModelServerSignals.isTimeLimit(failure) ? "msg.resource.naming.timeout"
                : "msg.resource.naming.failed";
        if (reason.equals("msg.resource.naming.failed")) {
            log.error("The model could not suggest resource names", failure);
        } else {
            log.warn("No resource names were suggested: {}", failure.getMessage());
        }
        return msg(reason);
    }

    /** No slot at the model server within the wait, or a provider that limits the rate or is overloaded. */
    private static boolean isBusy(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause() != cause ? cause.getCause() : null) {
            if (cause instanceof ModelServerBusyException) {
                return true;
            }
        }
        return ModelServerSignals.isOverload(failure);
    }

    private String msg(String key, Object... args) {
        return messageSource.getMessage(key, args, LocaleContextHolder.getLocale());
    }

    private static String cut(String text, int length) {
        return text == null || text.length() <= length ? text : text.substring(0, length);
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
