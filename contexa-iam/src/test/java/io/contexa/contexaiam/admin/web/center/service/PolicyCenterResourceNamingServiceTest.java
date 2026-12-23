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

import io.contexa.contexacommon.domain.request.AIRequest;
import io.contexa.contexacommon.entity.ManagedResource;
import io.contexa.contexacommon.entity.Permission;
import io.contexa.contexacore.autonomous.audit.AuditRecord;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.exception.StrategicOperationConflictException;
import io.contexa.contexacore.std.llm.gate.ModelCallTimer;
import io.contexa.contexacore.std.llm.gate.ModelServerBusyException;
import io.contexa.contexacore.std.operations.AICoreOperations;
import io.contexa.contexaiam.admin.web.center.dto.PolicyCenterDtos.PolicyResourceName;
import io.contexa.contexaiam.aiam.protocol.context.ResourceNamingContext;
import io.contexa.contexaiam.aiam.protocol.response.ResourceNamingSuggestionResponse;
import io.contexa.contexaiam.aiam.protocol.response.ResourceNamingSuggestionResponse.ResourceNamingSuggestion;
import io.contexa.contexaiam.repository.ManagedResourceRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.StaticMessageSource;
import reactor.core.publisher.Mono;

import java.net.ConnectException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.LongStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

@DisplayName("Names suggested by the model for the resources chosen in the policy center")
class PolicyCenterResourceNamingServiceTest {

    private final ManagedResourceRepository resources = mock(ManagedResourceRepository.class);
    @SuppressWarnings("unchecked")
    private final AICoreOperations<ResourceNamingContext> model = mock(AICoreOperations.class);
    private final StaticMessageSource messages = new StaticMessageSource();
    private final PolicyCenterResourceNamingService service = new PolicyCenterResourceNamingService(resources, model, messages);

    private final ManagedResource users = resource(1L, "/api/users", "listUsers");
    private final ManagedResource orders = resource(2L, "/api/orders", "listOrders");

    @BeforeEach
    void registeredResources() {
        messages.setUseCodeAsDefaultMessage(true);
        LocaleContextHolder.setLocale(Locale.ENGLISH);
        when(resources.findAllById(anyList())).thenAnswer(call -> {
            List<Long> ids = call.getArgument(0);
            return List.of(users, orders).stream().filter(resource -> ids.contains(resource.getId())).toList();
        });
    }

    @AfterEach
    void noLocale() {
        LocaleContextHolder.resetLocaleContext();
    }

    @Test
    @DisplayName("a suggestion is answered by resource id and stores nothing")
    @SuppressWarnings("unchecked")
    void aSuggestionStoresNothing() {
        ArgumentCaptor<AIRequest<ResourceNamingContext>> request = ArgumentCaptor.forClass(AIRequest.class);
        when(model.process(request.capture(), eq(ResourceNamingSuggestionResponse.class)))
                .thenReturn(Mono.just(names(name("/api/orders", "Orders"), name("/api/users", "User accounts"))));

        assertThat(service.suggest(List.of(1L, 2L)))
                .extracting(PolicyResourceName::resourceId, PolicyResourceName::friendlyName, PolicyResourceName::description,
                        PolicyResourceName::failureReason)
                .containsExactly(tuple(1L, "User accounts", "About User accounts", null), tuple(2L, "Orders", "About Orders", null));

        verify(resources, never()).save(any());
        verify(resources, never()).saveAll(any());
        assertThat(users.getFriendlyName()).isEqualTo("listUsers");
        List<Map<String, String>> asked = request.getValue().getParameter("resources", List.class);
        assertThat(asked).first().satisfies(input -> assertThat(input)
                .containsEntry("identifier", "/api/users").containsEntry("resourceType", "URL").containsEntry("httpMethod", "GET")
                .containsEntry("owner", "ProbeController").containsEntry("scannerFriendlyNameHint", "listUsers"));
        assertThat(request.getValue().getParameter("disableOllamaThinking", Boolean.class)).isTrue();
        assertThat(request.getValue().getParameter("pipelineFailurePolicy", String.class)).isEqualTo("PROPAGATE_ERROR");
    }

    @Test
    @DisplayName("the names are asked for in the language of the screen")
    @SuppressWarnings("unchecked")
    void theLanguageIsTheScreens() {
        ArgumentCaptor<AIRequest<ResourceNamingContext>> request = ArgumentCaptor.forClass(AIRequest.class);
        when(model.process(request.capture(), eq(ResourceNamingSuggestionResponse.class))).thenReturn(Mono.just(names()));

        service.suggest(List.of(1L));
        LocaleContextHolder.setLocale(Locale.KOREA);
        service.suggest(List.of(1L));

        assertThat(request.getAllValues()).extracting(asked -> asked.getContext().isAllowKoreanNames()).containsExactly(false, true);
    }

    @Test
    @DisplayName("a resource the model left out, and a name for another resource, end as a failure of that row alone")
    void aRowWithoutAUsableNameFailsAlone() {
        answers(Mono.just(names(name("/api/users", "User accounts"), name("/api/somebody-elses", "Nothing asked"))));

        assertThat(service.suggest(List.of(1L, 2L, 9L)))
                .extracting(PolicyResourceName::resourceId, PolicyResourceName::friendlyName, PolicyResourceName::failureReason)
                .containsExactly(tuple(1L, "User accounts", null), tuple(2L, null, "msg.resource.naming.no.answer"),
                        tuple(9L, null, "msg.resource.not.found.id"));
    }

    @Test
    @DisplayName("a suggestion stands behind the security decisions and waits a few seconds for a slot")
    void aSuggestionStandsBehindTheDecisions() {
        List<ModelCallTimer> timers = new ArrayList<>();
        when(model.process(ArgumentMatchers.<AIRequest<ResourceNamingContext>>any(), eq(ResourceNamingSuggestionResponse.class)))
                .thenAnswer(call -> {
                    timers.add(ModelCallTimer.current());
                    return Mono.error(new IllegalStateException("wrapped", new ModelServerBusyException("ollama", "No free slot")));
                });
        long before = System.currentTimeMillis();

        List<PolicyResourceName> answer = service.suggest(List.of(1L, 2L));

        assertThat(answer).extracting(PolicyResourceName::failureReason).containsOnly("msg.resource.naming.busy");
        assertThat(timers).singleElement().satisfies(timer -> {
            assertThat(timer.behindDecisions()).isTrue();
            assertThat(timer.deadline()).isBetween(before + 1_000L, System.currentTimeMillis() + 10_000L);
        });
        assertThat(ModelCallTimer.current()).isNull();
    }

    @Test
    @DisplayName("the reason tells an unreachable model server, a time limit and an identical request apart")
    void theReasonIsTold() {
        answers(Mono.error(new IllegalStateException("wrapped", new ConnectException("Connection refused"))));
        assertThat(service.suggest(List.of(1L))).extracting(PolicyResourceName::failureReason)
                .containsExactly("msg.resource.naming.unreachable");

        answers(Mono.error(new IllegalStateException("wrapped", new TimeoutException("too long"))));
        assertThat(service.suggest(List.of(1L))).extracting(PolicyResourceName::failureReason)
                .containsExactly("msg.resource.naming.timeout");

        answers(Mono.error(new StrategicOperationConflictException("running")));
        assertThat(service.suggest(List.of(1L))).extracting(PolicyResourceName::failureReason)
                .containsExactly("msg.resource.naming.running");

        answers(Mono.error(new IllegalStateException("select * from secret_table")));
        assertThat(service.suggest(List.of(1L))).extracting(PolicyResourceName::failureReason)
                .containsExactly("msg.resource.naming.failed");
    }

    @Test
    @DisplayName("two suggestions at once reach the model one after the other")
    void oneRequestAtATime() throws Exception {
        AtomicInteger running = new AtomicInteger();
        AtomicInteger most = new AtomicInteger();
        CountDownLatch bothAsked = new CountDownLatch(2);
        when(model.process(ArgumentMatchers.<AIRequest<ResourceNamingContext>>any(), eq(ResourceNamingSuggestionResponse.class)))
                .thenAnswer(call -> {
                    most.accumulateAndGet(running.incrementAndGet(), Math::max);
                    Thread.sleep(200);
                    running.decrementAndGet();
                    bothAsked.countDown();
                    return Mono.just(names());
                });

        CompletableFuture<Void> first = CompletableFuture.runAsync(() -> service.suggest(List.of(1L)));
        CompletableFuture<Void> second = CompletableFuture.runAsync(() -> service.suggest(List.of(2L)));

        assertThat(bothAsked.await(10, TimeUnit.SECONDS)).isTrue();
        CompletableFuture.allOf(first, second).get(10, TimeUnit.SECONDS);
        assertThat(most).hasValue(1);
    }

    @Test
    @DisplayName("more resources than one request takes are refused before the model is asked")
    void tooManyAreRefused() {
        List<Long> six = LongStream.rangeClosed(1, 6).boxed().toList();

        assertThatThrownBy(() -> service.suggest(six)).isInstanceOf(IllegalArgumentException.class)
                .hasMessage("msg.resource.naming.too.many");
        verifyNoInteractions(model);
    }

    @Test
    @DisplayName("applying stores the names as given, the one of the permission made for the resource too, and audits each")
    void applyingStoresTheNamesAsGiven() {
        CentralAuditFacade facade = mock(CentralAuditFacade.class);
        service.setCentralAuditFacade(facade);
        Permission made = Permission.builder().name("P1").friendlyName("listUsers").autoCreated(true).build();
        Permission own = Permission.builder().name("P2").friendlyName("My permission").build();
        users.setPermission(made);
        users.setStatus(ManagedResource.Status.PERMISSION_CREATED);
        orders.setPermission(own);

        List<PolicyResourceName> answer = service.apply(List.of(
                new PolicyResourceName(1L, " User accounts ", " Accounts of people ", null), new PolicyResourceName(2L, "Orders", " ", null)));

        assertThat(answer).extracting(PolicyResourceName::resourceId, PolicyResourceName::friendlyName, PolicyResourceName::description,
                        PolicyResourceName::failureReason)
                .containsExactly(tuple(1L, "User accounts", "Accounts of people", null), tuple(2L, "Orders", null, null));
        assertThat(users.getFriendlyName()).isEqualTo("User accounts");
        assertThat(users.getDescription()).isEqualTo("Accounts of people");
        assertThat(users.getStatus()).isEqualTo(ManagedResource.Status.PERMISSION_CREATED);
        assertThat(made.getFriendlyName()).isEqualTo("User accounts");
        assertThat(made.getDescription()).isEqualTo("Accounts of people");
        assertThat(own.getFriendlyName()).isEqualTo("My permission");
        verify(resources).save(users);
        verify(resources).save(orders);
        ArgumentCaptor<AuditRecord> audited = ArgumentCaptor.forClass(AuditRecord.class);
        verify(facade, times(2)).recordAsync(audited.capture());
        assertThat(audited.getAllValues()).extracting(AuditRecord::getAction).containsOnly("RESOURCE_RENAMED");
        assertThat(audited.getAllValues()).first().satisfies(record -> assertThat(record.getDetails())
                .containsEntry("friendlyNameBefore", "listUsers").containsEntry("friendlyName", "User accounts"));
        verifyNoInteractions(model);
    }

    @Test
    @DisplayName("a name that cannot be stored is answered with its reason and the others are stored")
    void aNameThatCannotBeStoredTakesNoOtherWithIt() {
        List<PolicyResourceName> answer = service.apply(List.of(new PolicyResourceName(1L, " ", null, null),
                new PolicyResourceName(9L, "Gone", null, null), new PolicyResourceName(2L, "Orders", null, null)));

        assertThat(answer).extracting(PolicyResourceName::failureReason)
                .containsExactly("msg.resource.naming.invalid", "msg.resource.not.found.id", null);
        assertThat(service.apply(List.of(new PolicyResourceName(1L, "a".repeat(256), null, null)))).singleElement()
                .satisfies(refused -> assertThat(refused.failureReason()).isEqualTo("msg.resource.naming.invalid"));
        verify(resources).save(orders);
        verify(resources, never()).save(users);
        assertThat(users.getFriendlyName()).isEqualTo("listUsers");
    }

    private void answers(Mono<ResourceNamingSuggestionResponse> answer) {
        when(model.process(ArgumentMatchers.<AIRequest<ResourceNamingContext>>any(), eq(ResourceNamingSuggestionResponse.class)))
                .thenReturn(answer);
    }

    private static ResourceNamingSuggestionResponse names(ResourceNamingSuggestion... names) {
        return new ResourceNamingSuggestionResponse(List.of(names), List.of());
    }

    private static ResourceNamingSuggestion name(String identifier, String friendlyName) {
        return ResourceNamingSuggestion.builder().identifier(identifier).friendlyName(friendlyName)
                .description("About " + friendlyName).build();
    }

    private static ManagedResource resource(Long id, String address, String name) {
        return ManagedResource.builder().id(id).resourceIdentifier(address).resourceType(ManagedResource.ResourceType.URL)
                .httpMethod(ManagedResource.HttpMethod.GET).friendlyName(name).serviceOwner("ProbeController")
                .status(ManagedResource.Status.NEEDS_DEFINITION).build();
    }
}
