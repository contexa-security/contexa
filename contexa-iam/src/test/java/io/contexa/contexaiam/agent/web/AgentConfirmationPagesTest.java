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
package io.contexa.contexaiam.agent.web;

import io.contexa.contexacommon.entity.AuditLog;
import io.contexa.contexacommon.json.ContexaJsonMappers;
import io.contexa.contexacommon.repository.AuditLogRepository;
import io.contexa.contexacommon.security.bridge.BridgeRequestAttributes;
import io.contexa.contexacommon.security.bridge.stamp.AuthenticationStamp;
import io.contexa.contexacommon.security.bridge.stamp.DelegationStamp;
import io.contexa.contexacommon.security.subject.SubjectKind;
import io.contexa.contexacore.autonomous.agent.AgentCallGuard;
import io.contexa.contexacore.autonomous.agent.AgentConfirmation;
import io.contexa.contexacore.autonomous.agent.AgentConfirmationService;
import io.contexa.contexacore.autonomous.agent.AgentDelegation;
import io.contexa.contexacore.autonomous.agent.AgentDelegationRequest;
import io.contexa.contexacore.autonomous.agent.AgentNotice;
import io.contexa.contexacore.autonomous.agent.AgentNotices;
import io.contexa.contexacore.autonomous.agent.AgentRequestBinding;
import io.contexa.contexacore.autonomous.agent.AgentScopeRestriction;
import io.contexa.contexacore.autonomous.agent.AgentScopeService;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentConfirmationStore;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentNoticeStore;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentScopeStore;
import io.contexa.contexacore.autonomous.agent.InMemoryDelegationRegistry;
import io.contexa.contexacore.autonomous.agent.SignedAgentConfirmationAuthorizer;
import io.contexa.contexacore.autonomous.context.support.ActionFamily;
import io.contexa.contexacore.autonomous.repository.ZeroTrustSubject;
import io.contexa.contexacore.verification.evidence.HmacEvidenceSigner;
import io.contexa.contexacommon.enums.ZeroTrustAction;
import io.contexa.contexacore.autonomous.agent.AgentContainmentService;
import io.contexa.contexacore.autonomous.agent.AgentRegistrationRequest;
import io.contexa.contexacore.autonomous.agent.AgentStatus;
import io.contexa.contexacore.autonomous.agent.InMemoryAgentRegistry;
import io.contexa.contexacore.autonomous.audit.CentralAuditFacade;
import io.contexa.contexacore.autonomous.repository.InMemoryZeroTrustActionRepository;
import io.contexa.contexacore.properties.SecurityZeroTrustProperties;
import io.contexa.contexaiam.admin.web.agent.service.AgentContainmentAdminService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.i18n.LocaleContextHolder;
import org.springframework.context.support.ResourceBundleMessageSource;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ResponseEntity;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.AuthenticationCredentialsNotFoundException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.ui.ExtendedModelMap;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.servlet.mvc.support.RedirectAttributesModelMap;
import org.thymeleaf.context.WebContext;
import org.thymeleaf.spring6.SpringTemplateEngine;
import org.thymeleaf.templatemode.TemplateMode;
import org.thymeleaf.templateresolver.ClassLoaderTemplateResolver;
import org.thymeleaf.web.servlet.JakartaServletWebApplication;
import tools.jackson.core.type.TypeReference;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The person the confirmation is for decides it in their own session, never an agent
 * with the person's token; the page shows what was delegated, what the agent asks and why, and then the result with
 * its record; the agent reads only its own confirmations.
 */
class AgentConfirmationPagesTest {

    private static final ZeroTrustSubject AGENT = new ZeroTrustSubject(null, "alice", SubjectKind.DELEGATED_AGENT,
            "report-agent", null);

    private final InMemoryAgentConfirmationStore store = new InMemoryAgentConfirmationStore();
    private final AgentConfirmationService service = new AgentConfirmationService(store,
            new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(Map.of("k1", Base64.getEncoder()
                    .encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1")), null, null, null,
            Duration.ofMinutes(15), null);
    private final InMemoryDelegationRegistry delegations = new InMemoryDelegationRegistry();
    private final AuditLogRepository records = mock(AuditLogRepository.class);
    private final AgentConfirmationController pages = new AgentConfirmationController(service, messages());
    private final SpringTemplateEngine engine = engine();

    @AfterEach
    void resetLocale() {
        LocaleContextHolder.resetLocaleContext();
    }

    @Test
    @DisplayName("Only the person decides, in their own session, never an agent")
    void onlyThePersonDecidesInTheirOwnSessionNeverAnAgent() {
        String id = ask().confirmationId();
        TestingAuthenticationToken alice = signedIn("alice");
        MockHttpServletRequest agentRequest = new MockHttpServletRequest("POST", "/contexa/agent-confirmations/" + id);
        agentRequest.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp("alice",
                "report-agent", true, null, null, null, List.of(), List.of(), null, null, null, null, Map.of()));

        assertThatThrownBy(() -> pages.approve(id, null, alice, agentRequest, new RedirectAttributesModelMap()))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN));
        assertThatThrownBy(() -> pages.approve(id, null, signedIn("mallory"),
                new MockHttpServletRequest(), new RedirectAttributesModelMap()))
                .isInstanceOfSatisfying(ResponseStatusException.class,
                        e -> assertThat(e.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND));
        assertThat(store.find(id)).map(AgentConfirmation::status).contains(AgentConfirmation.Status.PENDING);

        LocaleContextHolder.setLocale(Locale.ENGLISH);
        RedirectAttributesModelMap done = new RedirectAttributesModelMap();
        assertThat(pages.approve(id, "expected", alice, new MockHttpServletRequest(), done))
                .isEqualTo("redirect:/contexa/agent-confirmations/" + id);
        assertThat(done.getFlashAttributes().get("message"))
                .isEqualTo("Approved. The agent may send the request once.");
        RedirectAttributesModelMap twice = new RedirectAttributesModelMap();
        pages.reject(id, null, alice, new MockHttpServletRequest(), twice);
        assertThat(twice.getFlashAttributes()).containsKey("errorMessage");
        assertThat(store.find(id)).map(AgentConfirmation::status).contains(AgentConfirmation.Status.APPROVED);
    }

    @Test
    @DisplayName("The page shows the delegation, the request and why, and then the result")
    void thePageShowsTheDelegationTheRequestAndWhyAndThenTheResult() {
        AgentDelegation delegation = delegations.record(new AgentDelegationRequest(null, "alice", "report-agent", null,
                "REPORTING", "Export this week's HX-310 design review packages", List.of("EXPORT"),
                List.of("HX-310"), null, null, null, Instant.now().minusSeconds(3600),
                Instant.now().plus(Duration.ofDays(2)), null, null));
        pages.setDelegations(delegations);
        pages.setDecisionRecords(records);
        when(records.findTop10ByAgentIdAndEventCategoryOrderByTimestampDesc("report-agent", "SECURITY_DECISION"))
                .thenReturn(List.of(AuditLog.builder().id(7L).agentId("report-agent").delegatorId("alice")
                        .decision("CHALLENGE").reason("The agent exports a project outside the delegation")
                        .riskState("DELEGATION_SCOPE_DRIFT(F13), UsualClients(new)")
                        .timestamp(LocalDateTime.now(ZoneId.systemDefault()).minusMinutes(1)).build()));
        AgentConfirmation asked = service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-1",
                "POST", "/api/exports?project=GB-500", AgentConfirmation.DECISION_CHALLENGE, null, "req-1",
                null)).orElseThrow();
        TestingAuthenticationToken alice = signedIn("alice");

        ExtendedModelMap model = new ExtendedModelMap();
        assertThat(pages.confirmation(asked.confirmationId(), alice, new MockHttpServletRequest(), model))
                .isEqualTo("contexa/agent-confirmation");
        assertThat(model.get("delegation")).isEqualTo(delegation);
        String korean = render("contexa/agent-confirmation", Locale.KOREAN, model);
        assertThat(korean).contains("에이전트 요청 확인", "report-agent", "POST /api/exports?project=GB-500",
                "Export this week", "HX-310", "EXPORT", "DELEGATION_SCOPE_DRIFT(F13)", "UsualClients(new)",
                "The agent exports a project outside the delegation", "이 요청 승인", "이상 신고 후 에이전트 정지",
                "/contexa/agent-confirmations/" + asked.confirmationId() + "/approve",
                "/contexa/agent-confirmations/" + asked.confirmationId() + "/report")
                .doesNotContain("confirmationResult");

        service.reject(asked.confirmationId(), "alice", "not this project");
        ExtendedModelMap decided = new ExtendedModelMap();
        pages.confirmation(asked.confirmationId(), alice, new MockHttpServletRequest(), decided);
        String english = render("contexa/agent-confirmation", Locale.ENGLISH, decided);
        assertThat(english).contains("confirmationResult", "Refused", asked.confirmationId(), "not this project")
                .doesNotContain("approveForm");
        assertThatThrownBy(() -> pages.confirmation(asked.confirmationId(), signedIn("bob"),
                new MockHttpServletRequest(), new ExtendedModelMap()))
                .isInstanceOf(ResponseStatusException.class);

        ExtendedModelMap list = new ExtendedModelMap();
        assertThat(pages.list(alice, new MockHttpServletRequest(), list)).isEqualTo("contexa/agent-confirmations");
        assertThat(render("contexa/agent-confirmations", Locale.KOREAN, list)).contains("내 에이전트 요청",
                "report-agent", "거절됨", "/contexa/agent-confirmations/" + asked.confirmationId());
    }

    @Test
    @DisplayName("An approved result shows its authorization record")
    void anApprovedResultShowsItsAuthorizationRecord() {
        AgentConfirmation asked = ask();
        AgentConfirmation approved = service.approve(asked.confirmationId(), "alice", null);
        ExtendedModelMap model = new ExtendedModelMap();
        pages.confirmation(asked.confirmationId(), signedIn("alice"),
                new MockHttpServletRequest(), model);

        assertThat(render("contexa/agent-confirmation", Locale.KOREAN, model)).contains("인가 기록",
                approved.authorizationId(), "승인됨");
    }

    /** A release needs the accountable person or an administrator; a kill switch stop needs an administrator. */
    @Test
    @DisplayName("The accountable person releases their own stopped agent but not a kill switch stop")
    @SuppressWarnings("unchecked")
    void theAccountablePersonReleasesTheirOwnStoppedAgentButNotAKillSwitchStop() {
        InMemoryAgentRegistry registry = new InMemoryAgentRegistry();
        registry.register(new AgentRegistrationRequest(null, "sync-agent", "Sync", null, "sync-client", "alice", true));
        registry.register(new AgentRegistrationRequest(null, "kill-agent", "Kill", null, "kill-client", "alice", true));
        registry.suspend(null, "sync-agent", "BLOCK: Bulk export");
        registry.suspend(null, "kill-agent", AgentContainmentService.KILL_SWITCH_REASON + "incident 42");
        InMemoryZeroTrustActionRepository actions = new InMemoryZeroTrustActionRepository();
        actions.saveAction("alice::agent::report-agent", ZeroTrustAction.BLOCK, Map.of());
        when(records.findTop500ByEventCategoryInOrderByTimestampDesc(any())).thenReturn(List.of(AuditLog.builder()
                .eventCategory("AGENT_STOPPED").subjectKind("DELEGATED_AGENT").delegatorId("alice")
                .agentId("report-agent").reason("Export outside the delegation")
                .timestamp(LocalDateTime.now().minusMinutes(5)).build()));
        AgentContainmentService containment = new AgentContainmentService(actions, registry, null, null, null,
                mock(CentralAuditFacade.class));
        AgentContainmentAdminService stops = new AgentContainmentAdminService(containment, registry, records, null);
        InMemoryAgentScopeStore scopes = new InMemoryAgentScopeStore();
        Instant until = Instant.now().plusSeconds(1800);
        scopes.merge("alice::agent::report-agent", Instant.now(), before -> new AgentScopeRestriction(
                "alice::agent::report-agent", null, "alice", "report-agent", EnumSet.of(ActionFamily.READ),
                "A BLOCK decision", "req-91", Instant.now(), until));
        // Another person's narrowing of an agent alice sponsors is not hers.
        scopes.merge("bob::agent::sync-agent", Instant.now(), before -> new AgentScopeRestriction(
                "bob::agent::sync-agent", null, "bob", "sync-agent", EnumSet.of(ActionFamily.READ),
                "A BLOCK decision", "req-92", Instant.now(), until));
        stops.setScopes(new AgentScopeService(scopes, (subject, event, result) -> Optional.empty(), null, null));
        pages.setStops(stops);
        String end = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").format(until.atZone(ZoneId.systemDefault()));
        LocaleContextHolder.setLocale(Locale.ENGLISH);
        TestingAuthenticationToken alice = signedIn("alice");

        ExtendedModelMap model = new ExtendedModelMap();
        pages.list(alice, new MockHttpServletRequest(), model);
        assertThat((List<StoppedAgent>) model.get("stoppedAgents"))
                .extracting(StoppedAgent::agentId, StoppedAgent::killSwitch)
                .containsExactlyInAnyOrder(tuple("report-agent", false),
                        tuple("sync-agent", false),
                        tuple("kill-agent", true));
        // A release leaves the narrowing in force, so the person is told until when before they release.
        assertThat((List<StoppedAgent>) model.get("stoppedAgents"))
                .extracting(StoppedAgent::agentId, StoppedAgent::narrowed)
                .contains(tuple("report-agent", "After a release only these operations pass until " + end + ": Read."),
                        tuple("sync-agent", null));
        LocaleContextHolder.setLocale(Locale.KOREAN);
        ExtendedModelMap inKorean = new ExtendedModelMap();
        pages.list(alice, new MockHttpServletRequest(), inKorean);
        String narrowed = "해제한 뒤에도 " + end + "까지는 다음 작업만 허용됩니다: 읽기.";
        assertThat(render("contexa/agent-confirmations", Locale.KOREAN, inKorean)).contains(">" + narrowed + "<",
                "다음 요청부터 다시 판정합니다. " + narrowed);
        LocaleContextHolder.setLocale(Locale.ENGLISH);
        assertThat(render("contexa/agent-confirmations", Locale.KOREAN, model)).contains("정지된 내 에이전트",
                "/contexa/agent-confirmations/stops/release", "킬 스위치로 정지됨");

        RedirectAttributesModelMap blank = new RedirectAttributesModelMap();
        pages.release("DELEGATED", "report-agent", " ", alice, new MockHttpServletRequest(), blank);
        assertThat(blank.getFlashAttributes()).containsKey("errorMessage");
        RedirectAttributesModelMap byBob = new RedirectAttributesModelMap();
        pages.release("DELEGATED", "report-agent", "trusted", signedIn("bob"),
                new MockHttpServletRequest(), byBob);
        assertThat(byBob.getFlashAttributes()).containsKey("errorMessage");
        assertThat(actions.getCurrentAction("alice::agent::report-agent")).isEqualTo(ZeroTrustAction.BLOCK);

        RedirectAttributesModelMap released = new RedirectAttributesModelMap();
        pages.release("DELEGATED", "report-agent", "trusted again", alice, new MockHttpServletRequest(), released);
        assertThat((String) released.getFlashAttributes().get("message")).startsWith("Released.").contains(end);
        assertThat(actions.getCurrentAction("alice::agent::report-agent")).isNotEqualTo(ZeroTrustAction.BLOCK);
        pages.release("AUTONOMOUS", "sync-agent", "reviewed", alice, new MockHttpServletRequest(),
                new RedirectAttributesModelMap());
        assertThat(registry.find(null, "sync-agent")).map(agent -> agent.status()).contains(AgentStatus.ACTIVE);
        RedirectAttributesModelMap kill = new RedirectAttributesModelMap();
        pages.release("AUTONOMOUS", "kill-agent", "reviewed", alice, new MockHttpServletRequest(), kill);
        assertThat(kill.getFlashAttributes()).containsKey("errorMessage");
        assertThat(registry.find(null, "kill-agent")).map(agent -> agent.status()).contains(AgentStatus.SUSPENDED);
    }

    @Test
    @DisplayName("An agent reads only its own confirmation and may ask for one")
    void anAgentReadsOnlyItsOwnConfirmationAndMayAskForOne() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        AgentConfirmation asked = ask();
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        assertThat(api.status(asked.confirmationId(), signedIn("alice"), fromAgent)
                .getBody()).satisfies(status -> {
            assertThat(status.status()).isEqualTo("PENDING");
            assertThat(status.refused()).isFalse();
            assertThat(status.authorizationId()).isNull();
        });
        assertThat(api.status(asked.confirmationId(), signedIn("alice"),
                agentRequest("alice", "other-agent")).getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
        // The person's own request is no agent's.
        assertThat(api.status(asked.confirmationId(), signedIn("alice"),
                new MockHttpServletRequest()).getStatusCode()).isEqualTo(HttpStatus.FORBIDDEN);

        ConfirmationStatus requested =
                (ConfirmationStatus) api.ask(
                new ConfirmationAsk("post", "/api/exports?format=zip", null,
                        "The weekly export was moved to tonight"),
                signedIn("alice"), fromAgent).getBody();
        assertThat(requested.trigger()).isEqualTo(AgentConfirmation.REQUESTED);
        assertThat(store.find(requested.confirmationId())).map(AgentConfirmation::reason)
                .contains("The weekly export was moved to tonight");
        assertThat(api.ask(new ConfirmationAsk("GET", "api/no-slash", null, null),
                signedIn("alice"), fromAgent).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    /**
     * In mode SANDBOX a person only the bridge resolved (an application without Spring Security)
     * reaches these pages as the request's principal, handed in by SandboxUserPathGuard, while the security context stays
     * the application's and empty. A method security of the security context on these controllers answered that person
     * with 500 (AuthenticationCredentialsNotFoundException); the handlers name the person themselves instead.
     */
    @Test
    @DisplayName("the confirmation controllers ask no method security of the security context")
    void theConfirmationControllersAskNoMethodSecurityOfTheSecurityContext() {
        for (Class<?> controller : List.of(AgentConfirmationController.class, AgentConfirmationApiController.class)) {
            assertThat(controller.isAnnotationPresent(PreAuthorize.class)).as(controller.getSimpleName()).isFalse();
            assertThat(Arrays.stream(controller.getDeclaredMethods())
                    .filter(method -> method.isAnnotationPresent(PreAuthorize.class)).toList())
                    .as(controller.getSimpleName()).isEmpty();
        }
    }

    @Test
    @DisplayName("a page without a signed-in person is refused with the missing authentication, which a chain sends to its sign-in")
    void aPageWithoutASignedInPersonIsRefusedWithTheMissingAuthentication() {
        AgentConfirmation asked = ask();

        assertThatThrownBy(() -> pages.list(null, new MockHttpServletRequest(), new ExtendedModelMap()))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThatThrownBy(() -> pages.list(new AnonymousAuthenticationToken("key", "anonymousUser",
                AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")), new MockHttpServletRequest(), new ExtendedModelMap()))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThatThrownBy(() -> pages.confirmation(asked.confirmationId(), null, new MockHttpServletRequest(),
                new ExtendedModelMap()))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThatThrownBy(() -> pages.approve(asked.confirmationId(), null, null, new MockHttpServletRequest(),
                new RedirectAttributesModelMap()))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThat(store.find(asked.confirmationId())).map(AgentConfirmation::status).contains(asked.status());
    }

    @Test
    @DisplayName("the agent's status and ask refuse a request without a signed-in user with the missing authentication")
    void theAgentsStatusAndAskRefuseARequestWithoutASignedInUser() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        AgentConfirmation asked = ask();
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        assertThatThrownBy(() -> api.status(asked.confirmationId(), null, fromAgent))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThatThrownBy(() -> api.ask(new ConfirmationAsk("POST", "/api/exports", null, "nightly"), null, fromAgent))
                .isInstanceOf(AuthenticationCredentialsNotFoundException.class);
        assertThat(api.status(asked.confirmationId(), signedIn("alice"), fromAgent).getStatusCode())
                .isEqualTo(HttpStatus.OK);
    }

    /**
     * The mail of an agent's own ask links as the mail of a request the gate stopped does: the configured address and
     * the application's path, whatever host the agent sent.
     */
    @Test
    @DisplayName("The mail of an agent's ask links to the configured address, whatever host the agent sent")
    void theMailOfAnAgentsAskLinksToTheConfiguredAddressWhateverHostTheAgentSent() {
        List<AgentNotice> mailed = new ArrayList<>();
        AgentConfirmationApiController api = new AgentConfirmationApiController(mailing(mailed));
        api.setLinkBaseUrl(" https://app.test/ ");

        String id = askFromAnotherHost(api);

        assertThat(mailed).singleElement().satisfies(notice -> assertThat(notice.link())
                .isEqualTo("https://app.test/ctx/contexa/agent-confirmations/" + id));
    }

    /** With no address configured the link stays a path: the agent chooses its host header, and a person gets it. */
    @Test
    @DisplayName("Without a configured address the mail never takes the host the agent sent")
    void withoutAConfiguredAddressTheMailNeverTakesTheHostTheAgentSent() {
        List<AgentNotice> mailed = new ArrayList<>();

        String id = askFromAnotherHost(new AgentConfirmationApiController(mailing(mailed)));

        assertThat(mailed).singleElement().satisfies(notice -> assertThat(notice.link())
                .isEqualTo("/ctx/contexa/agent-confirmations/" + id));
    }

    /**
     * A method is one a request can carry and a target fits where it is kept: an ask past either is refused, so what
     * the person approves is what was asked, in full, whichever store keeps it.
     */
    @Test
    @DisplayName("An ask names a standard method and a target that fits where it is kept")
    void anAskNamesAStandardMethodAndATargetThatFitsWhereItIsKept() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        TestingAuthenticationToken token = signedIn("alice");
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        for (String refused : List.of("PROPFIND", "CONNECT", "FETCH-EVERYTHING-NOW", "GET /x", "POST\r\nX: y")) {
            assertThat(api.ask(new ConfirmationAsk(refused, "/api/exports", null, null),
                    token, fromAgent).getStatusCode()).as(refused).isEqualTo(HttpStatus.BAD_REQUEST);
        }
        assertThat(api.ask(new ConfirmationAsk("POST", "/" + "a".repeat(2048), null,
                null), token, fromAgent).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(store.forRecipient("alice", 10)).isEmpty();

        List<String> accepted = List.of("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE");
        for (String method : accepted) {
            assertThat(api.ask(new ConfirmationAsk(" " + method.toLowerCase(Locale.ROOT),
                    "/api/exports", null, null), token, fromAgent).getStatusCode()).as(method)
                    .isEqualTo(HttpStatus.ACCEPTED);
        }
        assertThat(store.forRecipient("alice", 10)).extracting(AgentConfirmation::method)
                .containsExactlyInAnyOrderElementsOf(accepted);
        String longest = "/" + "a".repeat(2047);
        ConfirmationStatus fits = (ConfirmationStatus)
                api.ask(new ConfirmationAsk("POST", longest, null, null), token,
                        fromAgent).getBody();
        assertThat(store.find(fits.confirmationId())).map(AgentConfirmation::target).contains(longest);
    }

    /**
     * A target is what a request line carries: a space, a control character, a line break or a character that turns the
     * text around cannot stand in one as written, so an ask with one is refused. Escaped, they are asked.
     */
    @Test
    @DisplayName("An ask whose target carries what no request line carries is refused")
    void anAskWhoseTargetCarriesWhatNoRequestLineCarriesIsRefused() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        TestingAuthenticationToken token = signedIn("alice");
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");
        List<Integer> unwritable = List.of(0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x00, 0x7F, 0x85, 0xA0, 0x2028, 0x2029, 0x202E,
                0x2066, 0x200B, 0xFEFF, 0x3000);

        for (int codePoint : unwritable) {
            String character = Character.toString(codePoint);
            for (String target : List.of("/api/exports" + character + "x", "/api/exports?note=a" + character + "b")) {
                assertThat(api.ask(new ConfirmationAsk("POST", target, null, null),
                        token, fromAgent).getStatusCode()).as("U+%04X in %s", codePoint, target)
                        .isEqualTo(HttpStatus.BAD_REQUEST);
            }
        }
        assertThat(store.forRecipient("alice", 10)).isEmpty();

        String escaped = "/api/exports%20x%0A%E2%80%AE?note=a%20b%E2%80%8B";
        ConfirmationStatus asked = (ConfirmationStatus)
                api.ask(new ConfirmationAsk("POST", escaped, null, null), token,
                        fromAgent).getBody();
        assertThat(store.find(asked.confirmationId())).map(AgentConfirmation::target).contains(escaped);
    }

    /** An identifier is never cut: an agent whose identifiers a confirmation cannot keep whole asks no one. */
    @Test
    @DisplayName("An ask of an agent whose identifiers a confirmation cannot keep is refused")
    void anAskOfAnAgentWhoseIdentifiersAConfirmationCannotKeepIsRefused() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        TestingAuthenticationToken token = signedIn("alice");

        for (MockHttpServletRequest unkeepable : List.of(agentRequest("alice", "report-agent", "d".repeat(65)),
                agentRequest("alice", "a".repeat(256), null))) {
            assertThat(api.ask(new ConfirmationAsk("POST", "/api/exports", null, null),
                    token, unkeepable).getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        }
        assertThat(store.forRecipient("alice", 10)).isEmpty();

        assertThat(api.ask(new ConfirmationAsk("POST", "/api/exports", null, null),
                token, agentRequest("alice", "a".repeat(255), "d".repeat(64))).getStatusCode())
                .isEqualTo(HttpStatus.ACCEPTED);
    }

    /** A person approves what will run: the path the application serves stands beside what the agent sent. */
    @Test
    @DisplayName("A person sees the path the application serves beside what the agent sent")
    void aPersonSeesThePathTheApplicationServesBesideWhatTheAgentSent() {
        AgentConfirmation disguised = service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-1",
                "POST", "/api/%65xport/x?format=%7A", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null))
                .orElseThrow();
        TestingAuthenticationToken alice = signedIn("alice");
        ExtendedModelMap model = new ExtendedModelMap();
        pages.confirmation(disguised.confirmationId(), alice, new MockHttpServletRequest(), model);

        assertThat(render("contexa/agent-confirmation", Locale.KOREAN, model))
                .contains("POST /api/%65xport/x?format=%7A", "routedPath", ">/api/export/x<", "앱이 실제로 처리하는 경로");
        assertThat(render("contexa/agent-confirmation", Locale.ENGLISH, model))
                .contains("POST /api/%65xport/x?format=%7A", ">/api/export/x<", "The application serves it as");
        ExtendedModelMap list = new ExtendedModelMap();
        pages.list(alice, new MockHttpServletRequest(), list);
        assertThat(render("contexa/agent-confirmations", Locale.ENGLISH, list))
                .contains("POST /api/%65xport/x?format=%7A", "/api/export/x");
    }

    @Test
    @DisplayName("A target that means what it says shows one request and markup in a path stays text")
    void aTargetThatMeansWhatItSaysShowsOneRequestAndMarkupInAPathStaysText() {
        TestingAuthenticationToken alice = signedIn("alice");
        ExtendedModelMap plain = new ExtendedModelMap();
        pages.confirmation(ask().confirmationId(), alice, new MockHttpServletRequest(), plain);
        assertThat(render("contexa/agent-confirmation", Locale.ENGLISH, plain)).doesNotContain("routedPath");

        AgentConfirmation marked = service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-2",
                "POST", "/api/%3Cscript%3Ealert(1)%3C%2Fscript%3E", AgentConfirmation.DECISION_CHALLENGE, null, "req-1",
                null)).orElseThrow();
        ExtendedModelMap model = new ExtendedModelMap();
        pages.confirmation(marked.confirmationId(), alice, new MockHttpServletRequest(), model);
        assertThat(render("contexa/agent-confirmation", Locale.ENGLISH, model)).contains("&lt;script&gt;")
                .doesNotContain("<script>alert");
    }

    /** The agent's own ask is bound in the request's tenant, as the gate binds the request. */
    @Test
    @DisplayName("An agent's ask is bound in the request's tenant")
    void anAgentsAskIsBoundInTheRequestsTenant() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");
        fromAgent.setAttribute(BridgeRequestAttributes.AUTHENTICATION_STAMP, new AuthenticationStamp("alice", null,
                null, true, null, null, null, null, null, null, List.of(), Map.of("tenantId", "tenant-a")));

        ConfirmationStatus requested =
                (ConfirmationStatus) api.ask(
                new ConfirmationAsk("POST", "/api/exports?format=zip", null, null),
                signedIn("alice"), fromAgent).getBody();

        assertThat(store.find(requested.confirmationId())).hasValueSatisfying(asked -> {
            assertThat(asked.tenantId()).isEqualTo("tenant-a");
            assertThat(asked.requestHash()).isEqualTo(AgentRequestBinding.hash("tenant-a", "alice", "report-agent",
                    "POST", "/api/exports", "format=zip", null, null));
        });
    }

    /**
     * Every ask of another request mails a person, so it counts as any call of the agent does: past the limit it is
     * slowed down as the gate slows the agent down, nothing is kept and no one is told. Polling mails no one and is free.
     */
    @Test
    @DisplayName("An agent's asks count against its call limit, and past it no one is mailed")
    void anAgentsAsksCountAgainstItsCallLimitAndPastItNoOneIsMailed() {
        List<AgentNotice> mailed = new ArrayList<>();
        AgentNotices notices = new AgentNotices(new InMemoryAgentNoticeStore(), notice -> {
            mailed.add(notice);
            return "MAIL";
        });
        AgentConfirmationService mailing = new AgentConfirmationService(store,
                new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(Map.of("k1", Base64.getEncoder()
                        .encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1")), notices, null, null,
                Duration.ofMinutes(15), null);
        SecurityZeroTrustProperties.CallLimit limits = new SecurityZeroTrustProperties.CallLimit();
        limits.setPerDelegationPerMinute(3);
        AgentConfirmationApiController api = new AgentConfirmationApiController(mailing);
        api.setCallGuard(new AgentCallGuard(limits, new SecurityZeroTrustProperties.DenialAlarm(), notices, null, null,
                null));
        TestingAuthenticationToken token = signedIn("alice");
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        List<HttpStatusCode> answers = new ArrayList<>();
        ResponseEntity<?> last = null;
        for (int target = 1; target <= 6; target++) {
            last = api.ask(new ConfirmationAsk("POST", "/api/export/" + target, null,
                    null), token, fromAgent);
            answers.add(last.getStatusCode());
        }

        assertThat(answers).containsExactly(HttpStatus.ACCEPTED, HttpStatus.ACCEPTED, HttpStatus.ACCEPTED,
                HttpStatus.TOO_MANY_REQUESTS, HttpStatus.TOO_MANY_REQUESTS, HttpStatus.TOO_MANY_REQUESTS);
        // The first ask is mailed; the next ones came while it waited, so they reach the console only.
        assertThat(mailed).hasSize(1);
        assertThat(notices.store().forRecipient("alice", 10)).hasSize(3);
        assertThat(store.forRecipient("alice", 10)).hasSize(3);
        assertThat(last.getHeaders().getFirst("Retry-After")).isNotBlank();
        // as the answer is written: the members of the gate's answer to a call
        Map<String, Object> written = ContexaJsonMappers.mapper().convertValue(last.getBody(), new TypeReference<Map<String, Object>>() { });
        assertThat(written).containsKeys("message", "path").containsEntry("error", "AGENT_CALL_LIMIT").containsEntry("scope", "DELEGATION")
                .containsEntry("limit", 3).containsKey("retryAfterSeconds");

        // Waiting for the confirmations it holds costs the agent nothing.
        String waiting = store.forRecipient("alice", 1).get(0).confirmationId();
        for (int poll = 0; poll < 5; poll++) {
            assertThat(api.status(waiting, token, fromAgent).getStatusCode()).isEqualTo(HttpStatus.OK);
        }
    }

    /** The report-only mode lets the ask on, as it does every other call past a limit. */
    @Test
    @DisplayName("In the report-only mode an ask past the limit goes on")
    void inTheReportOnlyModeAnAskPastTheLimitGoesOn() {
        SecurityZeroTrustProperties.CallLimit limits = new SecurityZeroTrustProperties.CallLimit();
        limits.setPerDelegationPerMinute(1);
        AgentCallGuard guard = new AgentCallGuard(limits, new SecurityZeroTrustProperties.DenialAlarm(), null, null,
                null, null);
        guard.setEnforcing(() -> false);
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        api.setCallGuard(guard);
        TestingAuthenticationToken token = signedIn("alice");
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        for (int target = 1; target <= 3; target++) {
            assertThat(api.ask(new ConfirmationAsk("POST", "/api/export/" + target,
                    null, null), token, fromAgent).getStatusCode()).isEqualTo(HttpStatus.ACCEPTED);
        }
    }

    private AgentConfirmationService mailing(List<AgentNotice> mailed) {
        return new AgentConfirmationService(store, new SignedAgentConfirmationAuthorizer(HmacEvidenceSigner.of(
                Map.of("k1", Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes())), "k1")),
                new AgentNotices(new InMemoryAgentNoticeStore(), notice -> {
                    mailed.add(notice);
                    return "MAIL";
                }), null, null, Duration.ofMinutes(15), null);
    }

    /** An ask that came to the application under a context path, from an agent that sent a host of its own. */
    private static String askFromAnotherHost(AgentConfirmationApiController api) {
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");
        fromAgent.setContextPath("/ctx");
        fromAgent.setServerName("attacker.test");
        fromAgent.addHeader("Host", "attacker.test");
        return ((ConfirmationStatus) api.ask(
                new ConfirmationAsk("POST", "/api/exports", null, null),
                signedIn("alice"), fromAgent).getBody()).confirmationId();
    }

    /**
     * The person sees whether the request has a body and how large it is, on the page and in the list; the body itself
     * is never kept. A body an agent named by its hash only is one Contexa did not see.
     */
    @Test
    @DisplayName("The page shows whether the request has a body and how large")
    void thePageShowsWhetherTheRequestHasABodyAndHowLarge() {
        TestingAuthenticationToken alice = signedIn("alice");
        AgentConfirmation sized = service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-1",
                "POST", "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, "req-1", null, 1234L)).orElseThrow();
        AgentConfirmation none = service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-2",
                "GET", "/api/exports", AgentConfirmation.DECISION_CHALLENGE, null, "req-2", null, 0L)).orElseThrow();
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        String unseen = ((ConfirmationStatus) api.ask(
                new ConfirmationAsk("POST", "/api/imports", "ab".repeat(32), null),
                alice, agentRequest("alice", "report-agent")).getBody()).confirmationId();
        String bodiless = ((ConfirmationStatus) api.ask(
                new ConfirmationAsk("DELETE", "/api/imports/7", null, null),
                alice, agentRequest("alice", "report-agent")).getBody()).confirmationId();

        assertThat(store.find(unseen)).map(AgentConfirmation::bodyBytes).contains(AgentConfirmation.BODY_NOT_SEEN);
        assertThat(store.find(bodiless)).map(AgentConfirmation::bodyBytes).contains(0L);

        assertThat(page(sized.confirmationId(), Locale.KOREAN)).contains("id=\"requestBody\"", "1,234바이트");
        assertThat(page(sized.confirmationId(), Locale.ENGLISH)).contains("1,234 bytes")
                .doesNotContain("{\"project\"");
        assertThat(page(none.confirmationId(), Locale.ENGLISH)).contains("id=\"requestBody\"", "No body");
        assertThat(page(unseen, Locale.ENGLISH)).contains("A body Contexa did not see");
        ExtendedModelMap list = new ExtendedModelMap();
        pages.list(alice, new MockHttpServletRequest(), list);
        assertThat(render("contexa/agent-confirmations", Locale.ENGLISH, list)).contains("1,234 bytes", "No body",
                "A body Contexa did not see");

        // A confirmation kept before the size was recorded says so, and nothing else.
        store.save(new AgentConfirmation("c-old", null, "DELEGATED_AGENT", "alice", "report-agent", null, "alice",
                "hash-9", "POST", "/api/old", AgentConfirmation.DECISION_CHALLENGE, null, null,
                AgentConfirmation.Status.PENDING, Instant.now(), Instant.now().plusSeconds(600), null, null, null, null,
                null));
        assertThat(page("c-old", Locale.ENGLISH)).contains("Not recorded");
    }

    private String page(String confirmationId, Locale locale) {
        ExtendedModelMap model = new ExtendedModelMap();
        pages.confirmation(confirmationId, signedIn("alice"), new MockHttpServletRequest(),
                model);
        return render("contexa/agent-confirmation", locale, model);
    }

    /** What an agent asks for itself is kept as the gate keeps what it stopped: a value that opens something is masked. */
    @Test
    @DisplayName("An agent's own ask keeps no secret of its target")
    void anAgentsOwnAskKeepsNoSecretOfItsTarget() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        MockHttpServletRequest fromAgent = agentRequest("alice", "report-agent");

        ConfirmationStatus requested =
                (ConfirmationStatus) api.ask(
                        new ConfirmationAsk("GET",
                                "/api/exports?token=s3cr3t-value&format=zip", null, null),
                        signedIn("alice"), fromAgent).getBody();

        assertThat(store.find(requested.confirmationId())).map(AgentConfirmation::target)
                .hasValueSatisfying(kept -> assertThat(kept).contains("format=zip").doesNotContain("s3cr3t-value"));
    }

    /** The limit holds for what is kept: a target that grows past it once masked is refused, not cut. */
    @Test
    @DisplayName("A target that outgrows the limit once masked is refused")
    void aTargetThatOutgrowsTheLimitOnceMaskedIsRefused() {
        AgentConfirmationApiController api = new AgentConfirmationApiController(service);
        String target = "/" + "a".repeat(AgentConfirmation.MAX_TARGET_LENGTH - 10) + "?token=a";

        assertThat(target.length()).isLessThanOrEqualTo(AgentConfirmation.MAX_TARGET_LENGTH);
        assertThat(api.ask(new ConfirmationAsk("GET", target, null, null),
                signedIn("alice"), agentRequest("alice", "report-agent")).getStatusCode())
                .isEqualTo(HttpStatus.BAD_REQUEST);
    }

    /** A signed-in person, as a chain or SandboxUserPathGuard hands one to the pages: authenticated. */
    private static TestingAuthenticationToken signedIn(String name) {
        return new TestingAuthenticationToken(name, null, "ROLE_USER");
    }

    private AgentConfirmation ask() {
        return service.request(new AgentConfirmationService.ConfirmationRequest(AGENT, "hash-1", "POST",
                "/api/exports?format=zip", AgentConfirmation.DECISION_CHALLENGE, "Unusual export", "req-1", null))
                .orElseThrow();
    }

    private static MockHttpServletRequest agentRequest(String user, String agent, String delegationId) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp(user, agent, true, null,
                null, null, List.of(), List.of(), null, null, null, null,
                delegationId != null ? Map.of("delegationId", delegationId) : Map.of()));
        return request;
    }

    private static MockHttpServletRequest agentRequest(String user, String agent) {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setAttribute(BridgeRequestAttributes.DELEGATION_STAMP, new DelegationStamp(user, agent, true, null,
                null, null, List.of(), List.of(), null, null, null, null, Map.of()));
        return request;
    }

    private String render(String template, Locale locale, ExtendedModelMap model) {
        MockServletContext servletContext = new MockServletContext();
        MockHttpServletRequest request = new MockHttpServletRequest(servletContext, "GET", "/contexa/agent-confirmations");
        WebContext context = new WebContext(JakartaServletWebApplication.buildApplication(servletContext)
                .buildExchange(request, new MockHttpServletResponse()), locale, model);
        return engine.process(template, context);
    }

    private static ResourceBundleMessageSource messages() {
        ResourceBundleMessageSource messages = new ResourceBundleMessageSource();
        messages.setBasename("contexa/i18n/messages");
        // The JDK keeps one bundle per base name and locale for the whole test JVM; read as the product reads it
        // (UTF-8), or a later test of the JVM gets this one's ISO-8859-1 text.
        messages.setDefaultEncoding("UTF-8");
        messages.setFallbackToSystemLocale(false);
        return messages;
    }

    private static SpringTemplateEngine engine() {
        ClassLoaderTemplateResolver fragments = resolver("test-templates/", 1);
        fragments.setResolvablePatterns(Set.of("contexa/fragments/*"));
        ClassLoaderTemplateResolver templates = resolver("templates/", 2);
        SpringTemplateEngine engine = new SpringTemplateEngine();
        engine.setTemplateResolvers(Set.of(fragments, templates));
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
